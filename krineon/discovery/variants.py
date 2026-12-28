"""Variant analysis: look for places where a known root cause could recur (`krineon variants`).

  - ``scan_patterns``: 15 root-cause patterns. A signal whose control is missing from the same
    function comes first. A signal next to such a control is kept with a low priority, because the
    word may belong to a wrong or unrelated check.
  - ``compare_paths``: walks every call path into a sensitive function and reports the
    paths that skip a check the other paths make.
  - ``find_variants``: takes one known location and lists the functions most like it.

Everything here is a lead for review. Matches are textual, so a control in a gateway, a
framework default or a differently named helper is not seen. Only the Proof Kernel confirms.
"""

from __future__ import annotations

import ast
import json
import math
import multiprocessing
import re
import subprocess
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any, Iterable

from krineon.discovery.blindspots import TEST_PATH_RE
from krineon.discovery.cleanroom import list_cleanroom_files
from krineon.discovery.semantic import _GUARD_RE, _TEST_RE, _record_lead
from krineon.discovery.source_graph import CallGraph, Function, source_functions
from krineon.store import CampaignStore
from krineon.store.dag import get_node, list_nodes

GUIDE = "references/variant-patterns.md"
_MAX_FILE_BYTES = 600_000
_PARALLEL_FILES = 400
_WORKERS = 4
_JS, _PY, _GO, _JVM = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}, {".py"}, {".go"}, {".java", ".kt"}
_C, _YAML = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}, {".yml", ".yaml"}
_WEB = _JS | _PY | _GO | _JVM | {".rb", ".php"}
_CODE = _WEB | _C | {".rs", ".cs"}
_CI_RE = re.compile(r"^\.github/(?:workflows/[^/]+|actions/.+/action)\.ya?ml$")
_COMMENT_RE = re.compile(r"^\s*(?://|#(?!!?\[|\s*(?:if|define|include))|\*|/\*|<!--)")
# Data a remote caller controls. Rules with ``needs_input`` fire only in functions that read some.
_INPUT_RE = re.compile(
    r"\b(?:req|request|ctx)\.(?:params|query|body|url|args|form|json|values|files|GET|POST|data|headers|param|Param|Query|FormValue|"
    r"PathValue|URL|nextUrl|formData|getParameter)\b|\bc\.(?:Param|Query|PostForm|BodyParser|req)\b|"
    r"\bevent\.(?:body|queryStringParameters|pathParameters)\b|\b(?:searchParams|formData)\.get\(|"
    r"@(?:RequestParam|PathVariable|RequestBody|QueryParam|MessageMapping|KafkaListener)|\$_(?:GET|POST|REQUEST|COOKIE)|\bparams\[:|"
    # GraphQL resolvers, server actions, sockets, gRPC, queues and command lines
    r"\((?:_\w*|parent|root|obj|source),\s*(?:args\b|\{)|\b(?:formData|form_data)\b|\.on\(\s*['\"](?:message|data)['\"]|\bon_?message\b|"
    r"\bcall\.request\b|\bmessage\.(?:value|data|body)\b|\bevent\[?['\".]+Records\b|\b(?:sys|process)\.argv\b|\bos\.Args\b"
)
_SERVER_ACTIONS_RE = re.compile(r"\A(?:\s|//[^\n]*\n|/\*.*?\*/)*['\"]use server['\"]", re.DOTALL)  # every export is an entry point


@dataclass(frozen=True)
class Pattern:
    """One root cause. ``classes`` are its ledger bug classes; none means no oracle can prove it yet."""

    name: str
    classes: tuple[str, ...]
    applies: str = ""  # when set, a pattern without hits is not applicable unless this matches somewhere


PATTERNS: dict[str, Pattern] = {
    "P1": Pattern("Missing or inconsistent authorization", ("access-control",)),
    "P2": Pattern("Exposed management, debug and storage surfaces", ("exposed-management",)),
    "P3": Pattern("Confused deputy and service identity abuse", ("confused-deputy",)),
    "P4": Pattern("OAuth, session and identity binding", ("oauth", "jwt"), r"(?i)oauth|openid|redirect_?uri|password|session|jwt"),
    "P5": Pattern("Sandbox, container and tenant isolation", ("sandbox-escape",)),
    "P6": Pattern("Parser differentials and canonicalization", ("parser-differential", "request-smuggling", "path-traversal")),
    "P7": Pattern("Server-side request forgery", ("ssrf",)),
    "P8": Pattern("Cross-origin, framing and message trust", ("browser-trust", "xss"), r"(?i)<html|document\.|window\.|text/html|cookie"),
    "P9": Pattern(
        "AI assistant and LLM data flow",
        ("llm-trust",),
        r"(?i)\b(?:openai|anthropic|@ai-sdk|langchain|llama_?index|litellm|generativeai|@google/genai|ollama|bedrock-runtime|modelcontextprotocol)\b",
    ),
    "P10": Pattern("Sensitive data exposure and inference", ("data-exposure",)),
    "P11": Pattern("Injection into commands, templates and files", ("command-injection", "template-injection", "path-traversal")),
    "P12": Pattern("CI/CD, build and supply chain", (), r"(?m)^\s*(?:runs-on|uses|FROM)\b|index-url"),
    "P13": Pattern("Mobile, desktop and device boundary", (), r"<manifest|\bBrowserWindow\b|\"manifest_version\"|\bIntent\b"),
    "P14": Pattern("Memory safety in native parsers", ("memory-safety",)),
    "P15": Pattern("Abuse controls and resource exhaustion", ("denial-of-service",)),
}


@dataclass(frozen=True)
class _Signal:
    pattern: str
    rule: str
    files: frozenset[str]
    match: re.Pattern[str]
    question: str
    control: re.Pattern[str] | None = None  # present in the same function: a low priority
    needs_input: bool = False
    whole_file: bool = False  # look for the control in the file, not only in the function
    context: re.Pattern[str] | None = None  # the file must mention this


def _sig(pattern: str, rule: str, files: Iterable[str], match: str, question: str, control: str = "", **flags: Any) -> _Signal:
    guard = re.compile(control, re.IGNORECASE) if control else None
    return _Signal(pattern, rule, frozenset(files), re.compile(match, re.MULTILINE), question, guard, **flags)


_LLM = re.compile(r"(?i)\bassistant\b|\bcompletions?\b|\bllm\b|\bchat|openai|anthropic|langchain|gemini|\bmcp\b|\bagent")
_OWNER = (
    r"owner|tenant|org(?:anization)?_?id|current_?user|user\.id|user_?id|session|auth|permission|policy|\bcan[A-Z_]\w*\(|"
    r"\brole|member|forbidden|\b403\b"
)
_REQ = (
    r"(?:req|request|ctx|c|event)\.(?:params|query|body|args|json|GET|POST|param\b|Param|Query|PathValue|FormValue)|\bparams(?:\.|\[)|"
    r"\b(?:args|input|formData|call\.request|message|msg|data)\.\w"
)
_FETCH = (
    r"\b(?:fetch|got|axios|needle|urlopen|httpx\.\w+|aiohttp\.\w+|axios\.\w+|http\.(?:Get|Post|NewRequest)|https?\.(?:get|request)|"
    r"requests\.(?:get|post|put|request|head)|curl_init|RestTemplate|HttpClient)\("
)

SIGNALS: tuple[_Signal, ...] = (
    # P1
    _sig(
        "P1", "object-by-request-id", _WEB,
        r"\b(?:find(?:_by_id|ById|One|Unique|First|_by|AndUpdate|ByIdAndUpdate|ByIdAndDelete|OneAndUpdate|OneAndDelete)?|"
        r"get_object_or_404|objects\.get|delete(?:One|Many|ById)?|destroy|update(?:One|Many)?|get(?:ById|Doc)?|doc|First)\(.*" + f"(?:{_REQ})",
        "An object is loaded or changed by an ID from the request. Does anything compare it to the caller?",
        _OWNER, needs_input=True,
    ),
    _sig(
        "P1", "orm-filter-injection", _WEB,
        r"\.filter\(\s*\*\*\s*(?:" + _REQ + r"|\w*data\b|\w*filters?\b)|\bwhere\s*:\s*(?:\{\s*\.\.\.\s*)?(?:req|request|ctx)\.(?:body|query|json|args)\b|\.find(?:One|Many)?\(\s*(?:\{\s*\.\.\.\s*)?(?:req|request|ctx)\.(?:body|query|json|args)\b",
        "Caller-controlled keys are passed directly as ORM query filters. Can relational lookups leak hidden fields?",
        r"allow(?:ed)?_?(?:fields|keys|filters)|whitelist|pick\(|schema\.parse|zod|pydantic",
        needs_input=True,
    ),
    _sig(
        "P1", "missing-tenant-where", _WEB,
        r"""(?i)['"`]\s*(?:UPDATE|DELETE\s+FROM)\s+\w+[^'"`\n]*\bWHERE\s+id\s*=\s*(?:%s|\?|\$\d|:[a-z_])(?![^'"`\n]*(?:tenant|org|workspace|account|owner)_?id)""",
        "A mutating SQL query filters only by row ID in a multi-tenant file. Is tenant ownership enforced?",
        r"(?:tenant|org|workspace|account|owner)_?id",
        context=re.compile(r"(?i)\b(?:tenant_?id|org_?id|workspace_?id|multi_?tenant)\b"),
    ),
    _sig(
        "P1", "client-chosen-authority", _WEB,
        r"(?i)\b(?:req(?:uest)?|ctx)\.(?:body|query|args|json|form)(?:\.|\[['\"]|\.get\(['\"])(?:role|roles|is_?admin|tenant_?id|org_?id|owner_?id|user_?id|account_?id|plan)\b",
        "The client names its own role, tenant or account. Is the value checked against the session?",
        r"session\.|current_user|req\.user|request\.user|ctx\.(?:user|auth)|authorize|has_?permission|\bcan[A-Z_]\w*\(|assert\w*(?:member|role|access)",
    ),
    # P2
    _sig(
        "P2", "public-storage", _CODE | _YAML | {".tf", ".json"},
        r"\ballUsers\b|\ballAuthenticatedUsers\b|['\"]public-read(?:-write)?['\"]|allow read(?:, write)?:\s*if true",
        "Storage or a service is open to everyone. Is that intended for this data?",
    ),
    _sig(
        "P2", "management-route", _WEB,
        r"(?:@\w+\.(?:route|get|post)|\b(?:app|router|server|mux|r)\.(?:get|post|use|all|HandleFunc|Handle|GET|POST)|\bHandleFunc)\(\s*"
        r"['\"][^'\"]*/(?:admin|debug|internal|actuator|console|pprof|trace|_status|env)\b",
        "A management or debug route has no visible authentication. Can an untrusted caller reach it?",
        r"auth|admin_?required|require_?(?:admin|role|login)|permission|token|localhost|127\.0\.0\.1",
    ),
    _sig(
        "P2", "debug-listener", _CODE | _YAML | {".sh"},
        r"--inspect(?:-brk)?=0\.0\.0\.0|jmxremote\.authenticate=false|_ \"net/http/pprof\"|\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True",
        "A debugger or profiler is enabled. Does a supported deployment expose it?",
    ),
    # P3
    _sig(
        "P3", "caller-picks-identity", _CODE,
        r"(?i)\b(?:service_?account(?:_?email)?|role_?arn|impersonat\w*|run_?as(?:_?user)?|act_?as)\b\s*[:=]\s*[^=].*"
        r"\b(?:req|request|body|input|params|payload|spec|args|options|opts)\b",
        "The caller chooses which identity does the work. Must they prove they may use it?",
        r"iam\.serviceAccounts\.actAs|PassRole|testIamPermissions|can_?impersonate|can_?act_?as|external_?id|authorize|allowed_?(?:roles|accounts)",
    ),
    _sig(
        "P3", "credential-to-caller-url", _WEB,
        r"(?i)['\"]?authorization['\"]?\s*[\]:=,]+\s*.*(?:token|secret|api_?key|bearer)",
        "A service credential is attached to an outbound request in a function that reads caller input. Can the caller pick the destination?",
        r"allow(?:ed)?_?(?:list|hosts?|origins?)|same_?origin|req(?:uest)?\.headers", needs_input=True,
    ),
    _sig(
        "P3", "k8s-iam-wildcard", _YAML | {".json", ".tf"},
        r"""verbs:\s*\[[^\]]*['"]\*['"]|['"](?:pods/exec|impersonate|escalate)['"]|['"](?:iam:PassRole|sts:AssumeRole)['"][^\n]*\*""",
        "A Kubernetes RBAC or cloud IAM policy grants wildcard or privilege-escalation verbs. Can a lower-privileged workload assume it?",
        r"resourceNames|Condition|StringEquals",
    ),
    # P4
    _sig(
        "P4", "loose-redirect-check", _WEB,
        r"(?i)(?:redirect_?ur[il]|callback_?url|return_?(?:to|url)|next_?url)\w*(?:\)|\.)*\.(?:startsWith|includes|indexOf|match|contains|endsWith)\(|"
        r"\bHas(?:Prefix|Suffix)\(\s*\w*(?:redirect|callback|returnTo)|re\.(?:match|search)\([^)]*(?:redirect|callback|return_to)",
        "A redirect target is checked by substring, prefix or regex. Is it compared to the exact registered value?",
    ),
    _sig(
        "P4", "code-exchange-without-state", _WEB,
        r"(?i)\b(?:exchange_?code(?:_?for_?\w+)?|fetch_token|getTokenFromCode|exchangeAuthorizationCode)\(|grant_type['\"]?\s*[:=]\s*['\"]authorization_code",
        "An authorization code is exchanged with no visible state, nonce or PKCE check. Can a login be forced on someone?",
        r"\bstate\b|nonce|code_?verifier|pkce", whole_file=True,
    ),
    _sig(
        "P4", "session-survives-password-change", _WEB,
        r"\b(?:def|function|func|fun|void|const)\s+(?:\(\w+ \*?\w+\)\s*)?(?i:\w*(?:reset|change|update)_?password\w*)\s*[(=]",
        "A password change does not visibly revoke sessions or tokens. Do old ones keep working?",
        r"revoke|invalidat|log_?out|token_?version|session_?epoch|update_session_auth_hash|(?:delete|destroy|clear|remove)\w*(?:session|token)|sessions?\.(?:delete|destroy|clear)",
    ),
    _sig(
        "P4", "weak-crypto-or-timing", _CODE,
        r"(?i)\b(?:signature|hmac|mac|digest|expected_?sig|api_?sig)\s*[!=]==?\s*(?:\w+\.)*(?:sig|signature|hmac|mac|digest|token|header)\b|\bAES\.MODE_ECB\b|\bcreateCipheriv\([^,]+,\s*[^,]+,\s*(?:Buffer\.alloc\(\d+\)|['\"]0{8,}['\"])",
        "A cryptographic check uses non-constant-time equality, ECB mode, or a static IV. Can timing or replay bypass it?",
        r"compare_digest|timingSafeEqual|constant_?time|subtle\.ConstantTimeCompare",
    ),
    # P5
    _sig(
        "P5", "in-process-sandbox", _JS | _PY | _JVM,
        r"\bvm\.(?:runIn(?:New|This)?Context|createContext|Script|compileFunction)\b|\bnew (?:VM|NodeVM)\(|RestrictedPython|ScriptEngineManager|"
        r"\bexec\([^)]*(?:globals|__builtins__)|org\.mozilla\.javascript",
        "Untrusted code may run in an in-process sandbox. Which host objects, callbacks or errors reach it?",
    ),
    _sig(
        "P5", "privileged-container", _YAML | _CODE | {".sh", ".tf"},
        r"\bprivileged:\s*true|\bhostPath:|\bhostNetwork:\s*true|\bhostPID:\s*true|docker\.sock|--privileged\b|\bSYS_ADMIN\b",
        "A container gets host-level access. Can a tenant's workload run in it or reach it?",
    ),
    # P6
    _sig(
        "P6", "url-check-by-string", _WEB,
        r"(?i)\b\w*(?:url|uri|origin|host|hostname|referr?er|domain)\w*\)?\.(?:(?:startsWith|startswith)\(\s*['\"`](?:https?:)?//\w|(?:includes|indexOf|contains|endsWith|endswith)\(\s*['\"`](?:https?://)?[\w-]+\.\w)|"
        r"\bHas(?:Prefix|Suffix)\(\s*\w*(?:url|uri|origin|host)\w*,\s*\"(?:https?://\w|[\w-]+\.\w)",
        "A host or URL is judged by string matching. Does the code that uses it parse it the same way?",
        r"new URL\(|urlparse|urlsplit|url\.Parse|\bURI\.create",
    ),
    _sig(
        "P6", "unverified-token-claims", _WEB,
        r"\bjwt\.decode\((?!.*(?:algorithms\s*=|key\b|secret))|verify_signature['\"]?\s*:\s*False|\bjwtDecode\(|\bdecodeJwt\(|ParseUnverified\(",
        "Token claims are read without checking the signature. Does any decision depend on them?",
        r"\bjwt\.verify\(|jwtVerify\(|verify_?(?:token|jwt|signature)\(",
    ),
    _sig(
        "P6", "spoofable-client-address", _WEB,
        r"(?i)^(?!.*\.(?:set|append)\().*(?:x-forwarded-(?:for|host|proto)|x-real-ip|x-original-(?:url|host))",
        "A forwarding header is trusted. Which proxy sets it, and can a client send its own copy?",
        r"trust(?:ed)?_?prox",
    ),
    _sig(
        "P6", "identifier-in-path", _WEB,
        r"(?i)(?:f['\"]|`)[^'\"`]*/(?:b|o|buckets?|objects?|projects|repos|blobs)/\$?\{(?!encodeURIComponent|quote)[^}]*(?:name|key|path|bucket|object|repo)[^}]*\}",
        "An identifier is placed in a path without escaping. Can it contain '/', '..' or '?'?",
        r"encodeURIComponent|\bquote\(|PathEscape|url_?encode",
    ),
    # P7
    _sig(
        "P7", "fetch-of-caller-url", _WEB,
        _FETCH + r"[^)]*(?i:\b\w*(?:url|uri|endpoint|webhook|callback|target|host|dest\w*|href|link|src)\b|req(?:uest)?\.)",
        "The server fetches a destination that may come from the caller. Is every resolved address and redirect hop checked?",
        r"is_?(?:private|internal|global|loopback)|ssrf|allow(?:ed)?_?(?:list|hosts?|domains?)|ipaddress|dns\.|validate_?(?:url|host)|assert_?(?:safe|public)\w*url",
        needs_input=True,
    ),
    # P8
    _sig(
        "P8", "message-without-origin-check", _JS | {".html"},
        r"(?:^|[\s;(]|\b(?:window|globalThis|self)\.)addEventListener\(\s*['\"]message['\"]|\bwindow\.onmessage\s*=",
        "A message handler does not check the sender. What can another site make it do?",
        r"\.origin\b|\.source\b|isTrustedOrigin",
    ),
    _sig(
        "P8", "message-to-any-origin", _JS | {".html"},
        r"\bpostMessage\(.*,\s*['\"]\*['\"]",
        "A message is sent to any origin. Does it carry anything private?",
    ),
    _sig(
        "P8", "raw-html", _JS | _PY | {".html", ".vue", ".svelte"},
        r"dangerouslySetInnerHTML\s*[=:]\s*\{|\.innerHTML\s*=(?!\s*['\"`][^$]*['\"`]\s*;?\s*$)|insertAdjacentHTML\(|\bv-html=|\{@html\b|\bmark_safe\(|\bMarkup\(",
        "HTML is inserted without escaping. Can another user influence it?",
        r"sanitiz|dompurify|escape_?html|bleach|JSON\.stringify|trustedTypes",
    ),
    _sig(
        "P8", "parent-domain-cookie", _WEB,
        r"(?i)\bdomain\s*[:=]\s*['\"]\.[a-z0-9-]+\.",
        "A cookie is shared with every subdomain. Are all of them equally trusted?",
    ),
    # P9
    _sig(
        "P9", "model-output-rendered", _JS | _PY,
        r"<(?:ReactMarkdown|Markdown|Streamdown)\b|\bmarked(?:\.parse)?\(|markdown-?it\(|dangerouslySetInnerHTML\s*[=:]\s*\{",
        "Model output may be rendered with live images or links. Can injected text send private data to another site?",
        r"allowed_?(?:elements|image|link|hosts)|disallowedElements|url_?transform|sanitiz|components=\{\{[^}]*\bimg\b",
        context=_LLM,
    ),
    _sig(
        "P9", "untrusted-text-in-instructions", _JS | _PY,
        r"(?i)(?:\bsystem(?:_?prompt|_?instruction)?\b['\"]?\s*[:=]\s*(?:f['\"]|`[^`]*\$\{|.*\.format\(|.*['\"]\s*\+))",
        "Data is placed inside the system instructions. Can someone else author that text?", context=_LLM,
    ),
    _sig(
        "P9", "tool-without-confirmation", _JS | _PY,
        r"(?i)\b(?:execute|handler)\s*[:=]\s*(?:async\b|\().*(?:send|delete|remove|transfer|pay|purchase|deploy|exec|write|email)\w*\(|"
        r"@(?:tool|function_tool|mcp\.tool|server\.tool)\b",
        "The model can call this tool. Does an action with side effects need the user's approval?",
        r"confirm|approv|human_?in_?the_?loop|read_?only_?hint", context=_LLM,
    ),
    # P10
    _sig(
        "P10", "error-detail-to-client", _WEB,
        r"\.(?:send|json|end|write)\([^\n]*\b(?:err|error|e|ex)\.stack\b|(?:\breturn\b|Response\(|jsonify\()[^\n]*traceback\.format_exc|"
        r"\bprintStackTrace\(\s*(?:response|res|out)",
        "Internal error detail is returned to the caller. What does it reveal?",
        r"NODE_ENV|isDev|settings\.DEBUG",
    ),
    _sig(
        "P10", "secret-in-log", _CODE,
        r"(?i)\b(?:log(?:ger|ging)?|console|slog|fmt)\.(?:\w+)\((?=.*[,{%+$]).*(?:[\s.{(,]|\$\{)(?:\w+\.)*(?:password|passwd|secret|api_?key|access_?token|private_?key|client_?secret)\s*[,)}\]]",
        "A secret value may reach the logs. Who can read them?",
        r"redact|mask|\*\*\*",
    ),
    _sig(
        "P10", "rewrite-without-truncate", _CODE,
        r"\bopen\([^)]*['\"]r\+b?['\"]|createWriteStream\([^)]*flags:\s*['\"]r\+",
        "A file is rewritten in place. If the new content is shorter, does the old tail remain?",
        r"truncate|O_TRUNC|O_APPEND|flock|lockf|mmap",
    ),
    # P11
    _sig(
        "P11", "shell-from-string", _CODE,
        r"\bexec(?:Sync)?\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)|\bos\.(?:system|popen)\((?!\s*['\"][^'\"%{]*['\"]\s*\))|\bshell\s*[=:]\s*[Tt]rue|"
        r"exec\.Command(?:Context)?\([^)]*\"(?:ba)?sh\",\s*\"-c\",\s*[^\")]|Runtime\.getRuntime\(\)\.exec\([^)]*\+",
        "A shell command is built from a string. Can any part come from a less trusted source?",
        r"shlex\.quote|shell_?(?:quote|escape)|escape_?shell",
    ),
    _sig(
        "P11", "template-from-data", _WEB,
        r"\brender_template_string\((?!\s*['\"][^'\"]*['\"]\s*[,)])|\b(?:Environment\([^)]*\)|env|jinja2?)\.from_string\(|"
        r"\b(?:ejs|pug|Handlebars|nunjucks|_)\.(?:render|compile|renderString|template)\(\s*(?:req|request|body|input|user)",
        "Data is used as template source. Can a user write any part of it?",
        r"SandboxedEnvironment",
    ),
    _sig(
        "P11", "archive-entry-path", _CODE,
        r"\.extractall\(|\b(?:entry|header|hdr|zipEntry|zf|member)\.(?:getName\(\)|Name\b|path\b|fileName\b|filename\b|entryName\b)",
        "A path comes from an archive entry. Is it kept inside the target folder, links included?",
        r"filter\s*=['\"]|realpath|\.resolve\(|is_relative_to|commonpath|commonprefix|filepath\.(?:Rel|IsLocal)|normalize\(|startsWith|HasPrefix|securejoin|\.\.",
        context=re.compile(r"(?i)\b(?:zip|tar|archive|unzip|jszip|adm-zip|yauzl|untar)"),
    ),
    _sig(
        "P11", "caller-path-to-file-op", _WEB,
        r"\b(?:rmtree|RemoveAll|unlink(?:Sync)?|rm(?:Sync)?|sendFile|send_file|createReadStream|readFile(?:Sync)?|writeFile(?:Sync)?|open|ReadFile|WriteFile)\("
        r"[^)]*(?:" + _REQ + r")",
        "A file operation uses a path from the request. Is the final path checked after links are resolved?",
        r"realpath|is_relative_to|commonpath|secure_filename|filepath\.(?:Rel|IsLocal)|basename\(|safe_?(?:path|join)",
        needs_input=True,
    ),
    # P12
    _sig(
        "P12", "untrusted-text-in-ci-script", _YAML,
        r"^\s*(?:-\s*)?(?:run:.*|(?!\s*(?:if|name|\w+)\s*:).*)\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)\.(?:title|body|message|head\.ref|head\.label)|github\.head_ref)\b",
        "Text written by an outsider is pasted into a CI script. Does the job hold secrets or a write token?",
    ),
    _sig(
        "P12", "privileged-build-of-pr-code", _YAML,
        r"ref:\s*\$\{\{\s*github\.event\.(?:pull_request\.head\.(?:sha|ref)|workflow_run\.head_(?:sha|branch))|refs/pull/\$\{\{",
        "A workflow checks out pull request code. If its trigger has secrets, can an outsider run code with them?",
    ),
    _sig(
        "P12", "untrusted-artifact-or-cache", _YAML,
        r"(?m)^\s*workflow_run\s*:",
        "A trusted workflow runs after another one. Does it use artifacts or caches an outsider can write?",
    ),
    _sig(
        "P12", "bot-name-check", _YAML,
        r"github\.(?:actor|triggering_actor)\s*==\s*['\"][\w-]+\[bot\]",
        "A job trusts the bot's name. Can someone else make the bot the last actor on their pull request?",
        r"github\.event\.pull_request\.user\.login",
    ),
    _sig(
        "P12", "mutable-action", _YAML,
        r"^\s*(?:-\s*)?uses:\s*(?!actions/|github/|\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+",
        "A third-party action is pinned to a tag or branch that its owner can move. What can the job access?",
    ),
    _sig(
        "P12", "extra-package-index", {".txt", ".toml", ".cfg", ".ini", ".sh", ".conf"} | _YAML,
        r"--extra-index-url|\bextra-index-url\s*=",
        "Packages may come from more than one index. Can an outsider register an internal name on the public one?",
    ),
    # P13
    _sig(
        "P13", "exported-component", {".xml"},
        r"android:exported\s*=\s*\"true\"",
        "Any app on the device can start this component. Does it check the caller and the lock state?",
        r"android:permission\s*=|android\.intent\.category\.LAUNCHER",
    ),
    _sig(
        "P13", "intent-redirect", _JVM,
        r"start(?:Activity|Service)\w*\(.*(?:getParcelableExtra|parcelable)|(?:getParcelableExtra|getParcelable)\w*[<(].*\bIntent\b",
        "An intent received from another app is launched. Can it reach a private component?",
        r"resolveActivity|getCallingPackage|IntentSanitizer|setPackage",
    ),
    _sig(
        "P13", "desktop-bridge", _JS,
        r"\bnodeIntegration\s*:\s*true|\bcontextIsolation\s*:\s*false|\bwebSecurity\s*:\s*false|\bshell\.openExternal\((?!\s*['\"])",
        "Web content is close to desktop privileges. Can untrusted content load in this window or choose this link?",
        r"allow(?:ed)?_?(?:list|protocols?|hosts?)|protocol\s*(?:===|!==)|/\^https",
    ),
    # P14
    _sig(
        "P14", "unchecked-size-arithmetic", _C,
        r"\b(?:malloc|realloc|kmalloc|kzalloc|alloca|xmalloc)\s*\([^;]*\b(?!sizeof)[a-z_]\w*(?:->\w+|\.\w+)*\s*\*\s*[a-z_]\w*(?:->\w+|\.\w+)*\s*[),+]",
        "An allocation size is a product of two variables. Can it overflow with parsed values?",
        r"overflow|SIZE_MAX|UINT\w*_MAX|INT\w*_MAX|array_size|calloc",
    ),
    _sig(
        "P14", "copy-with-parsed-length", _C,
        r"\bmem(?:cpy|move)\s*\([^;]*,\s*(?:\w+(?:->|\.))+(?:len|length|size|count|sz|nbytes)\s*\)",
        "A copy length comes from a parsed structure. Is it checked against the destination?",
        r"if\s*\([^)]*(?:len|length|size|count|sz|nbytes)\b[^)]*[<>]|\bmin\w*\(|ASSERT|sizeof",
    ),
    # P15
    _sig(
        "P15", "limit-keyed-on-address", _WEB,
        r"(?i)(?:key(?:_?generator|_?func)|rate_?limit\w*|limiter\w*)\b.*(?:remote_?addr|req(?:uest)?\.ip\b|client_?ip|get_remote_address|x-forwarded-for)",
        "A limit is keyed only on the network address. Does rotating addresses defeat it?",
        r"user_?id|account|session",
    ),
    _sig(
        "P15", "unbounded-decompression", _WEB,
        r"(?<!fun )(?<!def )(?<!func )(?<!function )\b(?:gunzip|inflate|unzip|brotliDecompress)(?:Sync)?\(|\b(?:gzip|zlib|bz2|lzma|zstd)\.decompress\(|\bgzip\.NewReader\(|new GZIPInputStream\(",
        "Data is decompressed with no visible output limit. How large can the result get?",
        r"maxOutputLength|max_?(?:length|size|bytes|output)|LimitReader|LimitedReader|MaxBytesReader|limit",
    ),
    _sig(
        "P15", "negative-amount-arithmetic", _WEB,
        r"(?i)\b(?:balance|credit|credits|points|quota)\b[^\n;]*[-+]=[^\n;]*(?:amount|qty|quantity|count|delta|value|price)\b",
        "A balance or quota is updated with a caller-influenced amount without a visible sign check. Does a negative value reverse the operation?",
        r"(?:amount|qty|quantity|count|delta|value|price)\s*(?:<=?|>=?)\s*0|\bMath\.abs|\babs\(|\bPositiveInt\b|\bgt\s*=\s*0",
        needs_input=True,
    ),
)


@dataclass
class _File:
    rel: str
    lines: list[str]
    functions: list[Function]
    hits: list[tuple[int, int, str, bool, str]] = field(default_factory=list)  # (signal index, line, function, reads input, control seen)

    def enclosing(self, line: int) -> Function | None:
        inside = [fn for fn in self.functions if fn.line <= line <= fn.end]
        return min(inside, key=lambda fn: fn.end - fn.line, default=None)

    def scope(self, line: int) -> tuple[str, str]:
        """Name and text of the enclosing function, or the lines around ``line``."""
        fn = self.enclosing(line)
        first, last = (fn.line, fn.end) if fn else (line - 8, line + 8)
        return fn.name if fn else "", "\n".join(self.lines[max(0, first - 1) : last])


def _docstring_lines(text: str) -> set[int]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return set()
    strings = [n for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)]
    return {line for node in strings for line in range(node.lineno, (node.end_lineno or node.lineno) + 1)}


def _match_signals(file: _File) -> None:
    suffix, text = Path(file.rel).suffix.lower(), "\n".join(file.lines)
    in_ci = file.rel.startswith(".github/")
    all_input = suffix in _JS and bool(_SERVER_ACTIONS_RE.match(text))
    prose: set[int] | None = None
    for index, signal in enumerate(SIGNALS):
        if suffix not in signal.files or (in_ci and signal.pattern != "P12"):
            continue
        if not signal.match.search(text) or (signal.context and not signal.context.search(text)):
            continue
        if prose is None:
            prose = _docstring_lines(text) if suffix == ".py" else set()
        seen: set[str] = set()
        for number, line in enumerate(file.lines, 1):
            if number in prose or len(line) > 1000 or _COMMENT_RE.match(line) or not signal.match.search(line):
                continue
            name, scope = file.scope(number)
            reads_input = all_input or bool(_INPUT_RE.search(scope))
            if (name and name in seen) or (signal.needs_input and not reads_input):
                continue
            control = signal.control.search(text if signal.whole_file else scope) if signal.control else None
            seen.add(name)
            file.hits.append((index, number, name, reads_input, control[0][:40] if control else ""))


def _analyze(path: Path, rel: str) -> _File | str:
    """Parse one file and match every signal. A string is the reason the file was skipped."""
    if path.stat().st_size > _MAX_FILE_BYTES:
        return f"{rel} (too large)"
    return _analyze_text(rel, path.read_text(encoding="utf-8", errors="replace"))


def _analyze_text(rel: str, text: str) -> _File | str:
    lines = text.splitlines()
    if len(text) > 20_000 and len(text) > 250 * len(lines):
        return f"{rel} (minified)"
    file = _File(rel, lines, source_functions(rel, text))
    _match_signals(file)
    return file


def _workflow_files(store: CampaignStore, root: Path) -> list[tuple[str, str]]:
    """CI workflow and action files, as (path, text).

    The clean room hides ``.github`` because of its history and templates, and ``isolate-checkout``
    drops it. Workflow files are build configuration of the pinned revision, so only they are read,
    from the original repository at that revision when the checkout does not have them.
    """
    local = [p for p in (*root.glob(".github/workflows/*"), *root.glob(".github/actions/**/*")) if p.is_file() and not p.is_symlink()]
    found = {rel: p.read_text(encoding="utf-8", errors="replace") for p in local if _CI_RE.match(rel := p.relative_to(root).as_posix())}
    for node in [] if (root / ".github").is_dir() else list_nodes(store.conn, kind="isolated_checkout"):
        payload = node.get("payload") or {}
        if Path(str(payload.get("isolatedPath") or "/nonexistent")).resolve() != root:
            continue
        git, revision = ["git", "-C", str(payload["source"])], str(payload["revision"])
        listed = subprocess.run([*git, "ls-tree", "-r", "--name-only", revision, "--", ".github"], capture_output=True, text=True, timeout=30)
        for rel in filter(_CI_RE.match, listed.stdout.splitlines()):
            blob = subprocess.run([*git, "cat-file", "blob", f"{revision}:{rel}"], capture_output=True, timeout=30)
            if blob.returncode == 0:
                found[rel] = blob.stdout.decode("utf-8", errors="replace")
    return sorted(found.items())


def _load(store: CampaignStore, root: Path) -> tuple[list[_File], list[str]]:
    listing = list_cleanroom_files(root)
    skipped = ["the file listing was truncated"] if listing["truncated"] else []
    names = [rel for rel in listing["files"] if not any(part.startswith(".") for part in rel.split("/")[:-1])]
    wanted = frozenset().union(*(signal.files for signal in SIGNALS)) | {".json", ".html", ".xml"}
    names = [
        rel
        for rel in names
        if Path(rel).suffix.lower() in wanted
        and not (TEST_PATH_RE.search(rel) or _TEST_RE.search(rel))
        and not rel.endswith((".min.js", "-lock.json", "-lock.yaml", ".d.ts"))
    ]
    paths = [root / rel for rel in names]
    if len(names) < _PARALLEL_FILES:
        results = list(map(_analyze, paths, names))
    else:
        with ProcessPoolExecutor(_WORKERS, mp_context=multiprocessing.get_context("fork")) as pool:
            results = list(pool.map(_analyze, paths, names, chunksize=32))
    results += [_analyze_text(rel, text) for rel, text in _workflow_files(store, root)]
    skipped += [item for item in results if isinstance(item, str)]
    unique: dict[tuple[str, tuple[str, ...]], _File] = {}  # vendored and copied duplicates count once
    for item in results:
        if isinstance(item, _File):
            unique.setdefault((Path(item.rel).suffix, tuple(item.lines)), item)
    return list(unique.values()), skipped


def _lead(store: CampaignStore, rule: str, pattern: str, item: dict[str, Any], key: str) -> dict[str, Any]:
    info = PATTERNS.get(pattern)
    lead = {
        "ruleId": rule,
        **({"pattern": pattern, "patternName": info.name, "bugClasses": list(info.classes)} if info else {}),
        "guide": GUIDE,
        **item,
    }
    return {**lead, "nodeId": _record_lead(store, rule, key, lead)}


def scan_patterns(
    store: CampaignStore, files: list[_File], *, patterns: Iterable[str] = (), max_per_pattern: int = 15
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return the leads, the matches next to a control, and one summary row per pattern, also without a hit."""
    wanted = list(patterns) or list(PATTERNS)
    for name in wanted:
        if name not in PATTERNS:
            raise ValueError(f"unknown pattern {name!r}; expected one of {', '.join(PATTERNS)}")
    hits: dict[str, list[tuple[bool, _Signal, _File, int, str]]] = defaultdict(list)
    controlled: dict[str, list[tuple[bool, _File, int, str, _Signal, str]]] = defaultdict(list)
    for file in files:
        for index, number, function, reads_input, control in file.hits:
            signal = SIGNALS[index]
            if control:
                controlled[signal.pattern].append((not reads_input, file, number, function, signal, control))
            else:
                hits[signal.pattern].append((reads_input, signal, file, number, function))

    leads: list[dict[str, Any]] = []
    guarded: list[dict[str, Any]] = []
    summary: list[dict[str, Any]] = []
    for name in wanted:
        info, rules = PATTERNS[name], [s for s in SIGNALS if s.pattern == name]
        suffixes = frozenset().union(*(s.files for s in rules))
        relevant = [f for f in files if Path(f.rel).suffix.lower() in suffixes]
        found = hits[name]
        applies = bool(found or controlled[name]) or (bool(relevant) and (not info.applies or any(re.search(info.applies, "\n".join(f.lines)) for f in files)))
        # Take the best hit of every rule before the second of any, so one noisy rule cannot fill the budget.
        ranked: list[tuple[int, bool, str, int, tuple[Any, ...]]] = []
        for rule in rules:
            own = sorted((h for h in found if h[1] is rule), key=lambda h: (not h[0], h[2].rel, h[3]))
            ranked += [(rank, not hit[0], hit[2].rel, hit[3], hit) for rank, hit in enumerate(own)]
        ranked.sort(key=lambda item: item[:4])
        for *_, (reads_input, signal, file, number, function) in ranked[:max_per_pattern]:
            item = {
                "filePath": file.rel,
                "startLine": number,
                "function": function,
                "snippet": file.lines[number - 1].strip()[:200],
                "summary": signal.question,
                "readsCallerInput": reads_input,
                "priority": 70 if reads_input else 50,
            }
            leads.append(_lead(store, signal.rule, name, item, f"{file.rel}:{function}:{item['snippet']}"))
        doubtful = sorted(controlled[name], key=lambda h: (h[0], h[1].rel, h[2]))
        for unread, file, number, function, signal, control in doubtful[: max(1, max_per_pattern // 3)]:
            item = {
                "filePath": file.rel,
                "startLine": number,
                "function": function,
                "snippet": file.lines[number - 1].strip()[:200],
                "summary": f"{signal.question} The code mentions {control!r}: does it really cover this case?",
                "readsCallerInput": not unread,
                "controlSeen": control,
                "priority": 20 if unread else 30,
            }
            guarded.append(_lead(store, signal.rule, name, item, f"{file.rel}:{function}:{item['snippet']}"))
        summary.append(
            {
                "pattern": name,
                "name": info.name,
                "status": "not-applicable" if not applies else "signals" if found else "no-signal",
                "filesChecked": len(relevant),
                "signals": len(found),
                "leadsDropped": max(0, len(found) - max_per_pattern),
                "withControl": len(doubtful),
                "bugClasses": list(info.classes),
            }
        )
    return leads, guarded, summary


# ---------------------------------------------------------------------------
# Path comparison
# ---------------------------------------------------------------------------

_SENSITIVE_RE = re.compile(
    r"^_*(?:do|handle|perform|run)?_?(?:delete|remove|destroy|drop|purge|update|set|save|write|create|insert|grant|revoke|assign|transfer|send|"
    r"publish|deploy|exec|execute|invite|promote|charge|refund|withdraw|reset|export|download|load|fetch|read|get)(?=[A-Z_])",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_CHECK_VERBS = frozenset("require requires ensure assert check verify validate enforce is has must needs".split())
_IDENTITY_WORDS = frozenset(
    "auth authenticated authorized authorization login logged admin owner owns ownership role roles permission permissions permitted csrf acl allowed".split()
)
_IDENTITY_LAST = frozenset("user session access member membership tenant token scope scopes policy principal credentials".split())
_CAN_WORDS = frozenset("access read view write edit update delete create manage administer use".split())
_CHECK_WORDS = frozenset("authorize authorise authenticate authenticated authorized forbid".split())
_NOT_CHECK_FIRST = frozenset("get handle create build make new no on set render".split())
_NOT_CHECK_LAST = frozenset("error errors exception code route response params type".split())
_READ_RE = re.compile(r"^_*(?:get|load|read|fetch)", re.IGNORECASE)
_POLICY_CHECK_RE = re.compile(
    r"^(?:eval(?:uate)?_?policy|opa_?eval\w*|rego_?(?:eval|query|check)\w*|cedar_?auth\w*|is_?authorized|"
    r"set_?(?:tenant|org|workspace|rls)(?:_?(?:context|id|scope))?|set_?config|with_?rls|apply_?rls|enforce_?rls|"
    r"into_?authorized|try_?verify\w*|as_?verified)$",
    re.IGNORECASE,
)


def _is_check(name: str) -> bool:
    """True for names that say who may continue: requireAuth, check_permission, canEdit, OPA/Cedar/RLS/typestate."""
    if _POLICY_CHECK_RE.match(name):
        return True
    words = [word.lower() for word in _WORD_RE.findall(name)]
    if not words or words[0] in _NOT_CHECK_FIRST or words[-1] in _NOT_CHECK_LAST:
        return False
    rest = set(words[1:])
    return (
        bool(_CHECK_WORDS & set(words))
        or (words[0] in _CHECK_VERBS and (bool(rest & _IDENTITY_WORDS) or words[-1] in _IDENTITY_LAST))
        or (words[0] == "can" and bool(rest & _CAN_WORDS))
        or (words[-1] == "required" and bool((_IDENTITY_WORDS | _IDENTITY_LAST) & set(words)))
        or words == ["auth"]
    )


_MAX_PATHS = 200
_UTILITY_PATHS = 40  # reached from this many places: a helper, not a protected operation
_MAX_DEPTH = 10


Caller = tuple[Function, frozenset[str], int]  # caller, checks it always makes first, line of the call


def _call_paths(start: list[Caller], sink: str, callers: dict[int, list[Caller]]) -> tuple[list[dict[str, Any]], bool]:
    """Every chain from a function nobody calls down to ``sink``, with the checks made on the way."""
    paths: list[dict[str, Any]] = []
    stack = [(fn, checks, line, (sink,), frozenset({id(fn)})) for fn, checks, line in start]
    while stack and len(paths) < _MAX_PATHS:
        fn, checks, line, below, seen = stack.pop()
        chain = (fn.name, *below)
        above = [item for item in callers.get(id(fn), []) if id(item[0]) not in seen]
        if above and len(chain) <= _MAX_DEPTH:
            stack += [(up, checks | more, at, chain, seen | {id(up)}) for up, more, at in above]
        else:
            paths.append({"entry": fn.name, "filePath": fn.file, "line": line, "chain": list(chain), "checks": sorted(checks)})
    return paths, bool(stack)


def compare_paths(
    store: CampaignStore, files: list[_File], *, sink: str = "", max_leads: int = 25, source_root: Path | None = None
) -> dict[str, Any]:
    """Report call paths into a sensitive function that skip a check its other paths make."""
    graph = CallGraph((file.rel, "\n".join(file.lines), file.functions) for file in files)
    for payload in _cpg_payloads_from_store(store, source_root):
        graph.inject_cpg(payload)
    file_checks: dict[str, set[str]] = {}
    for file in files:  # router.use(requireAuth) covers the whole file
        used = re.findall(r"\.use\(([^)\n]*)", "\n".join(file.lines))
        file_checks[file.rel] = {name for args in used for name in re.findall(r"[A-Za-z_$][\w$]*", args) if _is_check(name)}
    callers: dict[int, list[Caller]] = defaultdict(list)
    named: dict[str, list[Caller]] = defaultdict(list)
    for fn in graph.functions:
        always = {name for name in fn.markers if _is_check(name)} | file_checks[fn.file]
        for label, (before, line) in fn.least_guarded(_is_check, by_label=True).items():
            target, item = graph.callees[id(fn)][label], (fn, before | always, line)
            if target is not fn:
                named[label.rpartition(".")[2]].append(item)
                if target is not None:
                    callers[id(target)].append(item)
        for extra in graph.extra_callees.get(id(fn), ()):
            if extra is not fn:
                item = (fn, always, fn.line)
                if not any(c is fn for c, _, _ in callers[id(extra)]):
                    callers[id(extra)].append(item)

    def checked_below(fn: Function, depth: int = 3) -> bool:
        """The operation, or one it delegates to, makes the check itself."""
        below = [(label.rpartition(".")[2], target) for label, target in graph.callees[id(fn)].items()]
        return any(_is_check(name) for name, _ in below) or (
            depth > 0
            and any(checked_below(c, depth - 1) for name, c in below if c is not None and c is not fn and _SENSITIVE_RE.match(name))
        )

    if sink:
        if sink not in named:
            raise ValueError(f"no function in this source calls {sink!r}")
        sinks = [(sink, named[sink])]
    else:
        sinks = [
            (fn.name, callers[id(fn)])
            for fn in sorted(graph.functions, key=lambda fn: (fn.name, fn.file, fn.line))
            if id(fn) in callers and _SENSITIVE_RE.match(fn.name) and not _is_check(fn.name) and not checked_below(fn)
        ]
    leads: list[dict[str, Any]] = []
    unresolved = sorted((name for name in graph.ambiguous if _SENSITIVE_RE.match(name)), key=lambda name: -graph.ambiguous[name])
    report: dict[str, Any] = {"sinksCompared": 0, "namesNotFollowed": unresolved[:20]}  # several definitions fit the call
    for name, start in sinks:
        paths, truncated = _call_paths(start, name, callers)
        if sink:
            report["paths"], report["pathsTruncated"] = paths, truncated
        if len(paths) < 2 or (not sink and len(paths) > _UTILITY_PATHS):
            continue
        report["sinksCompared"] += 1
        common = Counter(check for path in paths for check in path["checks"])
        bare = [path for path in paths if not path["checks"]]
        if not bare or not common:
            continue
        check, support = common.most_common(1)[0]
        if not sink and _READ_RE.match(name) and 2 * len(bare) > len(paths):
            continue  # reading is often fine for everyone: the check must be the usual case
        for path in bare:
            leads.append(
                {
                    "filePath": path["filePath"],
                    "startLine": path["line"],
                    "function": path["entry"],
                    "sink": name,
                    "chain": path["chain"],
                    "rule": check,
                    "checkedPaths": [p["chain"] for p in paths if p["checks"]][:5],
                    "summary": f"{path['entry']} reaches {name}() with no check; {support} of {len(paths)} paths call {check}() first",
                    "priority": 75 + min(15, int(20 * support / len(paths))),
                }
            )
    # An entry point that skips a check skips it for everything below: keep its shortest, strongest path.
    leads.sort(key=lambda item: (len(item["chain"]), -item["priority"]))
    first: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in leads:
        key = f"{item['function']}:{item['startLine']}" if item["function"] == "<anonymous>" else item["function"]
        first.setdefault((item["filePath"], key, item["rule"]), item)
    leads = sorted(first.values(), key=lambda item: (-item["priority"], item["filePath"], item["startLine"]))
    kept = [_lead(store, "unchecked-path", "P1", item, f"{item['filePath']}:{'>'.join(item['chain'])}") for item in leads[:max_leads]]
    return {**report, "leads": kept, "leadsDropped": len(leads) - len(kept)}


# ---------------------------------------------------------------------------
# Checked one object, used another
# ---------------------------------------------------------------------------

_REQUEST_PARTS = frozenset("req request ctx context params param query body headers args arg json form input data payload event".split())
_ID_WORDS = frozenset("id ids uuid guid key slug name ref number".split())
_SIDES = frozenset(
    "a b from to source target src dst dest destination origin old other another first second left right parent child current".split()
)
_ACTS_RE = re.compile(_SENSITIVE_RE.pattern.replace("|download|load|fetch|read|get", "|move|download"), re.IGNORECASE)
_READS_RE = re.compile(r"^_*(?:do|handle)?_?(?:get|load|read|fetch|find|lookup|query|select|retrieve|list|view|show)(?=[A-Z_])", re.IGNORECASE)
# Who acts, rather than what is acted on. A check of the visitor says nothing about which object is allowed.
_WHO = frozenset("user users me self session auth token admin actor viewer principal caller identity login credentials role permission".split())
_ROLE_WORDS = frozenset("admin auth authenticated login logged role roles permission permissions authenticate authorized".split())
_NEW_WORDS = frozenset("new next updated default created".split())
_COMPARES_RE = re.compile(r"[!=]==?|\b(?:equals?|includes|contains|belongs\w*|in)\b")


def _object_words(path: str) -> tuple[frozenset[str], frozenset[str]]:
    """What kind of thing ``path`` names, and which one: req.body.teamId is a team, the one from the body."""
    words = [word.lower() for word in _WORD_RE.findall(path)]
    last = {word.lower() for word in _WORD_RE.findall(path.rpartition(".")[2])}
    kind = {w for w in words if w not in _REQUEST_PARTS | _ID_WORDS | _SIDES and not w.isdigit()}
    named = kind & last or kind or (last & _ID_WORDS if set(words) & _REQUEST_PARTS else set())
    return frozenset(named), frozenset(w for w in words if w in _REQUEST_PARTS - {"req", "request", "ctx", "context"} | _SIDES or w.isdigit())


def _origins(fn: Function, path: str) -> set[str]:
    """``path`` and every object it was made from inside ``fn``."""
    seen: set[str] = set()
    todo = [path]
    while todo and len(seen) < 50:
        if (item := todo.pop()) not in seen:
            seen.add(item)
            todo += fn.derived.get(item, ())
            if "." in item:
                todo += fn.derived.get(item.split(".")[0], ())
    return seen


@dataclass(frozen=True)
class _Checked:
    at: int  # position among the calls of the function
    check: str
    path: str
    made: frozenset[str]  # the object and what it was made from
    shown: str  # the object as it came into the function


def _cpg_payloads_from_store(store: CampaignStore, source_root: Path | None = None) -> list[dict[str, Any]]:
    """Collect rich CPG / static-analysis payloads (edges, pointsTo, dataflowSlices) from DAG and disk exports."""
    payloads: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="observation"):
        payload = node.get("payload") or {}
        if payload.get("category") in {"cpg_evidence", "static_analysis"}:
            payloads.append(payload)

    candidates: list[Path] = []
    cpg_dir = store.root / "cpg"
    if cpg_dir.is_dir():
        candidates.extend(sorted(cpg_dir.glob("*.json"))[:16])
    if source_root is not None and (local_cpg := source_root / ".krineon-cpg.json").is_file():
        candidates.append(local_cpg)
    for path in candidates:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict):
            payloads.append(doc)
    return payloads


def _cpg_edges_from_store(store: CampaignStore, source_root: Path | None = None) -> list[tuple[str, str]]:
    """Extract ``(caller, callee)`` call-graph edges from CPG / static-analysis observations or disk exports."""
    edges: list[tuple[str, str]] = []
    for payload in _cpg_payloads_from_store(store, source_root):
        for pair in payload.get("edges") or ():
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] and pair[1]:
                edges.append((str(pair[0]), str(pair[1])))
            elif isinstance(pair, dict) and pair.get("caller") and pair.get("callee"):
                edges.append((str(pair["caller"]), str(pair["callee"])))
        if payload.get("caller") and payload.get("callee"):
            edges.append((str(payload["caller"]), str(payload["callee"])))
    return edges


def _mw_applies(fn: Function, prefix: str) -> bool:
    """True when route middleware mounted on ``prefix`` applies to ``fn``."""
    if not fn.route_path:
        return True
    base = re.sub(r"/:[^/]+|/\{[^}]+\}", "", prefix).rstrip("/")
    if not base:
        return True
    # Mounted sub-router routes are relative (e.g. '/:docId') OR prefixed with the same mount base.
    rpath = fn.route_path.strip()
    if rpath == base or rpath.startswith(base + "/") or rpath.startswith("/:") or rpath.startswith("/{"):
        return True
    return False


class _ObjectUse:
    """The objects that one function checks, and what it does with others."""

    def __init__(self, file: _File, fn: Function, middleware_checks: Iterable[tuple[Any, ...]] = ()) -> None:
        self.file, self.fn = file, fn
        self.checked: list[_Checked] = []
        self.mw_markers: set[str] = set()
        # Seed parent checks enforced by matching route middleware (same-file or cross-file mounted router).
        for entry in middleware_checks:
            check_name, route_params = entry[0], entry[1]
            prefix = str(entry[2]) if len(entry) > 2 else ""
            if _is_check(check_name) and _mw_applies(fn, prefix):
                self.mw_markers.add(check_name)
                for rparam in route_params:
                    rpath = f"req.params.{rparam}"
                    self.checked.append(_Checked(-1, check_name, rpath, frozenset({rpath}), rpath))
        for at, ((name, _, _), uses) in enumerate(zip(fn.calls, fn.uses)):
            if _is_check(name):
                for path in sorted(uses):
                    made = frozenset(_origins(fn, path))
                    self.checked.append(_Checked(at, name, path, made, self.shown(made, "")))

    def shown(self, origins: Iterable[str], default: str) -> str:
        # Prefer concrete request/ID origins over local DTO/wrapper variable names.
        concrete = [o for o in origins if o not in self.fn.derived]
        id_concrete = [o for o in concrete if self._is_id(o)]
        return min(id_concrete, default=min(concrete, default=default))

    @cached_property
    def text(self) -> str:
        return "\n".join(self.file.lines[max(0, self.fn.line - 1) : self.fn.end])

    def comes_in(self, path: str) -> bool:
        """The caller or the visitor chose it: a part of a request, or a parameter."""
        if "." in path:
            return bool({w.lower() for w in _WORD_RE.findall(path.rpartition(".")[0])} & _REQUEST_PARTS)
        return re.search(rf"\b{re.escape(path)}\b", re.split(r"\{\s*$|=>|:\s*$", self.text, maxsplit=1, flags=re.MULTILINE)[0]) is not None

    def other_of_same_kind(self, act: str, shown: str, checked: list[_Checked]) -> _Checked | None:
        """A checked object of the same kind as ``shown`` when every such object is clearly another one."""
        kind, which = _object_words(shown)
        rivals = []
        for one in checked:
            other_kind, other = _object_words(one.shown)
            origin = {w.lower() for w in _WORD_RE.findall(one.shown)}
            if kind and kind <= other_kind and kind & _WHO and origin & {"session", "current"}:
                # checkUserAccess(session.userId) is about that user. requireAdmin(session.userId) is about everybody.
                about = {w.lower() for w in _WORD_RE.findall(one.check)}
                rivals.append((one, "session" in origin and bool(about & kind) and not about & _ROLE_WORDS and bool(which)))
            elif kind and kind == other_kind:
                rivals.append((one, bool(which and other and which != other)))
            elif self._siblings(shown, one.shown, f"{one.check} {act}"):
                rivals.append((one, True))
        return rivals[-1][0] if rivals and all(differs for _, differs in rivals) else None

    def _siblings(self, one: str, two: str, calls: str) -> bool:
        """Two parameters such as alphaTeam and betaTeam, when the check or the action is about a team."""
        names = [[w.lower() for w in _WORD_RE.findall(name)] for name in (one, two)]
        names = [words[:-1] if words and words[-1] in _ID_WORDS else words for words in names]
        if "." in one + two or min(map(len, names)) < 2 or names[0][-1] != names[1][-1] or names[0] == names[1]:
            return False
        if names[0][-1] not in {w.lower() for w in _WORD_RE.findall(calls)}:
            return False
        return not {names[0][-1]} & _WHO and not set(names[0] + names[1]) & _NEW_WORDS and self.comes_in(one) and self.comes_in(two)

    def parent_of(
        self, at: int, path: str, shown: str, checked: list[_Checked], *, ignore_call_at: int | None = None
    ) -> _Checked | None:
        """The checked object when ``shown`` names something of another kind that nothing ties to it."""
        kind, _ = _object_words(shown)
        if not kind or not self._is_id(shown) or not self.comes_in(shown):
            return None
        parents = []
        for one in checked:
            parent, _ = _object_words(one.shown)
            if parent and not parent & (_WHO | kind) and self._is_id(one.shown) and self.comes_in(one.shown):
                parents.append((one, parent))
        if not parents or len(parents) != len([c for c in checked if not _object_words(c.shown)[0] & _WHO and _object_words(c.shown)[0]]):
            return None  # something else was checked as well, which may be what allows this
        origins = _origins(self.fn, path)
        for one, parent in parents:
            for call_idx, ((_, _, _), uses) in enumerate(zip(self.fn.calls, self.fn.uses)):
                if ignore_call_at is not None and call_idx == ignore_call_at:
                    continue
                made = [_origins(self.fn, use) for use in uses]
                if any(one.made & m for m in made) and any(path in m or shown in m or (origins - {path.split(".")[0]}) & m for m in made):
                    return None  # one call gets both, so it can tell whether they belong together
            words = "|".join(map(re.escape, parent))
            owned = re.compile(rf"(\w+)\s*[?!]?(?:\.|\[['\"])\s*_?(?:{words})", re.IGNORECASE)
            child_tokens = {path.split(".")[0].lower(), *kind} | {w.lower() for w in _WORD_RE.findall(shown) if w.lower() not in _REQUEST_PARTS | _ID_WORDS}
            parent_tokens = {one.path.split(".")[0].lower(), *parent} | {w.lower() for w in _WORD_RE.findall(one.shown) if w.lower() not in _REQUEST_PARTS | _ID_WORDS}
            for line in self.text.splitlines():
                if not _COMPARES_RE.search(line):
                    continue
                lhs_matches = [m[1].lower() for m in owned.finditer(line) if m[1].lower() not in _REQUEST_PARTS]
                if not lhs_matches:
                    continue
                line_words = {w.lower() for w in _WORD_RE.findall(line)}
                # Require the comparison line to mention a child-related variable (or loaded object) AND the parent variable/id.
                if (set(lhs_matches) & child_tokens or any(tok in line.lower() for tok in child_tokens if len(tok) >= 3)) and (
                    line_words & parent_tokens or one.path in line or one.shown in line
                ):
                    return None  # doc.workspaceId !== workspaceId
        named = {w.lower() for w in _WORD_RE.findall(" ".join(self.fn.labels[at].split(".")))}
        return parents[-1][0] if not named & set().union(*(parent for _, parent in parents)) else None

    @staticmethod
    def _is_id(path: str) -> bool:
        words = [w.lower() for w in _WORD_RE.findall(path)]
        return bool(words) and words[-1] in _ID_WORDS - {"name", "number", "ref"}


def _callee_ties_parent(file: _File | None, fn: Function, child_param: str, parent_param: str) -> bool:
    """True when ``fn`` enforces an ownership check or property comparison tying ``child_param`` to ``parent_param``."""
    if not parent_param:
        return False
    for (cname, _, _), uses in zip(fn.calls, fn.uses):
        has_child = any(child_param in _origins(fn, u) or u == child_param or u.startswith(f"{child_param}.") for u in uses)
        has_parent = any(parent_param in _origins(fn, u) or u == parent_param or u.startswith(f"{parent_param}.") for u in uses)
        # Only a check call or an actual mutating sink taking both IDs protects the operation;
        # an incidental read/log/cache lookup (_READS_RE) taking both does NOT protect a later delete(child).
        if has_child and has_parent and (_is_check(cname) or _ACTS_RE.match(cname)):
            return True
    if file is None:
        return False
    parent_words = {w.lower() for w in _WORD_RE.findall(parent_param) if w.lower() not in _ID_WORDS} | {parent_param.lower()}
    words_pat = "|".join(re.escape(w) for w in sorted(parent_words) if len(w) >= 3)
    if not words_pat:
        return False
    # Require an actual loaded-object ownership property check (e.g. doc.workspaceId !== workspaceId),
    # NOT mere presence checks like `if (docId !== "" && workspaceId !== "")`.
    owned_re = re.compile(rf"(\w+)\s*[?!]?(?:\.|->|\[['\"])\s*_?(?:{words_pat})", re.IGNORECASE)
    body_lines = file.lines[max(0, fn.line - 1) : fn.end]
    for line in body_lines:
        if not _COMPARES_RE.search(line):
            continue
        low = line.lower()
        lhs_objs = [m[1].lower() for m in owned_re.finditer(line) if m[1].lower() not in _REQUEST_PARTS]
        if lhs_objs and parent_param.lower() in low:
            return True
    return False


def _callee_returns_param(fn: Function, param_idx: int) -> bool:
    """True when ``fn.params[param_idx]`` flows into any returned expression of ``fn``."""
    if param_idx < 0 or param_idx >= len(fn.params) or not fn.returns_exprs:
        return False
    pname = fn.params[param_idx]
    for expr in fn.returns_exprs:
        if expr == pname or expr.startswith(f"{pname}.") or pname in _origins(fn, expr):
            return True
        for orig in _origins(fn, expr):
            if orig == pname or orig.startswith(f"{pname}."):
                return True
    return False


def _resolve_assigned_callee(graph: CallGraph, fn: Function, clabel: str) -> Function | None:
    callee = graph.callees.get(id(fn), {}).get(clabel)
    if callee is None:
        recv, _, cname = clabel.rpartition(".")
        callee = graph.resolve(fn.file, cname, recv, fn.owner)
        if callee is None and recv:
            impls = graph._resolve_interface(fn.file, cname, recv)
            if impls:
                callee = impls[0]
    return callee if callee is not fn else None


def _bind_call_args(
    target: Function,
    args: tuple[str, ...],
    kwargs: dict[str, str],
    *,
    cpg_slices: list[dict[str, Any]] | None = None,
    caller_name: str = "",
) -> list[tuple[int, str]]:
    """Map positional, keyword/option-bag, and CPG-slice call arguments to ``(target_param_idx, caller_expr)``."""
    bound: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def _push(idx: int, expr: str) -> None:
        if expr and 0 <= idx < len(target.params) and (idx, expr) not in seen:
            seen.add((idx, expr))
            bound.append((idx, expr))

    for cidx, arg in enumerate(args):
        if arg and cidx < len(target.params):
            _push(cidx, arg)
    param_pos = {p: i for i, p in enumerate(target.params)}
    for k, v in kwargs.items():
        if not v:
            continue
        if k in param_pos:
            _push(param_pos[k], v)
        elif len(target.params) == 1:
            # Target takes a single option-bag/DTO parameter (`opts`, `cmd`, `input`)
            _push(0, v)
    for sl in cpg_slices or ():
        if sl.get("caller") == caller_name and sl.get("callee") == target.name:
            src_p = str(sl.get("sourceParam") or "")
            tgt_p = str(sl.get("targetParam") or "")
            if src_p and tgt_p in param_pos:
                _push(param_pos[tgt_p], src_p)
            elif src_p and target.params:
                _push(0, src_p)
    return bound


def _compute_return_summaries(
    graph: CallGraph, file_map: dict[str, _File]
) -> tuple[dict[int, set[int]], dict[int, set[tuple[int, int]]]]:
    """Multi-hop fixpoint computation of parameter-to-return lineage and loader parent-verification pairs."""
    param_returns: dict[int, set[int]] = {}
    verified_pairs: dict[int, set[tuple[int, int]]] = {}
    for fn in graph.functions:
        param_returns[id(fn)] = {idx for idx in range(len(fn.params)) if _callee_returns_param(fn, idx)}
        vp: set[tuple[int, int]] = set()
        if len(fn.params) >= 2:
            fobj = file_map.get(fn.file)
            for ci in range(len(fn.params)):
                for pi in range(len(fn.params)):
                    if ci != pi and _callee_ties_parent(fobj, fn, fn.params[ci], fn.params[pi]):
                        vp.add((ci, pi))
        verified_pairs[id(fn)] = vp

    for _ in range(8):
        changed = False
        for fn in graph.functions:
            if not fn.assigned_calls:
                continue
            for lhs, (clabel, cargs) in fn.assigned_calls.items():
                callee = _resolve_assigned_callee(graph, fn, clabel)
                if callee is None:
                    continue
                ckw = fn.assigned_call_kwargs.get(lhs, {})
                bindings = _bind_call_args(callee, cargs, ckw, cpg_slices=graph.cpg_slices, caller_name=fn.name)
                ret_set = param_returns.get(id(callee), set())
                vp_set = verified_pairs.get(id(callee), set())
                # Propagate return taint into fn.derived[lhs]
                for tidx, arg_expr in bindings:
                    if tidx in ret_set:
                        origins = _origins(fn, arg_expr) - {lhs}
                        before_len = len(fn.derived.get(lhs, ()))
                        fn.derived.setdefault(lhs, set()).update(origins)
                        if len(fn.derived[lhs]) > before_len:
                            changed = True
                # If lhs flows into fn's return value, propagate transitive param->return and verified pairs!
                lhs_returned = any(lhs == r or r.startswith(f"{lhs}.") or lhs in _origins(fn, r) for r in fn.returns_exprs)
                if lhs_returned:
                    for pidx in range(len(fn.params)):
                        if pidx not in param_returns[id(fn)] and _callee_returns_param(fn, pidx):
                            param_returns[id(fn)].add(pidx)
                            changed = True
                    # Map callee verified pairs back to fn's parameters
                    by_tidx = {tidx: arg_expr for tidx, arg_expr in bindings}
                    for t_ci, t_pi in vp_set:
                        ca, pa = by_tidx.get(t_ci, ""), by_tidx.get(t_pi, "")
                        if not ca or not pa:
                            continue
                        for f_ci, f_cname in enumerate(fn.params):
                            if not (f_cname == ca or f_cname in _origins(fn, ca)):
                                continue
                            for f_pi, f_pname in enumerate(fn.params):
                                if f_ci != f_pi and (f_pname == pa or f_pname in _origins(fn, pa)):
                                    if (f_ci, f_pi) not in verified_pairs[id(fn)]:
                                        verified_pairs[id(fn)].add((f_ci, f_pi))
                                        changed = True
        if not changed:
            break
    return param_returns, verified_pairs


def _propagate_return_taint(
    graph: CallGraph,
    file_map: dict[str, _File],
    fn: Function,
    param_returns: dict[int, set[int]] | None = None,
    verified_pairs: dict[int, set[tuple[int, int]]] | None = None,
) -> set[str]:
    """Wire multi-hop upward return-value dataflow from assigned helper calls into ``fn.derived``.

    Returns the set of local variable names verified to tie child and parent inside their loader chain.
    """
    if param_returns is None or verified_pairs is None:
        param_returns, verified_pairs = _compute_return_summaries(graph, file_map)
    verified_locals: set[str] = set()
    for lhs, (clabel, cargs) in fn.assigned_calls.items():
        callee = _resolve_assigned_callee(graph, fn, clabel)
        if callee is None:
            continue
        ckw = fn.assigned_call_kwargs.get(lhs, {})
        bindings = _bind_call_args(callee, cargs, ckw, cpg_slices=graph.cpg_slices, caller_name=fn.name)
        bound_indices = {tidx for tidx, _ in bindings}
        if any(ci in bound_indices and pi in bound_indices for ci, pi in verified_pairs.get(id(callee), ())):
            verified_locals.add(lhs)
        for tidx, arg in bindings:
            if tidx in param_returns.get(id(callee), ()):
                arg_origins = _origins(fn, arg)
                fn.derived.setdefault(lhs, set()).update(arg_origins - {lhs})
    return verified_locals


def _interproc_sinks(
    graph: CallGraph,
    file_map: dict[str, _File],
    start: Function,
    param_idx: int,
    *,
    parent_idx: int | None = None,
    max_depth: int = 10,
) -> list[tuple[Function, str, int, bool, list[str]]]:
    """Follow parameter ``param_idx`` (and optional passed ``parent_idx``) down through callees, kwargs, DTOs, CPG slices, & callbacks."""
    found: list[tuple[Function, str, int, bool, list[str]]] = []
    visited: set[tuple[int, int, int | None]] = set()
    stack: list[tuple[Function, int, int | None, list[str]]] = [(start, param_idx, parent_idx, [start.name])]
    while stack:
        fn, pidx, par_idx, chain = stack.pop()
        if pidx < 0 or pidx >= len(fn.params) or (id(fn), pidx, par_idx) in visited or len(chain) > max_depth:
            continue
        visited.add((id(fn), pidx, par_idx))
        pname = fn.params[pidx]
        par_name = fn.params[par_idx] if par_idx is not None and 0 <= par_idx < len(fn.params) else ""
        # If this callee actually ties the child to the passed parent ID, this path is protected!
        if par_name and _callee_ties_parent(file_map.get(fn.file), fn, pname, par_name):
            continue
        kwargs_list = fn.call_kwargs if len(fn.call_kwargs) == len(fn.calls) else [{} for _ in fn.calls]
        for at, ((cname, cline, _), uses, label, args, kwargs) in enumerate(zip(fn.calls, fn.uses, fn.labels, fn.call_args, kwargs_list)):
            if _is_check(cname):
                continue
            def _carries(expr: str, target_p: str) -> bool:
                if not expr or not target_p:
                    return False
                if expr == target_p or expr.startswith(f"{target_p}."):
                    return True
                origs = _origins(fn, expr)
                return target_p in origs or any(o.startswith(f"{target_p}.") for o in origs)

            origins_hit = any(_carries(u, pname) for u in uses) or any(_carries(v, pname) for v in kwargs.values())
            if not origins_hit:
                continue
            reads = _READS_RE.match(cname) is not None
            if reads or _ACTS_RE.match(cname):
                callee_checked = any(
                    _is_check(cn) and any(_carries(cu, pname) for cu in cuses)
                    for (cn, _, _), cuses in zip(fn.calls, fn.uses)
                )
                sink_gets_parent = bool(
                    par_name and (any(_carries(u, par_name) for u in uses) or any(_carries(v, par_name) for v in kwargs.values()))
                )
                if not callee_checked and not sink_gets_parent:
                    found.append((fn, cname, cline, reads, [*chain, cname]))
            # Continue down to resolved callees, interface impls, CPG edges, AND HOF callbacks at this call site!
            direct_target = graph.callees.get(id(fn), {}).get(label)
            cb_targets = graph.callback_edges.get(id(fn), {}).get(at, [])
            injected_targets = graph.injected_callees.get(id(fn), ())
            named_targets = [
                t
                for t in (direct_target, *graph.extra_callees.get(id(fn), ()))
                if t is not None and t is not fn and (t.name == cname or label.endswith(f".{t.name}"))
            ]
            # Positional + keyword/option-bag + CPG-slice argument binding for every resolved callee
            for target in named_targets:
                bindings = _bind_call_args(target, args, kwargs, cpg_slices=graph.cpg_slices, caller_name=fn.name)
                next_par_idx = next((ti for ti, expr in bindings if par_name and _carries(expr, par_name)), None)
                for ti, expr in bindings:
                    if _carries(expr, pname):
                        stack.append((target, ti, next_par_idx, [*chain, target.name]))
            # HOF callback edge: e.g. withTx(purgeRecord, docId, workspaceId)
            next_pos_par = next((i for i, a in enumerate(args) if par_name and _carries(a, par_name)), None)
            for cidx, arg in enumerate(args):
                if not _carries(arg, pname):
                    continue
                for cb in cb_targets:
                    if arg == cb.name or arg.endswith(f".{cb.name}"):
                        continue
                    cb_pos = next((i for i, a in enumerate(args) if a == cb.name or a.endswith(f".{cb.name}")), -1)
                    cb_arg_idx = (cidx - 1) if (0 <= cb_pos < cidx) else cidx
                    cb_par_idx = (
                        (next_pos_par - 1)
                        if (next_pos_par is not None and 0 <= cb_pos < next_pos_par)
                        else next_pos_par
                    )
                    stack.append((cb, cb_arg_idx, cb_par_idx, [*chain, cb.name]))
                for inj in injected_targets:
                    if inj not in named_targets and inj.params:
                        inj_bindings = _bind_call_args(inj, args, kwargs, cpg_slices=graph.cpg_slices, caller_name=fn.name)
                        inj_par = next((ti for ti, ex in inj_bindings if par_name and _carries(ex, par_name)), None)
                        matched_inj = [ti for ti, ex in inj_bindings if _carries(ex, pname)]
                        for ti in matched_inj or [cidx if cidx < len(inj.params) else 0]:
                            stack.append((inj, ti, inj_par, [*chain, inj.name]))
        # Also follow explicit CPG dataflowSlices originating from fn's parameter even when call syntax was dynamic/indirect
        for sl in graph.cpg_slices:
            if sl.get("caller") != fn.name:
                continue
            src_p = str(sl.get("sourceParam") or "")
            if src_p and src_p != pname and not src_p.startswith(f"{pname}."):
                continue
            for tgt in graph.defined.get(str(sl.get("callee") or ""), ()):
                if tgt is fn or not tgt.params:
                    continue
                tgt_p = str(sl.get("targetParam") or "")
                ti = tgt.params.index(tgt_p) if tgt_p in tgt.params else 0
                stack.append((tgt, ti, None, [*chain, tgt.name]))
    return found


def compare_objects(
    store: CampaignStore, files: list[_File], *, max_leads: int = 25, source_root: Path | None = None
) -> dict[str, Any]:
    """Report functions that check one object and then use another (directly or across callees/callbacks/DTOs/returns)."""
    graph = CallGraph((file.rel, "\n".join(file.lines), file.functions) for file in files)
    for payload in _cpg_payloads_from_store(store, source_root):
        graph.inject_cpg(payload)
    file_map = {file.rel: file for file in files}
    param_returns, verified_pairs = _compute_return_summaries(graph, file_map)
    leads: list[dict[str, Any]] = []
    for file, fn in ((file, fn) for file in files for fn in file.functions if any(fn.uses)):
        verified_locals = _propagate_return_taint(graph, file_map, fn, param_returns, verified_pairs)
        mw_checks = graph.middleware_checks.get(file.rel, ()) if (fn.handler or not fn.owner) else ()
        objects = _ObjectUse(file, fn, mw_checks)
        if not objects.checked:
            continue
        kwargs_list = fn.call_kwargs if len(fn.call_kwargs) == len(fn.calls) else [{} for _ in fn.calls]
        for at, ((name, line, _), uses, before, label, args, kwargs) in enumerate(
            zip(fn.calls, fn.uses, fn.before, fn.labels, fn.call_args, kwargs_list)
        ):
            # Use CFG dominance (`before`, entry markers, or matching route middleware checks).
            earlier = [
                one
                for one in objects.checked
                if one.at < at and (one.check in before or one.check in fn.markers or one.check in objects.mw_markers)
            ]
            if not earlier or _is_check(name):
                continue
            reads = _READS_RE.match(name) is not None
            is_direct_sink = reads or _ACTS_RE.match(name)
            direct_emitted = False
            if is_direct_sink:
                for path in sorted(uses):
                    if "$this$" in path or "_u24" in path or path.split(".")[0] in verified_locals:
                        continue  # a decompiler made this name up, or its loader verified parent ownership
                    origins = _origins(fn, path)
                    # What was read may still be checked afterwards, before it is given to anybody.
                    if any(path in one.made or one.path in origins for one in (objects.checked if reads else earlier)):
                        continue  # the check covers this object, or one that it was made from
                    shown = objects.shown(origins, path)
                    other, parent = objects.other_of_same_kind(name, shown, earlier), False
                    if other is None:
                        other, parent = objects.parent_of(at, path, shown, earlier), True
                    if other is None:
                        continue
                    leads.append(
                        {
                            "filePath": fn.file,
                            "startLine": line,
                            "function": fn.name,
                            "sink": name,
                            "rule": other.check,
                            "checked": other.shown,
                            "used": shown,
                            "summary": f"{fn.name} calls {other.check}() for {other.shown}, then {name}() for {shown}"
                            + (", and nothing ties the two together" if parent else ""),
                            "priority": (60 if parent else 80) - (10 if reads else 0),
                        }
                    )
                    direct_emitted = True
                    break
                if direct_emitted:
                    continue
                # If this call resolved to a defined function in the codebase (e.g., purge_leaf(doc_id=..., workspace_id=...)),
                # fall through to inter-procedural analysis so we verify whether the callee actually enforces the parent ID!

            # Inter-procedural propagation (direct callees, interface impls, CPG edges, AND HOF callbacks).
            direct_target = graph.callees.get(id(fn), {}).get(label)
            cb_targets = graph.callback_edges.get(id(fn), {}).get(at, [])
            injected_targets = graph.injected_callees.get(id(fn), ())
            named_targets = [
                t
                for t in (direct_target, *graph.extra_callees.get(id(fn), ()))
                if t is not None and t is not fn and (t.name == name or label.endswith(f".{t.name}"))
            ]
            if not named_targets and not cb_targets and not injected_targets:
                continue
            # Build (arg_expr, target, target_param_idx, target_parent_idx) tuples across positional, keyword/option-bag, callbacks & CPG edges!
            dispatches: list[tuple[str, Function, int, int | None]] = []
            for target in named_targets:
                bindings = _bind_call_args(target, args, kwargs, cpg_slices=graph.cpg_slices, caller_name=fn.name)
                t_par_idx = next(
                    (ti for ti, ex in bindings if any(ex in one.made or one.path in _origins(fn, ex) for one in earlier)),
                    None,
                )
                for ti, ex in bindings:
                    dispatches.append((ex, target, ti, t_par_idx))
            passed_parent_idx: int | None = None
            for p_idx, p_arg in enumerate(args):
                if p_arg and any(p_arg in one.made or one.path in _origins(fn, p_arg) for one in earlier):
                    passed_parent_idx = p_idx
                    break
            for cidx, arg in enumerate(args):
                if not arg:
                    continue
                for cb in cb_targets:
                    if arg != cb.name and not arg.endswith(f".{cb.name}"):
                        cb_pos = next((i for i, a in enumerate(args) if a == cb.name or a.endswith(f".{cb.name}")), -1)
                        cb_idx = (cidx - 1) if (0 <= cb_pos < cidx) else cidx
                        cb_par_idx = (
                            (passed_parent_idx - 1)
                            if (passed_parent_idx is not None and 0 <= cb_pos < passed_parent_idx)
                            else passed_parent_idx
                        )
                        dispatches.append((arg, cb, cb_idx, cb_par_idx))
                for inj in injected_targets:
                    if inj not in named_targets and inj.params:
                        inj_bindings = _bind_call_args(inj, args, kwargs, cpg_slices=graph.cpg_slices, caller_name=fn.name)
                        inj_par = next(
                            (ti for ti, ex in inj_bindings if any(ex in one.made or one.path in _origins(fn, ex) for one in earlier)),
                            passed_parent_idx if (passed_parent_idx is not None and passed_parent_idx < len(inj.params)) else None,
                        )
                        matched = [(ti, ex) for ti, ex in inj_bindings if ex == arg]
                        if matched:
                            for ti, ex in matched:
                                dispatches.append((ex, inj, ti, inj_par))
                        else:
                            dispatches.append((arg, inj, cidx if cidx < len(inj.params) else 0, inj_par))

            emitted_for_call = False
            for arg, target, target_arg_idx, target_par_idx in dispatches:
                if emitted_for_call or not arg or "$this$" in arg or "_u24" in arg or arg.split(".")[0] in verified_locals:
                    continue
                origins = _origins(fn, arg)
                if any(arg in one.made or one.path in origins for one in earlier):
                    continue
                shown = objects.shown(origins, arg)
                for sink_fn, sink_name, sink_line, sink_reads, chain in _interproc_sinks(
                    graph, file_map, target, target_arg_idx, parent_idx=target_par_idx
                ):
                    other, parent = objects.other_of_same_kind(sink_name, shown, earlier), False
                    if other is None:
                        other, parent = objects.parent_of(at, arg, shown, earlier, ignore_call_at=at), True
                    if other is None:
                        continue
                    leads.append(
                        {
                            "filePath": fn.file,
                            "startLine": line,
                            "function": fn.name,
                            "sink": sink_name,
                            "sinkFile": sink_fn.file,
                            "sinkLine": sink_line,
                            "chain": [fn.name, *chain],
                            "rule": other.check,
                            "checked": other.shown,
                            "used": shown,
                            "summary": f"{fn.name} calls {other.check}() for {other.shown}, then reaches {sink_name}() via {' -> '.join(chain)} for {shown}"
                            + (", and nothing ties the two together" if parent else ""),
                            "priority": (65 if parent else 80) - (10 if sink_reads else 0),
                        }
                    )
                    emitted_for_call = True
                    break
    leads.sort(key=lambda item: (-item["priority"], item["filePath"], item["startLine"]))
    kept = [_lead(store, "checked-other-object", "P1", item, f"{item['filePath']}:{item['function']}:{item['summary']}") for item in leads[:max_leads]]
    return {"leads": kept, "leadsDropped": len(leads) - len(kept)}


# ---------------------------------------------------------------------------
# Multi-line semantic checks (SQL precedence, SAML XSW, OAuth PKCE, ledgers, crypto)
# ---------------------------------------------------------------------------

_SQL_OR_PRECEDENCE_RE = re.compile(
    r"""(?is)\bWHERE\b(?![^;]*\([^()]*\bOR\b[^()]*\))[^;]{0,240}\bOR\b[^;]{0,200}\bAND\b[^;]{0,120}\b(?:tenant|org|workspace|account|owner)_?id\b"""
)
_SAML_XSW_RE = re.compile(
    r"""(?is)(?:(?:findall|xpath|selectNodes)\(\s*['"][^'"]*(?://|\.//)Assertion\b[^'"]*['"]|getElementsByTagName(?:NS)?\(\s*['"][^'"]*Assertion['"])"""
)
_SAML_XSW_SAFE_RE = re.compile(r"(?i)Reference[^>]*URI|@ID\s*=|getElementById|signed_?elements|verified_?assertion|canonicaliz")
_PKCE_DOWNGRADE_RE = re.compile(
    r"""(?is)code_challenge_method[^;\n]{0,80}['"]plain['"]|if\s*\(?\s*(?:\w+\.)*code_challenge\b[^)\n]*\)?\s*[:{](?![^}]{0,240}require_?pkce)"""
)
_LEDGER_FLOAT_RE = re.compile(
    r"""(?is)\b(?:balance|credit|debit|amount|ledger|transfer|wallet)\b.{0,220}\b(?:parseFloat|float\(|Math\.(?:floor|round)|Number\()"""
)
_LEDGER_SAFE_RE = re.compile(r"(?i)\b(?:Decimal|BigDecimal|BigInt|cents|minor_?units|dinero|decimal\.js)\b")
_AEAD_STATIC_NONCE_RE = re.compile(
    r"""(?is)(?:AESGCM|ChaCha20Poly1305|aes-(?:128|192|256)-gcm|chacha20-poly1305).{0,260}(?:nonce|iv)\s*[:=]\s*(?:b?['"](?:\\x00|0){6,}['"]|b?['"](?:\\x00|0){1,4}['"]\s*\*\s*\d+|bytes\(\d+\)|Buffer\.alloc\(\d+\)|new Uint8Array\(\d+\))"""
)
_PADDING_ORACLE_RE = re.compile(
    r"""(?is)(?:AES\.MODE_CBC|aes-\d+-cbc|PKCS5Padding|PKCS7).{0,400}(?:BadPadding|InvalidPadding|padding error|invalid padding).{0,240}(?:return|res\.status|Response|raise\s+HTTP)"""
)
_ORM_FILTER_INJ_RE = re.compile(
    r"""(?is)(?:\bwhere\s*:\s*(?:\{\s*\.\.\.\s*)?(?:req|request)\.(?:body|query|params)\b|\.(?:findOne|findMany|findFirst|find|deleteMany|updateMany)\(\s*(?:req|request)\.(?:body|query)\b|\.filter\(\s*\*\*\s*(?:req|request)\.(?:json|data|args|GET|POST|query_params)\b)"""
)
_ORM_FILTER_SAFE_RE = re.compile(r"(?i)\b(?:zod|joi|yup|pydantic|BaseModel|allowlist|allowed_?fields|pick\(|validateFilter)\b")


def scan_multiline_semantics(
    store: CampaignStore, files: list[_File], *, patterns: Iterable[str] = (), max_leads: int = 25
) -> dict[str, Any]:
    """Multi-line/function-body semantic checks beyond single-line regex SIGNALS."""
    wanted = set(patterns) or set(PATTERNS)
    checks: list[tuple[str, str, re.Pattern[str], re.Pattern[str] | None, str, int]] = [
        (
            "P1",
            "sql-or-precedence-bypass",
            _SQL_OR_PRECEDENCE_RE,
            None,
            "Multi-line SQL WHERE combines OR with AND tenant_id without parentheses; operator precedence may bypass tenant isolation.",
            80,
        ),
        (
            "P4",
            "saml-xsw-unanchored-xpath",
            _SAML_XSW_RE,
            _SAML_XSW_SAFE_RE,
            "SAML assertion lookup uses unanchored XPath/tag search without binding to the signed Reference URI/ID (XML Signature Wrapping).",
            80,
        ),
        (
            "P4",
            "oauth-pkce-downgrade",
            _PKCE_DOWNGRADE_RE,
            re.compile(r"(?i)S256_only|reject_?plain|require_?pkce"),
            "OAuth PKCE handler accepts 'plain' method or skips verifier enforcement when code_challenge is omitted.",
            75,
        ),
        (
            "P15",
            "ledger-precision-or-rounding",
            _LEDGER_FLOAT_RE,
            _LEDGER_SAFE_RE,
            "Financial balance/transfer logic uses binary floating-point or truncation arithmetic instead of exact Decimal/minor units.",
            65,
        ),
        (
            "P4",
            "crypto-nonce-reuse-or-padding",
            _AEAD_STATIC_NONCE_RE,
            None,
            "AEAD cipher uses a constant or zero-filled nonce/IV; nonce reuse breaks confidentiality and authenticity.",
            85,
        ),
        (
            "P4",
            "crypto-nonce-reuse-or-padding",
            _PADDING_ORACLE_RE,
            re.compile(r"(?i)hmac|encrypt-?then-?mac|compare_digest|timingSafeEqual"),
            "CBC decryption surfaces a distinct padding error to callers without authenticated encryption (padding oracle).",
            80,
        ),
        (
            "P2",
            "orm-filter-object-injection",
            _ORM_FILTER_INJ_RE,
            _ORM_FILTER_SAFE_RE,
            "Unvalidated request body/query object is passed directly into an ORM filter/where clause (relation-prefix leak or query operator injection).",
            80,
        ),
    ]
    leads: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int]] = set()
    for file in files:
        if Path(file.rel).suffix.lower() not in _CODE:
            continue
        text = "\n".join(file.lines)
        for pattern, rule, regex, safe_re, summary, priority in checks:
            if pattern not in wanted:
                continue
            for match in regex.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                fn_name, scope = file.scope(line_no)
                if safe_re and safe_re.search(scope):
                    continue
                key_t = (file.rel, rule, line_no)
                if key_t in seen_keys:
                    continue
                seen_keys.add(key_t)
                item = {
                    "filePath": file.rel,
                    "startLine": line_no,
                    "function": fn_name,
                    "snippet": " ".join(match.group(0).split())[:200],
                    "summary": summary,
                    "priority": priority,
                }
                leads.append(_lead(store, rule, pattern, item, f"{file.rel}:{rule}:{line_no}"))
                if len(leads) >= max_leads:
                    break
    return {"leads": leads[:max_leads]}


# ---------------------------------------------------------------------------
# Variants of a known location
# ---------------------------------------------------------------------------


def _seed_location(store: CampaignStore, like: str) -> tuple[str, int]:
    node = get_node(store.conn, like)
    if node is not None:
        payload = node.get("payload") or {}
        if not payload.get("filePath") or not payload.get("startLine"):
            raise ValueError(f"{like} has no file and line to start from")
        return str(payload["filePath"]), int(payload["startLine"])
    rel, _, line = like.rpartition(":")
    if not rel or not line.isdigit():
        raise ValueError("--like takes FILE:LINE or the ID of a lead that has a location")
    return rel.removeprefix("./"), int(line)


def find_variants(store: CampaignStore, files: list[_File], like: str, *, max_leads: int = 25) -> dict[str, Any]:
    """Rank functions by the distinctive calls they share with the function at ``like``."""
    rel, line = _seed_location(store, like)
    file = next((f for f in files if f.rel == rel), None)
    if file is None:
        raise ValueError(f"{rel} is not a source file in this scan")
    seed = file.enclosing(line)
    if seed is None:
        raise ValueError(f"{rel}:{line} is not inside a function Krineon can parse")
    functions = [fn for f in files for fn in f.functions]
    frequency = Counter(name for fn in functions for name in {c for c, _, _ in fn.calls})
    weight = {name: math.log((1 + len(functions)) / count) for name, count in frequency.items()}
    wanted = {name for name, _, _ in seed.calls}
    on_line = {name for name, at, _ in seed.calls if at == line}
    total = sum(weight[name] for name in wanted) or 1.0
    ranked: list[tuple[float, Function, set[str]]] = []
    for fn in functions:
        shared = wanted & {name for name, _, _ in fn.calls}
        score = sum(weight[name] for name in shared) / total
        # Sharing the call on the reported line is the strongest sign. Otherwise most of the function must match.
        if fn is not seed and ((on_line & shared) or score >= 0.5):
            ranked.append((score + (1.0 if on_line & shared else 0.0), fn, shared))
    ranked.sort(key=lambda item: (-item[0], item[1].file, item[1].line))
    leads: list[dict[str, Any]] = []
    for score, fn, shared in ranked[:max_leads]:
        checks = sorted({name for name, _, _ in fn.calls if _GUARD_RE.search(name)})
        at = next((at for name, at, _ in fn.calls if name in (on_line & shared or shared)), fn.line)
        item = {
            "filePath": fn.file,
            "startLine": at,
            "function": fn.name,
            "variantOf": f"{rel}:{line}",
            "sharedCalls": sorted(shared, key=lambda name: -weight[name])[:8],
            "checks": checks,
            "similarity": round(score, 2),
            "summary": f"{fn.name} shares {len(shared)} call(s) with {seed.name}; "
            + (f"it calls {', '.join(checks[:3])}" if checks else "no check was found in it"),
            "priority": 60 if checks else 75,
        }
        leads.append(_lead(store, "variant-of", "", item, f"{rel}:{seed.name}:{fn.file}:{fn.name}:{fn.line}"))
    return {
        "seed": {"filePath": rel, "line": line, "function": seed.name, "calls": sorted(wanted)},
        "leads": leads,
        "leadsDropped": max(0, len(ranked) - max_leads),
    }


def run_variants(
    store: CampaignStore,
    source_root: Path,
    *,
    patterns: Iterable[str] = (),
    sink: str = "",
    like: str = "",
    max_per_pattern: int = 15,
    max_leads: int = 25,
) -> dict[str, Any]:
    root = source_root.expanduser().resolve()
    files, skipped = _load(store, root)
    base = {
        "stage": "variants",
        "filesScanned": len(files),
        "functions": sum(len(f.functions) for f in files),
        "filesSkipped": len(skipped),
        "skippedFiles": skipped[:40],
    }
    if like:
        return {**base, **find_variants(store, files, like, max_leads=max_leads)}
    if sink:
        return {**base, **compare_paths(store, files, sink=sink, max_leads=max_leads, source_root=root)}
    chosen = list(patterns)
    leads, guarded, summary = scan_patterns(store, files, patterns=chosen, max_per_pattern=max_per_pattern)
    result = {**base, "patterns": summary, "leads": leads, "guardedLeads": guarded}
    sem = scan_multiline_semantics(store, files, patterns=chosen, max_leads=max_leads)
    if sem["leads"]:
        result["semanticChecks"] = sem
    if not chosen or "P1" in chosen:
        result["pathComparison"] = compare_paths(store, files, max_leads=max_leads, source_root=root)
        result["otherObject"] = compare_objects(store, files, max_leads=max_leads, source_root=root)
    return result
