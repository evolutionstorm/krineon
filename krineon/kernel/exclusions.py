"""Mechanical finding exclusion rules for the Proof Kernel TCB.

Unconditionally rejects two out-of-scope finding classes across target
registration, hermetic verification, policy sign-off, pre-pass scanning, and
report export:
  1. ``requires-untrusted-code-clone-or-download`` — findings that require a
     user or developer to clone, download, unpack, or check out untrusted code
     or an untrusted repository.
  2. ``impacts-only-dev-server`` — findings that impact only a development
     server, hot-reload/HMR listener, or development-only runtime endpoint.

This module is part of the Trusted Computing Base (TCB) and MUST NEVER import
anything from legacy ``scripts/``.
"""

from __future__ import annotations

import json
import re
import shlex
from enum import Enum
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse


class RejectionCode(str, Enum):
    """Canonical non-waivable finding rejection classes."""

    REQUIRES_UNTRUSTED_CODE = "requires-untrusted-code-clone-or-download"
    DEV_SERVER_ONLY = "impacts-only-dev-server"


_UNTRUSTED_CODE_BOOL_KEYS = frozenset(
    {
        "requiresUntrustedCode",
        "requires_untrusted_code",
        "requiresUntrustedClone",
        "requires_untrusted_clone",
        "requiresCloneOrDownload",
        "requires_clone_or_download",
        "requiresUserClone",
        "requires_user_clone",
        "requiresUserDownload",
        "requires_user_download",
        "untrustedCodeRequired",
        "untrusted_code_required",
        "untrustedRepoRequired",
        "untrusted_repo_required",
    }
)

_DEV_SERVER_BOOL_KEYS = frozenset(
    {
        "devServerOnly",
        "dev_server_only",
        "impactsOnlyDevServer",
        "impacts_only_dev_server",
        "developmentServerOnly",
        "development_server_only",
        "devOnly",
        "dev_only",
    }
)

_DEV_SERVER_MODE_KEYS = frozenset(
    {
        "deploymentMode",
        "deployment_mode",
        "runtimeMode",
        "runtime_mode",
        "serverMode",
        "server_mode",
        "environment",
        "entrypointKind",
        "entrypoint_kind",
        "targetEnvironment",
        "target_environment",
    }
)

_DEV_SERVER_MODE_VALUES = frozenset(
    {
        "dev-server",
        "dev_server",
        "development-server",
        "development_server",
        "dev-only",
        "dev_only",
        "devserver",
        "hmr",
        "hot-reload",
        "development-only",
        "development_only",
    }
)

_TEXT_METADATA_KEYS = (
    "preconditions",
    "userPrecondition",
    "user_precondition",
    "attackPrecondition",
    "attack_precondition",
    "userInteraction",
    "user_interaction",
    "attackModel",
    "attack_model",
    "threatModel",
    "threat_model",
    "impactScope",
    "impact_scope",
    "notes",
    "summary",
    "description",
)

_COMMAND_METADATA_KEYS = (
    "entrypoint",
    "serverCommand",
    "server_command",
    "startCommand",
    "start_command",
    "userCommand",
    "user_command",
    "reproCommand",
    "repro_command",
)

# Internal HTTP endpoints that exist strictly on development / HMR servers.
DEV_SERVER_PATH_PREFIXES: tuple[str, ...] = (
    "/@vite/",
    "/@fs/",
    "/@id/",
    "/@react-refresh",
    "/__vite_ping",
    "/__webpack_hmr",
    "/_next/webpack-hmr",
    "/__open-in-editor",
    "/sockjs-node",
    "/webpack-dev-server",
)

_DEV_SERVER_DIR_PARTS = frozenset(
    {
        "dev-server",
        "dev_server",
        "devserver",
        "webpack-dev-server",
        "hmr-server",
        "hmr_server",
    }
)

_DEV_SERVER_FILENAME_RE = re.compile(
    r"^(?:dev[-_]?server|webpack[-_.]dev[-_.]server|hmr[-_]?server)\.[A-Za-z0-9]+$"
    r"|^webpack\.dev\.[cm]?[jt]s$"
    r"|^vite\.dev\.config\.[cm]?[jt]s$",
    re.IGNORECASE,
)

_CLAUSE_SPLIT_RE = re.compile(r"[.;!?\n]+|,\s+(?=(?:not|no|never|without|does\s+not|doesn't|but)\b)", re.IGNORECASE)

_NEGATION_RE = re.compile(
    r"\b(?:not|no|never|without|does\s+not|doesn't|do\s+not|don't|did\s+not|didn't|"
    r"cannot|can't|neither|nor|unlike|excludes?|rejects?|prohibits?|non)\b",
    re.IGNORECASE,
)

_UNTRUSTED_CODE_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:require[sd]?|need[sd]?|must|victim|user|developer)\b[^.;\n]{0,60}"
        r"\b(?:clone[sd]?|cloning|download[sed]*|downloading|fetch(?:es|ing)?|"
        r"pull(?:s|ing)?|check(?:ing)?\s*out|unpack(?:s|ing)?)\b[^.;\n]{0,50}"
        r"\b(?:untrusted|malicious|attacker(?:-(?:controlled|supplied|crafted))?|third-party)\s+"
        r"(?:code(?:base)?|repo(?:sitory|s)?|project|workspace|package|source|archive|branch|plugin|template)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:clone[sd]?|cloning|download[sed]*|downloading)\s+(?:an?\s+)?"
        r"(?:untrusted|malicious|attacker(?:-(?:controlled|supplied|crafted))?)\s+"
        r"(?:code(?:base)?|repo(?:sitory|s)?|project|workspace|package|source|archive)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:untrusted|malicious)\s+(?:git\s+)?(?:repo(?:sitory)?|codebase|project|workspace)\s+"
        r"(?:clone|download)\b",
        re.IGNORECASE,
    ),
)

_DEV_SERVER_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:impacts?|affects?|applies\s+to|limited\s+to|restricted\s+to|"
        r"works?|triggers?|reproduc(?:es|ible)|present|exists?|reachable)\s+"
        r"(?:(?:in|on|via|through)\s+)?only\s+(?:the\s+|a\s+|in\s+the\s+|on\s+the\s+|in\s+|on\s+)?"
        r"(?:local\s+)?(?:dev(?:elopment)?[\s-]*server|hmr\s+server)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bonly\s+(?:impacts?|affects?|works?\s+(?:in|on|against)|triggers?\s+(?:in|on|against)|"
        r"reproduc(?:es|ible)\s+(?:in|on|against)|reachable\s+(?:in|on|via))\s+(?:the\s+|a\s+)?"
        r"(?:local\s+)?(?:(?:vite|next|webpack|parcel|nuxt)\s+)?(?:dev(?:elopment)?[\s-]*server|hmr\s+server)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:dev(?:elopment)?[\s-]*server[\s-]*only|only[\s-]+dev(?:elopment)?[\s-]*server)\b",
        re.IGNORECASE,
    ),
)

_RELOAD_CAPABLE_SERVERS = frozenset(
    {"uvicorn", "gunicorn", "hypercorn", "flask", "fastapi", "starlette", "sanic", "quart"}
)

_DEV_SUBCOMMAND_TOOLS = frozenset(
    {"next", "nuxt", "astro", "remix", "svelte-kit", "wrangler", "storybook", "vite"}
)

_JS_PACKAGE_MANAGERS = frozenset({"npm", "yarn", "pnpm", "bun"})


def _normalize_token(token: str) -> str:
    return PurePosixPath(token.replace("\\", "/")).name.lower()


def _is_truthy_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return False


def _add_reason(
    reasons: list[dict[str, str]],
    seen: set[tuple[str, str]],
    code: RejectionCode,
    detail: str,
) -> None:
    key = (code.value, detail)
    if key not in seen:
        seen.add(key)
        reasons.append({"code": code.value, "detail": detail})


def is_dev_server_only_path(rel_path: str) -> bool:
    """Return True when a repository-relative source path is dev-server-only."""
    posix = PurePosixPath(str(rel_path).replace("\\", "/"))
    parts = [part.lower() for part in posix.parts]
    if any(part in _DEV_SERVER_DIR_PARTS for part in parts[:-1]):
        return True
    return bool(_DEV_SERVER_FILENAME_RE.match(posix.name))


def is_dev_server_http_path(path_or_url: str) -> bool:
    """Return True when an HTTP route/URL targets a dev-server-only endpoint."""
    raw = str(path_or_url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    path = parsed.path if parsed.scheme else raw.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    lower = path.lower()
    for prefix in DEV_SERVER_PATH_PREFIXES:
        if lower == prefix.rstrip("/") or lower.startswith(prefix):
            return True
    return False


def check_text_exclusions(text: str) -> list[dict[str, str]]:
    """Inspect free-text preconditions/notes for excluded finding classes (negation-aware)."""
    if not text or not text.strip():
        return []
    reasons: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for clause in _CLAUSE_SPLIT_RE.split(text):
        snippet = clause.strip()
        if not snippet:
            continue
        for pat in _UNTRUSTED_CODE_TEXT_PATTERNS:
            match = pat.search(snippet)
            if match:
                prefix = snippet[max(0, match.start() - 48) : match.start()]
                if not _NEGATION_RE.search(prefix):
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.REQUIRES_UNTRUSTED_CODE,
                        f"precondition/note indicates cloning or downloading untrusted code ({match.group(0)!r})",
                    )
                    break
        for pat in _DEV_SERVER_TEXT_PATTERNS:
            match = pat.search(snippet)
            if match:
                prefix = snippet[max(0, match.start() - 48) : match.start()]
                if not _NEGATION_RE.search(prefix):
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.DEV_SERVER_ONLY,
                        f"precondition/note indicates dev-server-only impact ({match.group(0)!r})",
                    )
                    break
    return reasons


def _expand_shell_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [tokens]
    for idx, tok in enumerate(tokens):
        if _normalize_token(tok) in {"sh", "bash", "zsh", "dash"} and idx + 2 < len(tokens) and tokens[idx + 1] in {"-c", "-lc"}:
            script = tokens[idx + 2]
            for part in re.split(r"&&|\|\||;|\n", script):
                part = part.strip()
                if not part:
                    continue
                try:
                    sub_tokens = shlex.split(part)
                except ValueError:
                    sub_tokens = part.split()
                if sub_tokens:
                    segments.append(sub_tokens)
    return segments


def check_command_exclusions(argv: list[str] | tuple[str, ...]) -> list[dict[str, str]]:
    """Inspect an entrypoint or command argv for dev-server-only or untrusted-clone invocations."""
    raw_tokens = [str(tok).strip() for tok in argv if str(tok).strip()]
    if not raw_tokens:
        return []
    reasons: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for tokens in _expand_shell_segments(raw_tokens):
        lowered = [tok.lower() for tok in tokens]
        basenames = [_normalize_token(tok) for tok in tokens]

        # 1. Untrusted-code clone/checkout invocations as target ingress
        for idx, base in enumerate(basenames):
            nxt = lowered[idx + 1] if idx + 1 < len(lowered) else ""
            nxt2 = lowered[idx + 2] if idx + 2 < len(lowered) else ""
            if base in {"git", "hg"} and nxt == "clone":
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.REQUIRES_UNTRUSTED_CODE,
                    f"command invokes '{base} clone' as target ingress",
                )
            elif base == "gh" and nxt == "repo" and nxt2 == "clone":
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.REQUIRES_UNTRUSTED_CODE,
                    "command invokes 'gh repo clone' as target ingress",
                )
            elif base == "svn" and nxt in {"checkout", "co"}:
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.REQUIRES_UNTRUSTED_CODE,
                    f"command invokes 'svn {nxt}' as target ingress",
                )

        # 2. Dev-server-only command invocations
        if any(base in {"webpack-dev-server", "start-storybook"} for base in basenames):
            _add_reason(
                reasons,
                seen,
                RejectionCode.DEV_SERVER_ONLY,
                "command invokes a development-only server binary",
            )

        if any(tok == "node_env=development" for tok in lowered):
            _add_reason(
                reasons,
                seen,
                RejectionCode.DEV_SERVER_ONLY,
                "command sets NODE_ENV=development",
            )

        if any(tok in {"--hmr", "--hot", "--webpack-hmr"} for tok in lowered):
            _add_reason(
                reasons,
                seen,
                RejectionCode.DEV_SERVER_ONLY,
                "command enables hot-module-reload dev server mode",
            )

        for idx, base in enumerate(basenames):
            rest = lowered[idx + 1 :]
            sub = rest[0] if rest else ""
            sub2 = rest[1] if len(rest) > 1 else ""

            if base == "vite" or base == "vite.js":
                if sub not in {"build", "optimize", "--version", "-v", "--help", "-h"}:
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.DEV_SERVER_ONLY,
                        f"command invokes Vite dev server ({' '.join(tokens[idx:idx + 2])})",
                    )
            elif base in _DEV_SUBCOMMAND_TOOLS and sub == "dev":
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.DEV_SERVER_ONLY,
                    f"command invokes '{base} dev' development server",
                )
            elif base in _JS_PACKAGE_MANAGERS:
                if sub == "dev" or (sub == "run" and sub2 in {"dev", "start:dev", "dev-server", "dev:server"}):
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.DEV_SERVER_ONLY,
                        f"command invokes package manager dev server script ({' '.join(tokens[idx:idx + 3])})",
                    )
            elif base == "gatsby" and sub == "develop":
                _add_reason(reasons, seen, RejectionCode.DEV_SERVER_ONLY, "command invokes 'gatsby develop'")
            elif base in {"parcel", "ng", "trunk"} and sub == "serve":
                _add_reason(reasons, seen, RejectionCode.DEV_SERVER_ONLY, f"command invokes '{base} serve'")
            elif base in {"hugo", "jekyll"} and sub == "server":
                _add_reason(reasons, seen, RejectionCode.DEV_SERVER_ONLY, f"command invokes '{base} server'")
            elif base in {"manage.py", "django-admin"} and sub == "runserver":
                _add_reason(reasons, seen, RejectionCode.DEV_SERVER_ONLY, f"command invokes '{base} runserver'")
            elif base == "esbuild" and any(tok == "--serve" or tok.startswith("--serve=") for tok in rest):
                _add_reason(reasons, seen, RejectionCode.DEV_SERVER_ONLY, "command invokes 'esbuild --serve'")
            elif base == "flask" and sub == "run" and any(
                tok in {"--debug", "--reload"} for tok in rest[1:]
            ):
                _add_reason(reasons, seen, RejectionCode.DEV_SERVER_ONLY, "command invokes 'flask run' in debug/reload mode")
            elif base in _RELOAD_CAPABLE_SERVERS and any(
                tok == "--reload" or tok.startswith("--reload-") for tok in rest
            ):
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.DEV_SERVER_ONLY,
                    f"command invokes '{base}' with development auto-reload",
                )

    return reasons


def _extract_spec_dict(target_spec: Any) -> dict[str, Any]:
    if target_spec is None:
        return {}
    if isinstance(target_spec, dict):
        return target_spec
    if hasattr(target_spec, "to_dict"):
        return dict(target_spec.to_dict())
    return {}


def _check_web_witness_exclusions(witness_bytes: bytes | None) -> list[dict[str, str]]:
    if not witness_bytes:
        return []
    try:
        doc = json.loads(witness_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []
    if not isinstance(doc, dict):
        return []
    steps = doc.get("steps")
    if not isinstance(steps, list):
        return []
    reasons: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        for field_name in ("path", "url"):
            val = str(step.get(field_name) or "")
            if is_dev_server_http_path(val):
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.DEV_SERVER_ONLY,
                    f"web witness step {idx} targets dev-server-only endpoint {val!r}",
                )
    return reasons


def check_finding_exclusions(
    *,
    target_spec: Any = None,
    witness_bytes: bytes | None = None,
    receipt: dict[str, Any] | None = None,
    requires_untrusted_code: bool = False,
    dev_server_only: bool = False,
    notes: str = "",
) -> list[dict[str, str]]:
    """Evaluate all mechanical and metadata exclusion checks for a target/finding.

    Returns a list of ``{"code": ..., "detail": ...}`` rejection dicts.
    An empty list means no mandatory rejection rule was triggered.
    """
    reasons: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    if requires_untrusted_code:
        _add_reason(
            reasons,
            seen,
            RejectionCode.REQUIRES_UNTRUSTED_CODE,
            "explicitly marked as requiring user to clone or download untrusted code",
        )
    if dev_server_only:
        _add_reason(
            reasons,
            seen,
            RejectionCode.DEV_SERVER_ONLY,
            "explicitly marked as impacting only a development server",
        )

    spec_dict = _extract_spec_dict(target_spec)
    if spec_dict:
        ingress = spec_dict.get("ingress")
        if isinstance(ingress, dict):
            if _is_truthy_flag(ingress.get("requiresUntrustedCode")) or _is_truthy_flag(
                ingress.get("requires_untrusted_code")
            ):
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.REQUIRES_UNTRUSTED_CODE,
                    "TargetSpec.ingress.requiresUntrustedCode is true",
                )
            if _is_truthy_flag(ingress.get("devServerOnly")) or _is_truthy_flag(
                ingress.get("dev_server_only")
            ):
                _add_reason(
                    reasons,
                    seen,
                    RejectionCode.DEV_SERVER_ONLY,
                    "TargetSpec.ingress.devServerOnly is true",
                )
            argv = ingress.get("argv")
            if isinstance(argv, (list, tuple)):
                for hit in check_command_exclusions(argv):
                    _add_reason(reasons, seen, RejectionCode(hit["code"]), hit["detail"])

        metadata = spec_dict.get("metadata")
        if isinstance(metadata, dict):
            for key in _UNTRUSTED_CODE_BOOL_KEYS:
                if _is_truthy_flag(metadata.get(key)):
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.REQUIRES_UNTRUSTED_CODE,
                        f"TargetSpec.metadata.{key} is true",
                    )
            for key in _DEV_SERVER_BOOL_KEYS:
                if _is_truthy_flag(metadata.get(key)):
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.DEV_SERVER_ONLY,
                        f"TargetSpec.metadata.{key} is true",
                    )
            for key in _DEV_SERVER_MODE_KEYS:
                raw_mode = metadata.get(key)
                if isinstance(raw_mode, str) and raw_mode.strip().lower() in _DEV_SERVER_MODE_VALUES:
                    _add_reason(
                        reasons,
                        seen,
                        RejectionCode.DEV_SERVER_ONLY,
                        f"TargetSpec.metadata.{key}={raw_mode!r} is dev-server-only",
                    )
            for key in _COMMAND_METADATA_KEYS:
                raw_cmd = metadata.get(key)
                cmd_tokens: list[str] = []
                if isinstance(raw_cmd, (list, tuple)):
                    cmd_tokens = [str(item) for item in raw_cmd]
                elif isinstance(raw_cmd, str) and raw_cmd.strip():
                    cmd_tokens = raw_cmd.strip().split()
                for hit in check_command_exclusions(cmd_tokens):
                    _add_reason(reasons, seen, RejectionCode(hit["code"]), f"{key}: {hit['detail']}")
            for key in _TEXT_METADATA_KEYS:
                raw_val = metadata.get(key)
                texts: list[str] = []
                if isinstance(raw_val, str):
                    texts = [raw_val]
                elif isinstance(raw_val, (list, tuple)):
                    texts = [str(item) for item in raw_val if isinstance(item, str)]
                for text_item in texts:
                    for hit in check_text_exclusions(text_item):
                        _add_reason(reasons, seen, RejectionCode(hit["code"]), f"{key}: {hit['detail']}")

            web_contract = metadata.get("webContract")
            if isinstance(web_contract, dict):
                prefixes = web_contract.get("allowedPathPrefixes")
                if isinstance(prefixes, (list, tuple)):
                    for prefix in prefixes:
                        if is_dev_server_http_path(str(prefix)):
                            _add_reason(
                                reasons,
                                seen,
                                RejectionCode.DEV_SERVER_ONLY,
                                f"webContract.allowedPathPrefixes includes dev-server-only route {prefix!r}",
                            )

        ingress_kind = str((spec_dict.get("ingress") or {}).get("kind") or "")
        if str(spec_dict.get("kind") or "") == "web-contract" or ingress_kind == "http-server":
            for hit in _check_web_witness_exclusions(witness_bytes):
                _add_reason(reasons, seen, RejectionCode(hit["code"]), hit["detail"])

    if receipt:
        matrix = receipt.get("differentialMatrix")
        if isinstance(matrix, dict):
            existing = matrix.get("rejectionReasons")
            if isinstance(existing, list):
                for item in existing:
                    if isinstance(item, dict) and item.get("code") in {c.value for c in RejectionCode}:
                        _add_reason(
                            reasons,
                            seen,
                            RejectionCode(str(item["code"])),
                            str(item.get("detail") or item["code"]),
                        )
                    elif isinstance(item, str) and item in {c.value for c in RejectionCode}:
                        _add_reason(reasons, seen, RejectionCode(item), item)

    if notes:
        for hit in check_text_exclusions(notes):
            _add_reason(reasons, seen, RejectionCode(hit["code"]), hit["detail"])

    return reasons


def format_rejection_summary(reasons: list[dict[str, str]]) -> str:
    """Format rejection reasons into a compact canonical diagnostic string."""
    codes = sorted({r["code"] for r in reasons})
    details = "; ".join(r["detail"] for r in reasons)
    return f"rejected-finding[{', '.join(codes)}]: {details}"
