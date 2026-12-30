"""Stage-0 Pre-Pass (<5s): manifest/lockfile parsing + fast structural lead scan.

Writes prioritized `kind='lead'` nodes into the single CampaignStore DAG while
automatically skipping active (non-stale) `kind='suppression'` nodes.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.source_graph import CallGraph, source_functions
from krineon.kernel.exclusions import is_dev_server_only_path
from krineon.store import CampaignStore, find_active_suppression, hash_source_snippet

MANIFEST_FILENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Cargo.lock",
        "go.sum",
        "poetry.lock",
        "requirements.txt",
        "pyproject.toml",
        "CMakeLists.txt",
        "Makefile",
    }
)

_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target"})

# Lightweight structural patterns (language suffixes, rule id, oracle hint, regex, description)
_STRUCTURAL_RULES: tuple[tuple[frozenset[str], str, str, re.Pattern[str], str], ...] = (
    (
        frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}),
        "native-unbounded-copy",
        "asan-fault",
        re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\("),
        "Unbounded C buffer copy call requires length validation review.",
    ),
    (
        frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}),
        "native-memcpy-length",
        "asan-fault",
        re.compile(r"\b(?:memcpy|memmove)\s*\("),
        "Explicit memory copy site candidate for bounds verification.",
    ),
    (
        frozenset({".py"}),
        "python-dynamic-eval",
        "web-authz-mutation",
        re.compile(r"\b(?:subprocess\.(?:run|Popen)\([^)]*shell\s*=\s*True|pickle\.loads\s*\()"),
        "Dynamic command or deserialization boundary candidate.",
    ),
    (
        frozenset({".py"}),
        "python-argv-option-injection",
        "native-command-exec",
        re.compile(r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)|create_subprocess_exec)\s*\("),
        "List-based subprocess invocation requires argument-position / leading-'-' option-injection review (run `krineon compose`).",
    ),
    (
        frozenset({".rs", ".go"}),
        "native-argv-option-injection",
        "native-command-exec",
        re.compile(r"\b(?:Command::new|exec\.Command)\s*\("),
        "External command invocation requires argument-position / IPC authority-switch review (run `krineon compose`).",
    ),
    (
        frozenset({".js", ".ts", ".jsx", ".tsx"}),
        "js-dynamic-sink",
        "web-cross-tenant-read",
        re.compile(r"\b(?:innerHTML\s*=|dangerouslySetInnerHTML|child_process\.(?:exec|spawn|execFile)\s*\()"),
        "Client or runtime subprocess/sink boundary candidate.",
    ),
)


def _parse_manifest_packages(path: Path) -> int:
    name = path.name
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    if name == "package-lock.json":
        try:
            doc = json.loads(text)
            if isinstance(doc.get("packages"), dict):
                return max(0, len(doc["packages"]) - 1)
            if isinstance(doc.get("dependencies"), dict):
                return len(doc["dependencies"])
        except json.JSONDecodeError:
            return 0
    if name == "requirements.txt":
        return sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    if name == "Cargo.lock":
        return text.count("[[package]]")
    if name == "go.sum":
        return len({ln.split()[0] for ln in text.splitlines() if ln.strip() and len(ln.split()) >= 2})
    return 1


def _run_optional_osv(source_root: Path, timeout: float = 3.0) -> list[dict[str, Any]]:
    binary = shutil.which("osv-scanner")
    if not binary:
        return []
    try:
        proc = subprocess.run(
            [binary, "--format=json", "--recursive", str(source_root)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    findings: list[dict[str, Any]] = []
    for res in data.get("results", []) if isinstance(data, dict) else []:
        src_path = str((res.get("source") or {}).get("path") or "")
        for pkg in res.get("packages", []):
            for vuln in pkg.get("vulnerabilities", []):
                findings.append(
                    {
                        "ruleId": f"osv/{vuln.get('id', 'unknown')}",
                        "oracleId": "manifest-review",
                        "filePath": src_path,
                        "line": 1,
                        "summary": str(vuln.get("summary") or vuln.get("id") or "dependency advisory"),
                        "priority": 90,
                    }
                )
    return findings


def _run_optional_semgrep(source_root: Path, timeout: float = 3.0) -> list[dict[str, Any]]:
    binary = shutil.which("semgrep")
    if not binary:
        return []
    try:
        proc = subprocess.run(
            [binary, "--config", "auto", "--json", "--quiet", "--metrics=off", str(source_root)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    leads: list[dict[str, Any]] = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        raw_path = Path(str(item.get("path") or ""))
        try:
            rel = raw_path.resolve().relative_to(source_root.resolve()).as_posix()
        except ValueError:
            rel = str(raw_path)
        leads.append(
            {
                "ruleId": str(item.get("check_id") or "semgrep-rule"),
                "oracleId": "static-lead",
                "filePath": rel,
                "line": int((item.get("start") or {}).get("line") or 1),
                "summary": str((item.get("extra") or {}).get("message") or "semgrep structural hit"),
                "priority": 80,
            }
        )
    return leads


def _query_warm_joern(endpoint: str, root: Path, *, timeout: float = 2.0) -> tuple[dict[str, Any] | None, str]:
    """Query a warm ``joern --server`` HTTP endpoint (``POST /query-sync``) with workspace root verification.

    Extracts ``root`` (``cpg.metaData.root``), call ``edges``, ``pointsTo`` type bindings, and
    ``dataflowSlices`` (caller argument -> callee parameter) and refuses to merge when the warm
    Joern server has a different repository loaded.
    """
    url = endpoint.rstrip("/") + "/query-sync"
    expression = (
        'def esc(s: String) = s.replace("\\\\","\\\\\\\\").replace("\\"","\\\\\\""); '
        'val rt = cpg.metaData.root.headOption.getOrElse(""); '
        'val es = cpg.call.take(500).map(c => "[\\"" + esc(c.method.name) + "\\",\\"" + esc(c.name) + "\\"]").l.distinct; '
        'val pts = (cpg.local.l ++ cpg.parameter.l).filter(n => n.typeFullName.nonEmpty && n.typeFullName != "ANY").take(400)'
        '.groupBy(_.name).map { case (k, vs) => "\\"" + esc(k) + "\\":[" + vs.map(v => "\\"" + esc(v.typeFullName) + "\\"").distinct.take(8).mkString(",") + "]" }.toList; '
        'val sls = cpg.call.take(400).flatMap(c => c.argument.filter(_.isIdentifier).zip(c.callee.parameter.l).map { case (a, p) => '
        '"{\\"caller\\":\\"" + esc(c.method.name) + "\\",\\"callee\\":\\"" + esc(c.name) + "\\",\\"sourceParam\\":\\"" + esc(a.code) + "\\",\\"targetParam\\":\\"" + esc(p.name) + "\\"}" }).l.distinct.take(400); '
        'println("{\\"root\\":\\"" + esc(rt) + "\\",\\"edges\\":[" + es.mkString(",") + "],\\"pointsTo\\":{" + pts.mkString(",") + "},\\"dataflowSlices\\":[" + sls.mkString(",") + "]}")'
    )
    req = urllib.request.Request(
        url,
        data=json.dumps({"query": expression}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=max(0.5, timeout)) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except (OSError, urllib.error.URLError, ValueError):
        return None, f"warm joern endpoint {endpoint} unreachable"
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, f"warm joern endpoint {endpoint} returned non-JSON payload"

    parsed: dict[str, Any] | None = None
    if isinstance(payload, dict):
        if any(k in payload for k in ("edges", "pointsTo", "dataflowSlices")):
            parsed = payload
        else:
            stdout_text = str(payload.get("stdout") or payload.get("result") or "")
            for line in reversed(stdout_text.splitlines()):
                s = line.strip()
                if s.startswith("{") and any(k in s for k in ('"edges"', '"pointsTo"', '"dataflowSlices"')):
                    try:
                        cand = json.loads(s)
                        if isinstance(cand, dict) and any(k in cand for k in ("edges", "pointsTo", "dataflowSlices")):
                            parsed = cand
                            break
                    except ValueError:
                        continue
    if parsed is None:
        return None, f"warm joern endpoint {endpoint} returned no CPG data"

    loaded_root = str(parsed.get("root") or "").strip()
    if loaded_root:
        try:
            expected_resolved = root.expanduser().resolve()
            loaded_resolved = Path(loaded_root).expanduser().resolve()
        except OSError:
            expected_resolved, loaded_resolved = root, Path(loaded_root)
        if loaded_resolved != expected_resolved:
            return (
                None,
                f"warm joern server loaded foreign workspace {loaded_root!r} (expected {str(expected_resolved)!r}); skipping merge",
            )
    return parsed, ""


def _run_optional_external_cpg(
    root: Path,
    cpg_dir: Path,
    *,
    timeout: float = 2.0,
    joern_endpoint: str | None = None,
    cold_timeout: float | None = None,
) -> tuple[dict[str, Any] | None, str, str]:
    """Query a warm Joern server or invoke bounded Joern/SVF binaries to enrich the unified prepass CPG."""
    note = ""
    endpoint = (joern_endpoint or os.environ.get("KRINEON_JOERN_ENDPOINT") or "").strip()
    if endpoint:
        warm_doc, warm_note = _query_warm_joern(endpoint, root, timeout=min(max(1.0, timeout), 3.0))
        if warm_doc is not None:
            return warm_doc, "joern-server", ""
        note = warm_note or f"warm joern endpoint {endpoint} unreachable or returned no edges"

    joern_parse = shutil.which("joern-parse")
    joern_bin = shutil.which("joern")
    if joern_parse and joern_bin:
        cpg_bin = cpg_dir / "joern.cpg.bin"
        env_to = os.environ.get("KRINEON_EXTERNAL_CPG_TIMEOUT", "").strip()
        try:
            env_timeout = float(env_to) if env_to else 0.0
        except ValueError:
            env_timeout = 0.0
        eff_timeout = cold_timeout if cold_timeout is not None else (env_timeout if env_timeout > 0 else timeout)
        eff_timeout = max(1.0, float(eff_timeout))
        try:
            p1 = subprocess.run(
                [joern_parse, str(root), "-o", str(cpg_bin)],
                capture_output=True,
                text=True,
                check=False,
                timeout=eff_timeout,
            )
            if p1.returncode == 0 and cpg_bin.is_file():
                script = (
                    'importCpg("' + str(cpg_bin).replace("\\", "/") + '");'
                    'val es = cpg.call.flatMap(c => c.method.name :: Nil).l;'
                    'println("{" + "\\"edges\\":[" + cpg.call.take(500).map(c => "[\\"" + c.method.name + "\\",\\"" + c.name + "\\"]").l.distinct.mkString(",") + "]}");'
                )
                p2 = subprocess.run(
                    [joern_bin, "--eval", script],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=eff_timeout,
                )
                for line in reversed(p2.stdout.splitlines()):
                    if line.strip().startswith("{") and '"edges"' in line:
                        return json.loads(line.strip()), "joern", ""
        except subprocess.TimeoutExpired:
            note = (
                f"cold joern timed out after {eff_timeout:.1f}s (JVM startup typically takes 4-8s); "
                "pass --joern-endpoint / KRINEON_JOERN_ENDPOINT for a warm joern --server or raise --external-cpg-timeout"
            )
        except (OSError, ValueError):
            pass
    wpa = shutil.which("wpa")
    if wpa:
        bc_files = sorted(root.rglob("*.bc"))[:1]
        if bc_files:
            try:
                p = subprocess.run(
                    [wpa, "-ander", "-dump-callgraph", str(bc_files[0])],
                    cwd=str(cpg_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=max(1.0, timeout),
                )
                dot = cpg_dir / "callgraph_final.dot"
                if p.returncode == 0 and dot.is_file():
                    dot_txt = dot.read_text(encoding="utf-8", errors="replace")
                    labels = dict(re.findall(r'(Node0x[0-9a-f]+)\s*\[[^\]]*label="\{([^}|"]+)', dot_txt))
                    edges = [
                        [labels[src], labels[dst]]
                        for src, dst in re.findall(r"(Node0x[0-9a-f]+)(?::\w+)?\s*->\s*(Node0x[0-9a-f]+)", dot_txt)
                        if src in labels and dst in labels and labels[src] != labels[dst]
                    ]
                    if edges:
                        return {"edges": edges[:500]}, "svf-wpa", ""
            except (OSError, subprocess.TimeoutExpired):
                pass
    return None, "", note


_CONSTRUCT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe_rust", re.compile(r"\bunsafe\s*(?:\{|fn\b)")),
    (
        "concurrency_primitives",
        re.compile(
            r"\b(?:pthread_(?:mutex|rwlock|create|cond)|std::(?:mutex|atomic|thread)|sync\.(?:Mutex|RWMutex|WaitGroup|Map)|"
            r"Atomic(?:Bool|Usize|Isize|U32|U64|I32|I64|Ptr)|Mutex::new|RwLock::new|ThreadingHTTPServer|"
            r"asyncio\.|threading\.Thread|go\s+func\b|async\s+(?:def|function|fn)\b)"
        ),
    ),
    (
        "sql_orm_calls",
        re.compile(
            r"(?:\b(?:SELECT\s+[^\n]{1,80}\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|"
            r"\b(?:cursor\.execute|db\.query|db\.execute|knex\(|sequelize\.query|prisma\.\$queryRaw|sqlite3_exec|PQexec)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "shell_exec_calls",
        re.compile(
            r"\b(?:subprocess\.(?:run|Popen|call|check_output)|os\.system|os\.popen|exec\.Command|Command::new|"
            r"child_process|spawnSync|execFile|popen\(|system\(|execve\(|execvp\()"
        ),
    ),
    (
        "path_fs_calls",
        re.compile(
            r"\b(?:send_file|send_from_directory|tarfile|zipfile|fs\.readFile|fs\.writeFile|os\.path\.join|path\.join|"
            r"filepath\.Join|fopen\(|openat\(|std::fs::(?:read|write|File::open))"
        ),
    ),
    ("deser_calls", re.compile(r"\b(?:pickle\.loads?|yaml\.(?:unsafe_)?load|marshal\.loads|unserialize\(|ObjectInputStream|BinaryFormatter|bincode::deserialize)")),
    ("xml_calls", re.compile(r"\b(?:xml\.etree|lxml\.etree|xml\.dom|xml\.sax|DocumentBuilder|SAXParser|xmlParse|xmlReadMemory|libxml)")),
    ("ssrf_net_calls", re.compile(r"\b(?:urllib\.request|requests\.(?:get|post|request)|httpx\.|aiohttp\.|http\.Get\(|http\.Client|axios\.|fetch\(|curl_easy_setopt|reqwest::)")),
    ("jwt_calls", re.compile(r"\b(?:jwt\.(?:decode|encode|verify|sign)|jsonwebtoken|PyJWT|jose\.|HS256|RS256)")),
    ("oauth_calls", re.compile(r"\b(?:redirect_uri|code_verifier|code_challenge|authorization_code|oauth2?|oidc)\b", re.IGNORECASE)),
    ("template_calls", re.compile(r"\b(?:render_template_string|jinja2\.Template|Environment\(|ejs\.render|pug\.render|Handlebars\.compile|mustache\.render)")),
)
_LOOP_RE = re.compile(r"\b(?:for|while)\s*\(|\bfor\s+\w+\s+in\b")
_CB_INVOKE_RE = re.compile(r"\b(?:cb|callback|handler|visitor|hook|on_[a-zA-Z0-9_]+|fn_ptr)\s*\(|\(\s*\*\s*\w+\s*\)\s*\(|\b\w+\s*\[[^\]]+\]\s*\(")
_MUTATE_CONTAINER_RE = re.compile(r"\b(?:free|realloc|erase|delete|remove|pop|clear|destroy|reset|shrink|splice|unregister)\b", re.IGNORECASE)
_GUARD_CALL_RE = re.compile(r"\b(?:check|verify|validate|require|authorize|auth|can_|has_|is_valid|bounds|sanitize|guard)\w*", re.IGNORECASE)
_WIDE_TYPE_RE = re.compile(r"\b(?:size_t|uint64_t|int64_t|usize|isize|u64|i64|off_t|unsigned\s+long\s+long|long\s+long)\s+([A-Za-z_]\w*)")
_NARROW_PARAM_RE = re.compile(r"\b(int32_t|uint32_t|int16_t|uint16_t|short|int|i32|u32|i16|u16)\s+([A-Za-z_]\w*)")
_FFI_SEAM_RE = re.compile(
    r'(?:extern\s+"C"|#\[no_mangle\]|\bCString::|\bCStr::from_ptr|\bctypes\.|\bcffi\.|\bPyArg_ParseTuple\b|'
    r'import\s+"C"|\bC\.CString\b|\bC\.GoString\b|\bnapi_get_value_string_utf8\b)'
)
_FFI_PANIC_RE = re.compile(r"\b(?:unwrap\(\)|expect\(|panic!\(|unreachable!\(|index out of bounds)")
_ALLOC_MUL_RE = re.compile(r"\b(?:malloc|realloc|kmalloc|alloca)\s*\(\s*[^);]*(?:sizeof\s*\([^)]+\)\s*\*|\*\s*sizeof\s*\([^)]+\))")
_WEAK_MEM_RE = re.compile(r"\b(?:memory_order_relaxed|Ordering::Relaxed|__ATOMIC_RELAXED)\b")


def _synthesize_coupling_questions(
    store: CampaignStore,
    graph: CallGraph,
    indexed_sources: list[tuple[str, str]],
    *,
    max_questions: int = 12,
) -> list[dict[str, Any]]:
    """Synthesize high-entropy cross-layer strange-coupling QUESTION-* nodes from CPG + source functions (P1-4)."""
    questions: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    text_by_file = dict(indexed_sources)

    def _add_question(kind: str, key: str, priority: int, title: str, prompt: str, sites: list[str], extra: dict[str, Any]) -> None:
        if len(questions) >= max_questions:
            return
        qid = f"QUESTION-{hashlib.sha256(f'{kind}:{key}'.encode('utf-8')).hexdigest()[:14]}"
        if qid in seen_ids:
            return
        seen_ids.add(qid)
        payload = {
            "stage": "prepass-questions",
            "questionKind": kind,
            "priority": priority,
            "status": "open",
            "title": title,
            "question": prompt,
            "sites": sites,
            "filePath": sites[0].split(":", 1)[0] if sites else "",
            **extra,
        }
        store.upsert_node(qid, "question", fingerprint=qid, payload=payload)
        questions.append({"questionId": qid, **payload})

    # 1. Callback re-entrancy loops: A iterates while invoking callback cb, and B in same subsystem mutates/frees state
    by_dir: dict[str, list[tuple[Any, str]]] = {}
    for fn in graph.functions:
        raw_txt = text_by_file.get(fn.file, "")
        lines = raw_txt.splitlines()
        end_ln = fn.end if fn.end >= fn.line else min(len(lines), fn.line + 60)
        body = "\n".join(lines[max(0, fn.line - 1) : min(len(lines), end_ln)]) if lines else ""
        by_dir.setdefault(Path(fn.file).parent.as_posix(), []).append((fn, body))

    for _, group in sorted(by_dir.items()):
        iter_cbs = [
            (fn, body)
            for fn, body in group
            if _LOOP_RE.search(body) and _CB_INVOKE_RE.search(body)
        ]
        mutators = [
            (fn, body)
            for fn, body in group
            if _MUTATE_CONTAINER_RE.search(fn.name) or _MUTATE_CONTAINER_RE.search(body)
        ]
        for fn_a, _ in iter_cbs[:3]:
            for fn_b, _ in mutators[:3]:
                if fn_a is fn_b:
                    continue
                _add_question(
                    "coupling-callback-reentrancy",
                    f"{fn_a.file}:{fn_a.name}:{fn_b.file}:{fn_b.name}",
                    90,
                    f"Callback re-entrancy between {fn_a.name} and {fn_b.name}",
                    (
                        f"Function `{fn_a.name}` ({fn_a.file}:{fn_a.line}) iterates while invoking a callback, "
                        f"and `{fn_b.name}` ({fn_b.file}:{fn_b.line}) mutates or frees state in the same subsystem. "
                        "Can the callback re-enter or invalidate the iterator/collection held by `{0}`?"
                    ).format(fn_a.name),
                    [f"{fn_a.file}:{fn_a.line}", f"{fn_b.file}:{fn_b.line}"],
                    {"producer": f"{fn_a.file}:{fn_a.line}", "consumer": f"{fn_b.file}:{fn_b.line}"},
                )
                break

    # 2. Guard-set asymmetry: k >= 2 callers into sink S check a guard G, while another caller E omits G
    callers_by_sink: dict[int, list[Any]] = {}
    fn_by_id = {id(fn): fn for fn in graph.functions}
    for caller_id, targets in graph.callees.items():
        caller = fn_by_id.get(caller_id)
        if caller is None:
            continue
        for target in targets.values():
            if target is not None and target is not caller:
                callers_by_sink.setdefault(id(target), []).append(caller)

    for sink_id, callers in callers_by_sink.items():
        if len(callers) < 2:
            continue
        sink = fn_by_id.get(sink_id)
        if sink is None or _GUARD_CALL_RE.match(sink.name):
            continue
        checked: list[Any] = []
        unchecked: list[Any] = []
        for c in callers:
            if any(_GUARD_CALL_RE.search(lbl) for lbl in c.labels):
                checked.append(c)
            else:
                unchecked.append(c)
        if len(checked) >= 2 and unchecked:
            ex = unchecked[0]
            _add_question(
                "coupling-guard-asymmetry",
                f"{sink.file}:{sink.name}:{ex.file}:{ex.name}",
                88,
                f"Guard asymmetry on callers of {sink.name}",
                (
                    f"{len(checked)}/{len(callers)} callers into `{sink.name}` ({sink.file}:{sink.line}) invoke a guard/check, "
                    f"but `{ex.name}` ({ex.file}:{ex.line}) calls `{sink.name}` without one. "
                    "Is the invariant guaranteed upstream of `{0}`, or is this path bypassable?"
                ).format(ex.name),
                [f"{ex.file}:{ex.line}", f"{sink.file}:{sink.line}"],
                {
                    "sink": sink.name,
                    "checkedCallers": [c.name for c in checked[:6]],
                    "uncheckedCallers": [c.name for c in unchecked[:6]],
                },
            )

    # 3. Type / width narrowing across call boundaries (64-bit/unsigned -> 32/16-bit signed/narrow param)
    for fn in graph.functions:
        raw_txt = text_by_file.get(fn.file, "")
        lines = raw_txt.splitlines()
        end_ln = fn.end if fn.end >= fn.line else min(len(lines), fn.line + 60)
        body = "\n".join(lines[max(0, fn.line - 1) : min(len(lines), end_ln)]) if lines else ""
        wide_vars = set(_WIDE_TYPE_RE.findall(body))
        if not wide_vars:
            continue
        for label, args in zip(fn.labels, fn.call_args):
            target = graph.callees.get(id(fn), {}).get(label)
            if target is None or target is fn:
                continue
            t_txt = text_by_file.get(target.file, "")
            t_lines = t_txt.splitlines()
            sig_line = " ".join(t_lines[max(0, target.line - 1) : min(len(t_lines), target.line + 2)]) if t_lines else ""
            narrow_params = dict((pname, ptype) for ptype, pname in _NARROW_PARAM_RE.findall(sig_line))
            if not narrow_params:
                continue
            for idx, arg in enumerate(args):
                if idx < len(target.params) and target.params[idx] in narrow_params:
                    arg_tokens = set(re.findall(r"\b[A-Za-z_]\w*\b", arg))
                    hit_wide = sorted(arg_tokens & wide_vars)
                    if hit_wide:
                        pname = target.params[idx]
                        ptype = narrow_params[pname]
                        _add_question(
                            "coupling-width-narrowing",
                            f"{fn.file}:{fn.name}:{target.file}:{target.name}:{pname}",
                            85,
                            f"Integer width narrowing across {fn.name} -> {target.name}",
                            (
                                f"64-bit/unsigned variable `{hit_wide[0]}` in `{fn.name}` ({fn.file}:{fn.line}) "
                                f"narrows into `{ptype} {pname}` of `{target.name}` ({target.file}:{target.line}). "
                                "Can large/negative values truncate or wrap past allocation/bounds checks?"
                            ),
                            [f"{fn.file}:{fn.line}", f"{target.file}:{target.line}"],
                            {"wideVar": hit_wide[0], "narrowParam": f"{ptype} {pname}"},
                        )
                        break

    # 4. Cross-language FFI seams, 32-bit alloc multiplication wraps, and weak-memory relaxed atomics (v2.3)
    for rel, raw_txt in indexed_sources:
        if len(questions) >= max_questions:
            break
        lines = raw_txt.splitlines()
        for ln, line in enumerate(lines, 1):
            if _FFI_SEAM_RE.search(line):
                window = "\n".join(lines[max(0, ln - 1) : min(len(lines), ln + 25)])
                has_panic = bool(_FFI_PANIC_RE.search(window))
                _add_question(
                    "coupling-ffi-seam",
                    f"{rel}:{ln}",
                    91 if has_panic else 87,
                    f"Cross-language FFI boundary at {rel}:{ln}",
                    (
                        f"FFI seam at `{rel}:{ln}` crosses language runtime boundaries"
                        + (" and contains a potential panic/unwrap inside extern C (UB unwind)" if has_panic else "")
                        + ". Test interior-NUL truncation (`\"admin\\x00.attacker\"`), pointer lifetime/GIL release, and abort-on-unwind."
                    ),
                    [f"{rel}:{ln}"],
                    {"ffiHasPanic": has_panic, "suggestedVector": "admin\\x00.attacker"},
                )
                break
        for ln, line in enumerate(lines, 1):
            if _ALLOC_MUL_RE.search(line):
                _add_question(
                    "coupling-32bit-alloc-wrap",
                    f"{rel}:{ln}",
                    86,
                    f"32-bit allocation multiplication wrap at {rel}:{ln}",
                    (
                        f"Allocation `{line.strip()[:100]}` multiplies `sizeof(...)` without overflow check ({rel}:{ln}). "
                        "Harmless OOM on 64-bit may wrap to a tiny allocation and heap-overflow on 32-bit/WASM32 (`probe --arch-32`)."
                    ),
                    [f"{rel}:{ln}"],
                    {"code": line.strip()[:120]},
                )
                break
        for ln, line in enumerate(lines, 1):
            if _WEAK_MEM_RE.search(line):
                _add_question(
                    "coupling-weak-memory-order",
                    f"{rel}:{ln}",
                    87,
                    f"Weak-memory relaxed atomic ordering at {rel}:{ln}",
                    (
                        f"Relaxed atomic ordering at `{rel}:{ln}` (`{line.strip()[:90]}`) can silently pass on x86_64 TSO "
                        "while reordering reads/writes on ARM64/weak memory. Verify Acquire/Release pairing under Loom or ARM64."
                    ),
                    [f"{rel}:{ln}"],
                    {"code": line.strip()[:120]},
                )
                break

    return questions


def list_questions(store: CampaignStore) -> list[dict[str, Any]]:
    """Return all recorded ``QUESTION-*`` strange-coupling nodes with their answered status."""
    from krineon.store.dag import list_edges, list_nodes

    answered_by: dict[str, list[str]] = {}
    for edge in list_edges(store.conn, relation="answers"):
        answered_by.setdefault(edge["dstId"], []).append(edge["srcId"])
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="question"):
        p = dict(node.get("payload") or {})
        ans = answered_by.get(node["id"], [])
        p["answered"] = bool(ans)
        p["answeredBy"] = ans
        if ans:
            p["status"] = "answered"
        out.append({"questionId": node["id"], **p})
    out.sort(key=lambda q: (bool(q["answered"]), -int(q.get("priority") or 0), q["questionId"]))
    return out


def _build_unified_cpg_artifact(
    store: CampaignStore,
    root: Path,
    indexed_sources: list[tuple[str, str]],
    *,
    priority_rels: set[str] | None = None,
    enable_external: bool = False,
    budget_seconds: float = 1.8,
    joern_endpoint: str | None = None,
    external_cpg_timeout: float | None = None,
) -> dict[str, Any]:
    """Build a unified Tree-sitter + CallGraph (+ optional warm Joern / SVF) CPG export directly inside prepass."""
    deadline = time.monotonic() + budget_seconds
    pri = priority_rels or set()
    ordered = sorted(indexed_sources, key=lambda item: (item[0] not in pri, item[0]))
    parsed: list[tuple[str, str, list[Any]]] = []
    for rel, text in ordered[:1500]:
        if time.monotonic() >= deadline:
            break
        parsed.append((rel, text, source_functions(rel, text)))
    graph = CallGraph(parsed)
    cpg_dir = store.root / "cpg"
    cpg_dir.mkdir(parents=True, exist_ok=True)
    # Auto-ingest any repo-local .krineon-cpg.json if present so downstream stages get a single merged CPG.
    local_cpg = root / ".krineon-cpg.json"
    if local_cpg.is_file():
        try:
            doc = json.loads(local_cpg.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                graph.inject_cpg(doc)
        except (OSError, ValueError):
            pass
    ext_tool = ""
    ext_note = ""
    if enable_external or joern_endpoint or os.environ.get("KRINEON_JOERN_ENDPOINT"):
        ext_doc, ext_tool, ext_note = _run_optional_external_cpg(
            root,
            cpg_dir,
            timeout=max(1.0, min(2.0, deadline - time.monotonic() + 1.0)),
            joern_endpoint=joern_endpoint,
            cold_timeout=external_cpg_timeout,
        )
        if ext_doc:
            graph.inject_cpg(ext_doc)

    edges: list[list[str]] = []
    seen_edges: set[tuple[str, str]] = set()
    points_to: dict[str, set[str]] = {}
    slices: list[dict[str, str]] = []

    for fn in graph.functions:
        for var_name, ty in fn.var_types.items():
            points_to.setdefault(var_name, set()).add(ty)
        for target in (*graph.callees.get(id(fn), {}).values(), *graph.extra_callees.get(id(fn), ())):
            if target is not None and target is not fn and (fn.name, target.name) not in seen_edges:
                seen_edges.add((fn.name, target.name))
                edges.append([fn.name, target.name])
        kwargs_list = fn.call_kwargs if len(fn.call_kwargs) == len(fn.calls) else [{} for _ in fn.calls]
        for label, args, kwargs in zip(fn.labels, fn.call_args, kwargs_list):
            target = graph.callees.get(id(fn), {}).get(label)
            if target is None or target is fn or not target.params:
                continue
            for idx, arg in enumerate(args):
                if arg and idx < len(target.params) and len(slices) < 600:
                    slices.append(
                        {"caller": fn.name, "callee": target.name, "sourceParam": arg, "targetParam": target.params[idx]}
                    )
            for k, v in kwargs.items():
                if v and k in target.params and len(slices) < 600:
                    slices.append({"caller": fn.name, "callee": target.name, "sourceParam": v, "targetParam": k})
    for iface, impls in graph.impls.items():
        points_to.setdefault(iface, set()).update(impls)
    for sym, pts in graph.points_to.items():
        points_to.setdefault(sym, set()).update(pts)
    for sl in graph.cpg_slices:
        if len(slices) < 600:
            slices.append(sl)

    # Compute language/construct counts for CPG-gated waivers (P0-1) & polyglot module indexing (P0-2)
    constructs: dict[str, int] = {"c_cpp_files": 0}
    module_files: dict[str, dict[str, Any]] = {}
    for rel, text in indexed_sources:
        suf = Path(rel).suffix.lower()
        if suf in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            constructs["c_cpp_files"] += 1
        for cname, pat in _CONSTRUCT_PATTERNS:
            if pat.search(text):
                constructs[cname] = constructs.get(cname, 0) + 1
    for fn in graph.functions:
        entry = module_files.setdefault(fn.file, {"ext": Path(fn.file).suffix.lower(), "functions": []})
        if len(entry["functions"]) < 40:
            entry["functions"].append(fn.name)

    cpg_payload: dict[str, Any] = {
        "category": "cpg_evidence",
        "generator": f"krineon-prepass-treesitter+{ext_tool}" if ext_tool else "krineon-prepass-treesitter",
        "edges": edges[:2000],
        "pointsTo": {k: sorted(v) for k, v in sorted(points_to.items())[:800]},
        "dataflowSlices": slices[:600],
        "constructs": constructs,
        "moduleFiles": module_files,
        "functionsIndexed": len(graph.functions),
        "filesIndexed": len(parsed),
    }
    out_path = cpg_dir / "prepass-cpg.json"
    out_path.write_text(json.dumps(cpg_payload, indent=2), encoding="utf-8")
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    store.upsert_node(
        f"OBS-CPG-{digest[:16]}",
        "observation",
        fingerprint=digest,
        payload=cpg_payload,
        blob_sha256=store.put_blob(out_path.read_bytes()),
    )
    questions = _synthesize_coupling_questions(store, graph, indexed_sources)
    return {
        "artifact": str(out_path),
        "filesIndexed": len(parsed),
        "functions": len(graph.functions),
        "edges": len(cpg_payload["edges"]),
        "pointsToSymbols": len(cpg_payload["pointsTo"]),
        "dataflowSlices": len(cpg_payload["dataflowSlices"]),
        "constructs": constructs,
        "questionsSynthesized": len(questions),
        "questions": questions,
        "externalCpgTool": ext_tool or None,
        **({"externalCpgNote": ext_note} if ext_note else {}),
    }


def _ingest_sarif_leads(source_root: Path) -> list[dict[str, Any]]:
    """Auto-ingest any repo-local SARIF exports (CodeQL/Joern/Infer/Semgrep) into prepass leads."""
    leads: list[dict[str, Any]] = []
    for sarif in sorted(source_root.glob("*.sarif"))[:4]:
        try:
            doc = json.loads(sarif.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for run in doc.get("runs") or () if isinstance(doc, dict) else ():
            for res in run.get("results") or () if isinstance(run, dict) else ():
                locs = res.get("locations") or ()
                phys = ((locs[0].get("physicalLocation") or {}) if locs and isinstance(locs[0], dict) else {})
                uri = str(((phys.get("artifactLocation") or {}).get("uri")) or "")
                line = int(((phys.get("region") or {}).get("startLine")) or 1)
                msg = str(((res.get("message") or {}).get("text")) or res.get("ruleId") or "SARIF finding")
                if uri:
                    leads.append(
                        {
                            "ruleId": f"sarif/{res.get('ruleId', 'finding')}",
                            "oracleId": "static-lead",
                            "filePath": uri.lstrip("./"),
                            "line": line,
                            "summary": msg[:240],
                            "priority": 82,
                        }
                    )
    return leads


def run_prepass(
    store: CampaignStore,
    source_root: Path,
    *,
    enable_external_scanners: bool = True,
    max_files: int = 2000,
    joern_endpoint: str | None = None,
    external_cpg_timeout: float | None = None,
) -> dict[str, Any]:
    """Execute a fast (<5s) polyglot manifest, unified Tree-sitter/CPG, and structural pre-pass into the DAG store."""
    started = time.monotonic()
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"prepass source directory does not exist: {root}")

    manifests: list[dict[str, Any]] = []
    structural_hits: list[dict[str, Any]] = []
    indexed_sources: list[tuple[str, str]] = []
    source_files_indexed = 0
    files_visited = 0
    skipped_excluded = 0

    for path in sorted(root.rglob("*")):
        if files_visited >= max_files:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel_path = path.relative_to(root)
        if any(part in _IGNORED_DIRS or part.startswith(".") for part in rel_path.parts):
            continue
        files_visited += 1
        rel = rel_path.as_posix()
        if is_dev_server_only_path(rel) or is_cleanroom_excluded(rel, exclude_markdown=False):
            skipped_excluded += 1
            continue

        if path.name in MANIFEST_FILENAMES:
            pkg_count = _parse_manifest_packages(path)
            manifests.append({"filePath": rel, "name": path.name, "packages": pkg_count})
            structural_hits.append(
                {
                    "ruleId": "manifest-inventory",
                    "oracleId": "manifest-review",
                    "filePath": rel,
                    "line": 1,
                    "summary": f"Manifest {path.name} ({pkg_count} entries)",
                    "priority": 60,
                }
            )
            continue

        suffix = path.suffix.lower()
        if suffix not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs"}:
            continue
        source_files_indexed += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(indexed_sources) < max_files and len(text) <= 262_144:
            indexed_sources.append((rel, text))
        for idx, line_text in enumerate(text.splitlines(), 1):
            for suffixes, rule_id, oracle_hint, pattern, description in _STRUCTURAL_RULES:
                if suffix in suffixes and pattern.search(line_text):
                    structural_hits.append(
                        {
                            "ruleId": rule_id,
                            "oracleId": oracle_hint,
                            "filePath": rel,
                            "line": idx,
                            "summary": description,
                            "priority": 75,
                        }
                    )

    priority_rels = {str(h.get("filePath") or "") for h in structural_hits}
    cpg_summary = _build_unified_cpg_artifact(
        store,
        root,
        indexed_sources,
        priority_rels=priority_rels,
        enable_external=enable_external_scanners,
        budget_seconds=max(0.4, min(2.0, 3.2 - (time.monotonic() - started))),
        joern_endpoint=joern_endpoint,
        external_cpg_timeout=external_cpg_timeout,
    )
    structural_hits.extend(_ingest_sarif_leads(root))
    external_analyzers = {
        name: bool(shutil.which(cmd))
        for name, cmd in (
            ("osv-scanner", "osv-scanner"),
            ("semgrep", "semgrep"),
            ("joern", "joern-parse"),
            ("codeql", "codeql"),
            ("svf", "wpa"),
            ("infer", "infer"),
        )
    }

    if enable_external_scanners:
        remaining = max(0.5, 4.0 - (time.monotonic() - started))
        structural_hits.extend(_run_optional_osv(root, timeout=min(2.0, remaining)))
        remaining = max(0.5, 4.5 - (time.monotonic() - started))
        structural_hits.extend(_run_optional_semgrep(root, timeout=min(2.0, remaining)))

    structural_hits.sort(key=lambda item: (-int(item.get("priority", 0)), item["filePath"], int(item.get("line", 1))))

    leads_written = 0
    skipped_suppressed = 0
    for hit in structural_hits:
        rel = str(hit["filePath"])
        if is_dev_server_only_path(rel) or is_cleanroom_excluded(rel, exclude_markdown=False):
            skipped_excluded += 1
            continue
        oracle_id = str(hit["oracleId"])
        line_no = int(hit.get("line") or 1)
        if find_active_suppression(
            store.conn,
            oracle_id=oracle_id,
            file_path=rel,
            source_root=root,
        ):
            skipped_suppressed += 1
            continue
        snippet_hash = (
            hash_source_snippet(root, rel, start_line=line_no, end_line=line_no)
            or hashlib.sha256(f"{rel}:{line_no}:{hit['ruleId']}".encode("utf-8")).hexdigest()
        )
        rule_id = str(hit["ruleId"])
        node_id = f"LEAD-{hashlib.sha256(f'{rule_id}:{rel}:{line_no}:{snippet_hash}'.encode()).hexdigest()[:16]}"
        store.upsert_node(
            node_id,
            "lead",
            fingerprint=snippet_hash,
            payload={
                "stage": "prepass",
                "ruleId": hit["ruleId"],
                "oracleId": oracle_id,
                "filePath": rel,
                "startLine": line_no,
                "priority": hit["priority"],
                "summary": hit["summary"],
            },
        )
        leads_written += 1

    elapsed = round(time.monotonic() - started, 3)
    return {
        "stage": "prepass",
        "source": str(root),
        "elapsedSeconds": elapsed,
        "manifestsFound": len(manifests),
        "sourceFilesIndexed": source_files_indexed,
        "leadsWritten": leads_written,
        "skippedSuppressed": skipped_suppressed,
        "manifests": [m["filePath"] for m in manifests[:50]],
        "cpgSummary": {k: v for k, v in cpg_summary.items() if k != "questions"},
        "questions": cpg_summary.get("questions") or [],
        "externalAnalyzers": external_analyzers,
    }
