"""Read-Before-Query Static Microscopes for Krineon v2.5 (P0-3, P0-4, P0-5, P1-2, P1-3).

Anti-crutch invariants enforced across every function in this module:
1. Zero Auto-Leads: NO function ever inserts ``lead``, ``tension``, or ``hypothesis`` nodes.
   All tool outputs are stored strictly as inert ``OBS-TOOL-*`` observations (``kind="observation"``,
   ``category="tool_microscope"``, ``inert=True``) that cannot be exported or promoted.
2. Zero Safety/Odometer Credit: Microscope runs grant 0 lines of ``map`` credit and are rejected
   as evidence for ``coverage mark --status clean``, ``queue submit --resolution falsified-safe``,
   and ``verify`` (only verified 0-caller CPG proofs are accepted on ``--resolution unreachable``).
3. Read-Before-Query: ``cpg query``, ``z3-solve``, and ``sweep`` require a valid AI-recorded
   ``MAP-*`` chunk (or ``VRD-*`` for ``sweep``) — refusing t=0 tool runs before code is read.
4. 3-Query Static Ratio Throttle: Refuses a 4th static query (``cpg query`` / ``sweep``) by the
   same actor until they record a new ``MAP-*`` chunk or run a dynamic ``probe``.
5. Zero Canned Pattern Scanners: Stock CodeQL rule packs (``security-and-quality``, ``*.qls``),
   ``semgrep``, ``opengrep``, ``cppcheck``, and ``joern-scan`` are hard-banned.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from krineon.discovery.artifacts import ingest_artifact
from krineon.discovery.blindspots import TEST_PATH_RE
from krineon.discovery.cleanroom import is_cleanroom_excluded, list_cleanroom_files
from krineon.discovery.research_loop import (
    _subsystem_originators,
    epoch_status,
    file_in_scope,
    get_campaign_scope,
    is_site_mapped,
    production_files,
)
from krineon.discovery.source_graph import source_functions
from krineon.store.dag import CampaignStore, get_node, hash_source_snippet, list_nodes, list_verdicts

CPG_QUERY_KINDS = (
    "callers",
    "callees",
    "paired-consumers",
    "guards",
    "slice",
    "may-alias",
    "typestate",
)
REA_OPERATIONS = ("native-inspect", "javascript-application")
MAX_STATIC_QUERIES_BEFORE_READ_OR_PROBE = 3

# Exact symbol or field access (no regex wildcards or globs allowed!)
_EXACT_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->|::)[A-Za-z_][A-Za-z0-9_]*)*$")
_WILDCARD_CHARS = set("*?[]()|^$+\\")
_BANNED_CODEQL_PACK_RE = re.compile(
    r"(?:security-and-quality|security-extended|code-scanning|codeql/[a-z0-9_-]+-queries|\.qls$)",
    re.IGNORECASE,
)

# Language detection extensions for backend routing
_JOERN_EXTS = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt"})
_AISEC_EXTS = frozenset({".rs", ".go", ".py", ".ll", ".bc"})
_CONSTRUCT_PATTERNS: dict[str, tuple[tuple[str, ...], re.Pattern[str] | None]] = {
    "c_cpp_files": ((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"), None),
    "unsafe_rust": ((".rs",), re.compile(r"\bunsafe\s*[\{\(]")),
    "concurrency_primitives": ((), re.compile(r"\b(?:pthread_|std::mutex|Mutex|RwLock|Atomic|sync\.Mutex|go\s+func|async\s+def|Promise\.all)")),
    "sql_orm_calls": ((), re.compile(r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|sqlite3_exec|cursor\.execute)")),
    "shell_exec_calls": ((), re.compile(r"\b(?:system|popen|execve|execvp|subprocess\.|child_process\.|os\.system)\s*\(")),
    "path_fs_calls": ((), re.compile(r"\b(?:fopen|openat|realpath|readFile|createReadStream|os\.path\.join|filepath\.Join)\s*\(")),
    "deser_calls": ((), re.compile(r"\b(?:pickle\.loads|yaml\.load|ObjectInputStream|unserialize|Marshal\.load)\b")),
    "xml_calls": ((), re.compile(r"\b(?:xmlParse|DocumentBuilder|etree\.fromstring|SAXParser|libxml)\b")),
    "ssrf_net_calls": ((), re.compile(r"\b(?:curl_easy_setopt|requests\.get|urllib\.request|http\.Get|fetch\()\b")),
    "jwt_calls": ((), re.compile(r"\b(?:jwt\.decode|jsonwebtoken|verifyJwt|ParseWithClaims)\b")),
    "oauth_calls": ((), re.compile(r"\b(?:oauth2?|redirect_uri|authorization_code|pkce|code_verifier)\b", re.IGNORECASE)),
    "template_calls": ((), re.compile(r"\b(?:render_template_string|Jinja2|Handlebars\.compile|ejs\.render|pug\.render)\b")),
}


def probe_available_microscopes() -> dict[str, Any]:
    """Inventory available anti-crutch microscope binaries (strictly excludes banned pattern scanners)."""
    tools = {
        "joern": bool(shutil.which("joern")),
        "joernParse": bool(shutil.which("joern-parse")),
        "aisecCpg": bool(shutil.which("cpg-neo4j")),
        "goCallgraph": bool(shutil.which("callgraph")),
        "svfWpa": bool(shutil.which("wpa")),
        "phasar": bool(shutil.which("phasar-cli")),
        "z3Cli": bool(shutil.which("z3")),
        "z3Python": bool(importlib.util.find_spec("z3")),
        "rea": bool(shutil.which("rea")),
        "trailmark": bool(shutil.which("trailmark")),
        "codeql": bool(shutil.which("codeql")),
        "pysa": bool(shutil.which("pyre")),
        "infer": bool(shutil.which("infer")),
    }
    return {
        "tools": tools,
        "installed": sorted(k for k, v in tools.items() if v),
        "cannedScannersRemoved": ["semgrep", "opengrep", "cppcheck", "joern-scan"],
        "mandatoryQuota": 0,
    }


def _require_valid_map(store: CampaignStore, map_id: str, source_root: Path | None = None) -> dict[str, Any]:
    mid = map_id.strip()
    if not mid:
        raise ValueError("read-before-query gate: --from-map MAP-... is required; read code with `krineon map record` first")
    node = get_node(store.conn, mid)
    if node is None or node.get("kind") != "territory_map":
        raise ValueError(f"unknown map chunk {mid!r}: record a <=300-line read via `krineon map record` first")
    p = node.get("payload") or {}
    if p.get("kind") != "chunk":
        raise ValueError(f"{mid!r} is a skip justification, not a read MAP-* chunk; read real source first")
    if source_root is not None and source_root.is_dir():
        rel = str(p.get("filePath") or "")
        lo, hi = int(p.get("startLine") or 0), int(p.get("endLine") or 0)
        if rel and lo >= 1 and hi >= lo and p.get("snippetSha256"):
            cur = hash_source_snippet(source_root, rel, start_line=lo, end_line=hi)
            if cur != p.get("snippetSha256"):
                raise ValueError(f"map chunk {mid!r} is stale (source changed); re-read and re-record via `krineon map record`")
    return {"mapId": mid, **p}


def _node_ts_ns(node: dict[str, Any]) -> int:
    p = node.get("payload") or {}
    if p.get("recordedAtNs"):
        try:
            return int(p["recordedAtNs"])
        except (TypeError, ValueError):
            pass
    created = str(node.get("createdAt") or p.get("recordedAt") or "")
    if created:
        # Lexicographic fallback scaled below epoch ns only when recordedAtNs absent
        try:
            t = time.strptime(created[:19], "%Y-%m-%dT%H:%M:%S")
            return int(time.mktime(t) * 1_000_000_000)
        except ValueError:
            pass
    return 0


def _check_query_throttle(
    store: CampaignStore,
    actor: str,
    *,
    max_queries: int = MAX_STATIC_QUERIES_BEFORE_READ_OR_PROBE,
) -> dict[str, Any]:
    """Enforce P0-3 3-Query Throttle: refuse a 4th static query by ``actor`` until a new MAP-* or dynamic probe runs."""
    who = actor.strip() or "ai"
    last_reset_ns = 0
    for mnode in list_nodes(store.conn, kind="territory_map"):
        mp = mnode.get("payload") or {}
        if mp.get("kind") == "chunk" and str(mp.get("actor") or "").strip() == who:
            last_reset_ns = max(last_reset_ns, _node_ts_ns(mnode))
    for pnode in list_nodes(store.conn, kind="probe"):
        pp = pnode.get("payload") or {}
        if str(pp.get("actor") or "").strip() == who:
            last_reset_ns = max(last_reset_ns, _node_ts_ns(pnode))

    recent_queries = 0
    for onode in list_nodes(store.conn, kind="observation"):
        op = onode.get("payload") or {}
        if op.get("category") != "tool_microscope":
            continue
        if not op.get("countsTowardThrottle"):
            continue
        if str(op.get("actor") or "").strip() != who:
            continue
        if _node_ts_ns(onode) >= last_reset_ns:
            recent_queries += 1

    if recent_queries >= max_queries:
        raise ValueError(
            f"3-query static throttle reached for actor {who!r} ({recent_queries}/{max_queries} static queries since "
            "last MAP-* read or dynamic probe): open source and run `krineon map record` or test your hypothesis via "
            "`krineon probe` before issuing another static query"
        )
    return {"actor": who, "queriesSinceReset": recent_queries, "limit": max_queries}


def _validate_exact_target(target: str) -> str:
    t = target.strip()
    if not t:
        raise ValueError("--target must be a non-empty exact symbol or struct.field identifier")
    if any(ch in _WILDCARD_CHARS for ch in t) or ".*" in t or " " in t:
        raise ValueError(
            f"regex/wildcard patterns are banned in --target (got {t!r}); supply an exact symbol or field name "
            "(e.g. `decode_frame` or `stream->dep_prev`)"
        )
    if not _EXACT_SYMBOL_RE.match(t):
        raise ValueError(
            f"--target {t!r} is not a valid exact symbol or field expression "
            "(allowed: identifier, `a.b`, `a->b`, `ns::fn`)"
        )
    return t


def _record_inert_tool_obs(
    store: CampaignStore,
    *,
    prefix: str,
    tool: str,
    actor: str,
    payload: dict[str, Any],
    blob_bytes: bytes | None = None,
    counts_toward_throttle: bool = False,
) -> dict[str, Any]:
    now_ns = time.time_ns()
    fp = hashlib.sha256(f"{prefix}|{tool}|{actor}|{now_ns}|{json.dumps(payload, sort_keys=True, default=str)[:512]}".encode("utf-8")).hexdigest()
    obs_id = f"OBS-TOOL-{prefix}-{fp[:12]}"
    blob_sha = store.put_blob(blob_bytes, media_type="application/json") if blob_bytes is not None else None
    full_payload = {
        **payload,
        "category": "tool_microscope",
        "tool": tool,
        "inert": True,
        "autoLeadsCreated": 0,
        "mapCreditLines": 0,
        "safetyCredit": False,
        "countsTowardThrottle": counts_toward_throttle,
        "actor": actor.strip() or "ai",
        "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "recordedAtNs": now_ns,
    }
    store.upsert_node(obs_id, "observation", fingerprint=fp, payload=full_payload, blob_sha256=blob_sha)
    return {"observationId": obs_id, **full_payload}


# ---------------------------------------------------------------------------
# P0-3: Unified `krineon cpg index` & `krineon cpg query`
# ---------------------------------------------------------------------------
def _scan_constructs_and_languages(
    root: Path,
    *,
    scope_dirs: tuple[str, ...] = (),
    scope_subsystems: tuple[str, ...] = (),
) -> tuple[dict[str, int], dict[str, int], list[str], bool]:
    """Enumerate cleanroom source files (respecting optional scope, no 600-file truncation)."""
    truncated_listing = False
    if scope_dirs:
        rel_candidates: list[str] = []
        for sdir in scope_dirs:
            sn = sdir.strip().replace("\\", "/").strip("/")
            sub_root = (root / sn).resolve()
            try:
                sub_root.relative_to(root)
            except ValueError:
                continue
            if sub_root.is_file():
                rel_candidates.append(sub_root.relative_to(root).as_posix())
            elif sub_root.is_dir():
                sub_listing = list_cleanroom_files(sub_root, max_files=200_000)
                if sub_listing.get("truncated"):
                    truncated_listing = True
                for r in sub_listing.get("files") or ():
                    rel_candidates.append(f"{sn}/{r}")
        rel_iter = sorted(set(rel_candidates))
    else:
        listing = list_cleanroom_files(root, max_files=200_000)
        truncated_listing = bool(listing.get("truncated"))
        rel_iter = sorted(listing.get("files") or ())

    constructs: dict[str, int] = {k: 0 for k in _CONSTRUCT_PATTERNS}
    lang_counts: dict[str, int] = {"joern": 0, "aisec": 0, "go": 0}
    indexed_files: list[str] = []
    for rel in rel_iter:
        if (scope_dirs or scope_subsystems) and not file_in_scope(
            rel, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems
        ):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        if is_cleanroom_excluded(rel, exclude_markdown=True) or TEST_PATH_RE.search(rel):
            continue
        if any(part.startswith(".") for part in Path(rel).parts):
            continue
        suf = p.suffix.lower()
        if suf in _JOERN_EXTS:
            lang_counts["joern"] += 1
            indexed_files.append(rel)
        elif suf in _AISEC_EXTS:
            lang_counts["aisec"] += 1
            if suf == ".go":
                lang_counts["go"] += 1
            indexed_files.append(rel)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            continue
        for ck, (exts, pat) in _CONSTRUCT_PATTERNS.items():
            if exts and suf not in exts:
                continue
            if pat is None:
                constructs[ck] += 1
            elif pat.search(text):
                constructs[ck] += 1
    return constructs, lang_counts, indexed_files, truncated_listing


def _run_external_cpg_backends(
    root: Path,
    cpg_dir: Path,
    *,
    lang_counts: dict[str, int],
    scope_dirs: tuple[str, ...],
    timeout: float,
) -> tuple[list[str], list[list[str]], list[str]]:
    """Invoke installed external CPG binaries (`joern-parse`, `cpg-neo4j`, Go `callgraph`) cleanly."""
    executed_backends: list[str] = []
    extra_edges: list[list[str]] = []
    notes: list[str] = []
    scan_target = (root / scope_dirs[0]).resolve() if (len(scope_dirs) == 1 and (root / scope_dirs[0]).is_dir()) else root

    # 1. Joern (`joern-parse`)
    joern_parse = shutil.which("joern-parse")
    if lang_counts["joern"] > 0 and joern_parse:
        cpg_bin = cpg_dir / "joern-cpg.bin"
        try:
            proc = subprocess.run(
                [joern_parse, str(scan_target), "--output", str(cpg_bin)],
                capture_output=True,
                text=True,
                check=False,
                timeout=max(3.0, timeout),
            )
            if proc.returncode == 0 and cpg_bin.is_file():
                executed_backends.append("joern")
            else:
                notes.append(f"joern-parse exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:160]}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append(f"joern-parse timed out/failed: {exc}")

    # 2. Fraunhofer AISEC CPG (`cpg-neo4j`)
    cpg_neo4j = shutil.which("cpg-neo4j")
    if lang_counts["aisec"] > 0 and cpg_neo4j:
        aisec_out = cpg_dir / "aisec-export.json"
        try:
            proc = subprocess.run(
                [cpg_neo4j, "--export-json", str(aisec_out), str(scan_target)],
                capture_output=True,
                text=True,
                check=False,
                timeout=max(3.0, timeout),
            )
            if proc.returncode == 0 and aisec_out.is_file():
                executed_backends.append("aisec-cpg")
                try:
                    adoc = json.loads(aisec_out.read_text(encoding="utf-8"))
                    for e in (adoc.get("edges") if isinstance(adoc, dict) else ()) or ():
                        if isinstance(e, list) and len(e) == 2:
                            extra_edges.append([str(e[0]), str(e[1])])
                        elif isinstance(e, dict) and e.get("caller") and e.get("callee"):
                            extra_edges.append([str(e["caller"]), str(e["callee"])])
                except ValueError:
                    pass
            else:
                notes.append(f"cpg-neo4j exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:160]}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append(f"cpg-neo4j timed out/failed: {exc}")

    # 3. Go SSA callgraph (`callgraph`)
    go_cg = shutil.which("callgraph")
    if lang_counts["go"] > 0 and go_cg:
        try:
            pkg_pat = f"./{scope_dirs[0].strip('/')}/..." if len(scope_dirs) == 1 else "./..."
            proc = subprocess.run(
                [go_cg, "-algo=rta", "-format={{.Caller}}\t{{.Callee}}", pkg_pat],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
                timeout=max(3.0, timeout),
            )
            if proc.returncode == 0:
                executed_backends.append("go-callgraph")
                for ln in proc.stdout.splitlines():
                    if "\t" not in ln:
                        continue
                    c1, c2 = (part.strip().split(".")[-1].strip("()") for part in ln.split("\t", 1))
                    if c1 and c2:
                        extra_edges.append([c1, c2])
            else:
                notes.append(f"go callgraph exited {proc.returncode}: {proc.stderr.strip()[:160]}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append(f"go callgraph timed out/failed: {exc}")

    return executed_backends, extra_edges, notes


def _live_joern_query(endpoint: str, root: Path, kind: str, target: str, depth: int, *, timeout: float = 15.0) -> tuple[list[dict[str, Any]] | None, str]:
    """Execute a live workspace-verified query against a warm ``joern --server`` HTTP endpoint."""
    lit = json.dumps(target)
    field_rx = json.dumps(".*" + re.escape(target) + ".*")
    qmap = {
        "callers": f'cpg.call.nameExact({lit}).caller.dedup.map(m => "{{\\"name\\":\\"" + m.name + "\\",\\"filePath\\":\\"" + m.filename + "\\",\\"startLine\\":" + m.lineNumber.getOrElse(0) + "}}").l',
        "callees": f'cpg.call.nameExact({lit}).callee.dedup.map(m => "{{\\"name\\":\\"" + m.name + "\\",\\"filePath\\":\\"" + m.filename + "\\",\\"startLine\\":" + m.lineNumber.getOrElse(0) + "}}").l',
        "guards": f'cpg.call.nameExact({lit}).controlledBy.dedup.map(n => "{{\\"code\\":\\"" + n.code.replace("\\"","\\\\\\"") + "\\",\\"line\\":" + n.lineNumber.getOrElse(0) + "}}").l',
        "paired-consumers": f'cpg.fieldAccess.code({field_rx}).method.dedup.map(m => "{{\\"function\\":\\"" + m.name + "\\",\\"filePath\\":\\"" + m.filename + "\\",\\"line\\":" + m.lineNumber.getOrElse(0) + "}}").l',
        "slice": f'cpg.call.nameExact({lit}).caller.repeat(_.caller)(_.maxDepth({max(1, min(depth, 8))})).dedup.map(m => "{{\\"caller\\":\\"" + m.name + "\\",\\"filePath\\":\\"" + m.filename + "\\",\\"startLine\\":" + m.lineNumber.getOrElse(0) + "}}").l',
    }
    inner = qmap.get(kind)
    if not inner:
        return None, f"unsupported live Joern query kind {kind!r}"
    expr = (
        'val rt = cpg.metaData.root.headOption.getOrElse(""); '
        f'val items = {inner}; '
        'println("{\\"root\\":\\"" + rt.replace("\\\\","\\\\\\\\").replace("\\"","\\\\\\"") + "\\",\\"results\\":[" + items.mkString(",") + "]}")'
    )
    req = urllib.request.Request(
        endpoint.rstrip("/") + "/query-sync",
        data=json.dumps({"query": expr}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=max(1.0, timeout)) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return None, f"warm joern endpoint unreachable: {exc}"
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, "warm joern endpoint returned non-JSON"
    parsed: dict[str, Any] | None = None
    if isinstance(payload, dict) and "results" in payload:
        parsed = payload
    elif isinstance(payload, dict):
        stdout_text = str(payload.get("stdout") or payload.get("result") or "")
        for ln in reversed(stdout_text.splitlines()):
            s = ln.strip()
            if s.startswith("{") and '"results"' in s:
                try:
                    cand = json.loads(s)
                    if isinstance(cand, dict) and isinstance(cand.get("results"), list):
                        parsed = cand
                        break
                except ValueError:
                    continue
    if parsed is None:
        return None, "warm joern endpoint returned no structured results"
    loaded_root = str(parsed.get("root") or "").strip()
    if loaded_root and Path(loaded_root).expanduser().resolve() != root.expanduser().resolve():
        return None, f"warm joern server loaded foreign workspace {loaded_root!r} (expected {str(root)!r})"
    return [r for r in (parsed.get("results") or ()) if isinstance(r, dict)], ""


def cpg_index(
    store: CampaignStore,
    *,
    source_root: Path,
    joern_endpoint: str = "",
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
    max_files: int | None = None,
    actor: str = "ai",
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Build/cache the unified CPG index (`cpg/unified-cpg.json`) with real external backend execution and ZERO leads."""
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"source directory not found: {root}")

    sc = get_campaign_scope(store, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    s_dirs = tuple(sc["scopeDirs"])
    s_subs = tuple(sc["scopeSubsystems"])
    constructs, lang_counts, indexed_files, listing_truncated = _scan_constructs_and_languages(
        root, scope_dirs=s_dirs, scope_subsystems=s_subs
    )
    truncated = listing_truncated
    skipped_file_count = 0
    files_to_parse = indexed_files
    if max_files is not None and max_files > 0 and len(indexed_files) > max_files:
        truncated = True
        skipped_file_count = len(indexed_files) - max_files
        files_to_parse = indexed_files[:max_files]

    cpg_dir = store.root / "cpg"
    cpg_dir.mkdir(parents=True, exist_ok=True)
    executed_backends, ext_edges, backend_notes = _run_external_cpg_backends(
        root, cpg_dir, lang_counts=lang_counts, scope_dirs=s_dirs, timeout=timeout
    )
    if lang_counts["joern"] > 0 and "joern" not in executed_backends and not joern_endpoint:
        backend_notes.append("joern-parse not active; using local source_graph call/field/guard index")
    if lang_counts["aisec"] > 0 and "aisec-cpg" not in executed_backends:
        backend_notes.append("cpg-neo4j not active; using local source_graph index for Rust/Go/Python")

    # Build complete local structural graph across ALL files in scope (no 600-file silent cap!)
    all_fns = []
    for rel in files_to_parse:
        fpath = root / rel
        if not fpath.is_file():
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        all_fns.extend(source_functions(rel, text))

    edges: list[list[str]] = []
    seen_edges: set[tuple[str, str]] = set()
    for e in ext_edges:
        k = (e[0], e[1])
        if k not in seen_edges:
            seen_edges.add(k)
            edges.append([e[0], e[1]])
    symbols: dict[str, list[dict[str, Any]]] = {}
    guards_by_fn: dict[str, list[dict[str, Any]]] = {}
    field_accesses: dict[str, list[dict[str, Any]]] = {}
    points_to: dict[str, list[str]] = {}
    dataflow_slices: list[dict[str, str]] = []

    for fn in all_fns:
        rel = fn.file
        start_ln = int(fn.line)
        end_ln = int(fn.end) if fn.end and fn.end >= start_ln else start_ln
        symbols.setdefault(fn.name, []).append(
            {"name": fn.name, "filePath": rel, "startLine": start_ln, "endLine": end_ln}
        )
        for callee_name in sorted({str(c[0]) for c in fn.calls if c and c[0]}):
            k = (fn.name, callee_name)
            if k not in seen_edges:
                seen_edges.add(k)
                edges.append([fn.name, callee_name])
        for var, tname in (fn.var_types or {}).items():
            points_to.setdefault(var, [])
            if tname and tname not in points_to[var]:
                points_to[var].append(tname)
        fpath = root / rel
        if fpath.is_file():
            try:
                all_lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                all_lines = []
            lo = max(1, start_ln)
            hi = min(len(all_lines), end_ln)
            fn_guards: list[dict[str, Any]] = []
            for ln_no in range(lo, hi + 1):
                code = all_lines[ln_no - 1].strip()
                if re.match(r"^(?:if|while|for|switch|assert|CHECK|REQUIRE)\b", code):
                    fn_guards.append({"filePath": rel, "line": ln_no, "function": fn.name, "code": code[:200]})
                for fm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*(?:->|\.)[A-Za-z_][A-Za-z0-9_]*)\b", code):
                    expr = fm.group(1)
                    field_only = expr.split("->")[-1].split(".")[-1]
                    rec = {"filePath": rel, "line": ln_no, "function": fn.name, "expr": expr, "code": code[:200]}
                    field_accesses.setdefault(expr, []).append(rec)
                    if field_only != expr:
                        field_accesses.setdefault(field_only, []).append(rec)
            if fn_guards:
                guards_by_fn[fn.name] = fn_guards

    # Optional warm Joern enrichment (strictly workspace-verified, zero leads)
    if joern_endpoint:
        from krineon.discovery.prepass import _query_warm_joern
        parsed, err = _query_warm_joern(joern_endpoint, root, timeout=min(5.0, timeout))
        if parsed:
            if "joern" not in executed_backends:
                executed_backends.append("joern")
            for e in parsed.get("edges") or ():
                if isinstance(e, list) and len(e) == 2 and (str(e[0]), str(e[1])) not in seen_edges:
                    seen_edges.add((str(e[0]), str(e[1])))
                    edges.append([str(e[0]), str(e[1])])
            for k, vs in (parsed.get("pointsTo") or {}).items():
                points_to.setdefault(str(k), [])
                for v in vs or ():
                    if str(v) not in points_to[str(k)]:
                        points_to[str(k)].append(str(v))
            for sl in parsed.get("dataflowSlices") or ():
                if isinstance(sl, dict):
                    dataflow_slices.append({str(k): str(v) for k, v in sl.items()})
        elif err:
            backend_notes.append(err)

    out_path = cpg_dir / "unified-cpg.json"
    cpg_doc = {
        "schemaVersion": 3,
        "sourceRoot": str(root),
        "indexedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "selectedBackends": executed_backends or ["local-source-graph"],
        "executedExternalBackends": executed_backends,
        "backendNotes": backend_notes,
        "scope": sc,
        "scoped": bool(sc["scoped"]),
        "truncated": truncated,
        "skippedFileCount": skipped_file_count,
        "indexedFileCount": len(files_to_parse),
        "totalCandidateFiles": len(indexed_files),
        "functionCount": len(all_fns),
        "edgeCount": len(edges),
        "constructs": constructs,
        "symbols": symbols,
        "edges": edges,
        "guardsByFunction": guards_by_fn,
        "fieldAccesses": field_accesses,
        "pointsTo": points_to,
        "dataflowSlices": dataflow_slices,
    }
    raw = json.dumps(cpg_doc, indent=2, sort_keys=True).encode("utf-8")
    out_path.write_bytes(raw)
    obs = _record_inert_tool_obs(
        store,
        prefix="CPGIDX",
        tool="cpg",
        actor=actor,
        payload={
            "action": "index",
            "sourceRoot": str(root),
            "cpgPath": str(out_path),
            "selectedBackends": cpg_doc["selectedBackends"],
            "executedExternalBackends": executed_backends,
            "backendNotes": backend_notes,
            "scope": sc,
            "truncated": truncated,
            "skippedFileCount": skipped_file_count,
            "indexedFileCount": len(files_to_parse),
            "functionCount": len(all_fns),
            "edgeCount": len(edges),
            "constructs": constructs,
        },
        counts_toward_throttle=False,
    )
    return obs


def _load_unified_cpg(store: CampaignStore, source_root: Path | None) -> dict[str, Any]:
    path = store.root / "cpg" / "unified-cpg.json"
    if not path.is_file():
        if source_root is not None and source_root.is_dir():
            cpg_index(store, source_root=source_root)
        else:
            raise ValueError("unified CPG index not found; run `krineon cpg index --source $RO_SRC` first")
    return json.loads(path.read_text(encoding="utf-8"))


def cpg_query(
    store: CampaignStore,
    *,
    from_map: str,
    kind: str,
    target: str,
    source_root: Path | None = None,
    actor: str = "ai",
    depth: int = 6,
    llvm_module: Path | None = None,
    phasar_config: Path | None = None,
    joern_endpoint: str = "",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run one exact-symbol CPG/SVF/PhASAR microscope query gated by MAP-* & 3-query throttle."""
    qkind = kind.strip().lower()
    if qkind == "integer-narrowing":
        raise ValueError("repo-wide `integer-narrowing` scan is retired; query exact symbols/fields after reading code")
    if qkind not in CPG_QUERY_KINDS:
        raise ValueError(f"cpg query --kind must be one of {', '.join(CPG_QUERY_KINDS)} (got {qkind!r})")

    map_info = _require_valid_map(store, from_map, source_root)
    exact_target = _validate_exact_target(target)
    throttle = _check_query_throttle(store, actor)

    status = "completed"
    provider = "unified-cpg"
    results: list[dict[str, Any]] = []
    notes: list[str] = []
    zero_callers = False

    if qkind == "may-alias":
        if llvm_module is None or not llvm_module.expanduser().resolve().is_file():
            raise ValueError("cpg query --kind may-alias requires a pinned --llvm-module (.bc/.ll) file")
        mod_path = llvm_module.expanduser().resolve()
        wpa = shutil.which("wpa")
        provider = "svf-wpa"
        if not wpa:
            status = "tool-unavailable"
            notes.append("SVF `wpa` binary not installed on PATH; install SVF to run LLVM points-to may-alias queries")
        else:
            proc = subprocess.run(
                [wpa, "-ander", "-stat=false", str(mod_path)],
                capture_output=True,
                text=True,
                check=False,
                timeout=max(5.0, timeout),
            )
            matched = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if exact_target in ln][:50]
            results = [{"match": ln} for ln in matched]
            if proc.returncode != 0:
                notes.append(f"wpa exited with code {proc.returncode}")

    elif qkind == "typestate":
        if llvm_module is None or not llvm_module.expanduser().resolve().is_file():
            raise ValueError("cpg query --kind typestate requires a pinned --llvm-module (.bc/.ll) file")
        if phasar_config is None or not phasar_config.expanduser().resolve().is_file():
            raise ValueError("cpg query --kind typestate requires an AI-authored --phasar-config JSON file")
        cfg_path = phasar_config.expanduser().resolve()
        try:
            cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid --phasar-config JSON: {exc}") from exc
        if not isinstance(cfg_data, dict) or not cfg_data:
            raise ValueError("--phasar-config must be a non-empty AI-authored JSON object")
        mod_path = llvm_module.expanduser().resolve()
        phasar = shutil.which("phasar-cli")
        provider = "phasar-cli"
        if not phasar:
            status = "tool-unavailable"
            notes.append("PhASAR `phasar-cli` binary not installed on PATH; install PhASAR for typestate queries")
        else:
            proc = subprocess.run(
                [phasar, "-m", str(mod_path), "-D", "ide-typestate", "--analysis-config", str(cfg_path)],
                capture_output=True,
                text=True,
                check=False,
                timeout=max(5.0, timeout),
            )
            matched = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if exact_target in ln][:50]
            results = [{"match": ln} for ln in matched]
            if proc.returncode != 0:
                notes.append(f"phasar-cli exited with code {proc.returncode}")

    else:
        live_ok = False
        if joern_endpoint and source_root is not None and source_root.is_dir():
            live_res, live_err = _live_joern_query(
                joern_endpoint, source_root, qkind, exact_target, depth, timeout=min(15.0, timeout)
            )
            if live_res is not None:
                live_ok = True
                provider = "joern-server"
                results = live_res
                if qkind == "callers":
                    zero_callers = len(results) == 0
            elif live_err:
                notes.append(f"{live_err}; falling back to local unified CPG")

        if not live_ok:
            cpg = _load_unified_cpg(store, source_root)
            edges = cpg.get("edges") or []
            symbols = cpg.get("symbols") or {}
            guards_by_fn = cpg.get("guardsByFunction") or {}
            field_accesses = cpg.get("fieldAccesses") or {}
            slices = cpg.get("dataflowSlices") or []
            is_partial_index = bool(cpg.get("truncated")) or bool(cpg.get("scoped"))

            if qkind == "callers":
                caller_names = sorted({str(e[0]) for e in edges if isinstance(e, list) and len(e) == 2 and str(e[1]) == exact_target})
                for cname in caller_names:
                    locs = symbols.get(cname) or [{"name": cname, "filePath": "", "startLine": 0, "endLine": 0}]
                    results.extend(locs)
                # Soundness rule: NEVER claim zeroCallers=True on a truncated or partial-scope index!
                zero_callers = (not is_partial_index) and (len(results) == 0) and (exact_target in symbols)
                if is_partial_index and len(results) == 0:
                    notes.append("index is truncated or scoped; zeroCallers kept false (callers may exist outside indexed files)")
            elif qkind == "callees":
                callee_names = sorted({str(e[1]) for e in edges if isinstance(e, list) and len(e) == 2 and str(e[0]) == exact_target})
                for cname in callee_names:
                    locs = symbols.get(cname) or [{"name": cname, "filePath": "", "startLine": 0, "endLine": 0}]
                    results.extend(locs)
            elif qkind == "guards":
                results = list(guards_by_fn.get(exact_target) or [])
                if not results:
                    callers = {str(e[0]) for e in edges if isinstance(e, list) and len(e) == 2 and str(e[1]) == exact_target}
                    for c in sorted(callers):
                        results.extend(guards_by_fn.get(c) or [])
            elif qkind == "paired-consumers":
                results = list(field_accesses.get(exact_target) or [])
                if not results and ("->" in exact_target or "." in exact_target):
                    tail = exact_target.split("->")[-1].split(".")[-1]
                    results = list(field_accesses.get(tail) or [])
            elif qkind == "slice":
                frontier = {exact_target}
                seen = {exact_target}
                paths: list[dict[str, Any]] = []
                for hop in range(1, max(1, min(int(depth), 10)) + 1):
                    nxt: set[str] = set()
                    for e in edges:
                        if isinstance(e, list) and len(e) == 2 and str(e[1]) in frontier and str(e[0]) not in seen:
                            caller, callee = str(e[0]), str(e[1])
                            seen.add(caller)
                            nxt.add(caller)
                            locs = symbols.get(caller) or [{}]
                            paths.append(
                                {
                                    "hop": hop,
                                    "caller": caller,
                                    "callee": callee,
                                    "filePath": locs[0].get("filePath", ""),
                                    "startLine": locs[0].get("startLine", 0),
                                }
                            )
                    frontier = nxt
                    if not frontier:
                        break
                for sl in slices:
                    if sl.get("callee") == exact_target or sl.get("caller") == exact_target:
                        paths.append({"hop": 0, **sl})
                results = paths

    obs = _record_inert_tool_obs(
        store,
        prefix="CPG",
        tool="cpg",
        actor=actor,
        payload={
            "action": "query",
            "queryKind": qkind,
            "target": exact_target,
            "fromMap": map_info["mapId"],
            "fromMapFile": map_info.get("filePath"),
            "provider": provider,
            "status": status,
            "depth": int(depth),
            "resultCount": len(results),
            "results": results[:100],
            "zeroCallers": zero_callers,
            "throttle": {**throttle, "queriesSinceReset": throttle["queriesSinceReset"] + 1},
            "notes": notes,
            "reminder": "Open and `krineon map record` any newly discovered FILE:LINE before calling `queue push` or `hypothesize`.",
        },
        counts_toward_throttle=True,
    )
    return obs


# ---------------------------------------------------------------------------
# P0-4: First-Class `krineon z3-solve` (Source-Bound Seed Solver Only)
# ---------------------------------------------------------------------------
def _normalized_src(s: str) -> str:
    return " ".join(s.split())


def _validate_z3_source_binding(spec: dict[str, Any], source_root: Path) -> dict[str, Any]:
    """Unconditionally enforce source-bound Z3 constraints (no --allow-unbound-z3 escape hatch)."""
    binding = spec.get("implementationBinding")
    if not isinstance(binding, dict):
        raise ValueError(
            "z3-solve refuses unbound specs: JSON spec MUST include `implementationBinding` "
            "(sourceFile, startLine, endLine, expression, constraintExtraction='manual-transcription')"
        )
    rel_raw = str(binding.get("sourceFile") or "").strip().lstrip("./")
    rel = Path(rel_raw)
    if not rel_raw or rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"implementationBinding.sourceFile must be a relative path inside source root (got {rel_raw!r})")
    root = source_root.expanduser().resolve()
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError("implementationBinding.sourceFile escapes source root") from exc
    if not target.is_file():
        raise ValueError(f"implementationBinding source file not found: {rel_raw!r}")
    start = int(binding.get("startLine") or 0)
    end = int(binding.get("endLine") or 0)
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if start < 1 or end < start or end > len(lines):
        raise ValueError(f"implementationBinding line range {start}-{end} invalid for {rel_raw} ({len(lines)} lines)")
    fragment = "\n".join(lines[start - 1 : end]) + "\n"
    expr = str(binding.get("expression") or "").strip()
    if not expr:
        raise ValueError("implementationBinding requires a non-empty `expression` matching the source fragment")
    if _normalized_src(expr) not in _normalized_src(fragment):
        raise ValueError(
            f"implementationBinding expression {expr!r} not found verbatim in {rel_raw}:{start}-{end}"
        )
    extraction = str(binding.get("constraintExtraction") or "manual-transcription")
    if extraction != "manual-transcription":
        raise ValueError("implementationBinding.constraintExtraction must be 'manual-transcription'")
    return {
        "sourceBound": True,
        "sourceFragmentMatched": True,
        "sourceFile": rel.as_posix(),
        "startLine": start,
        "endLine": end,
        "expression": expr,
        "constraintExtraction": extraction,
        "fragmentSha256": hashlib.sha256(fragment.encode("utf-8")).hexdigest(),
    }


def _build_smtlib_for_spec(spec: dict[str, Any]) -> tuple[str, dict[str, str]]:
    kind = str(spec.get("kind") or "custom-smt")
    if kind == "custom-smt":
        variables = spec.get("variables")
        constraints = spec.get("constraints")
        if not isinstance(variables, list) or not variables or not isinstance(constraints, list) or not constraints:
            raise ValueError("custom-smt spec requires non-empty `variables` and `constraints` lists")
        lines = ["(set-option :produce-models true)"]
        sorts: dict[str, str] = {}
        for v in variables:
            if not isinstance(v, dict) or not v.get("name"):
                raise ValueError("each variable must be an object with `name` and `sort`")
            name = str(v["name"]).strip()
            sort = str(v.get("sort") or "Int").strip()
            sorts[name] = sort
            lines.append(f"(declare-const {name} {sort})")
        for c in constraints:
            lines.append(f"(assert {str(c).strip()})")
        lines.append("(check-sat)")
        lines.append("(get-value (" + " ".join(sorts.keys()) + "))")
        return "\n".join(lines) + "\n", sorts

    bits = int(spec.get("bits") or 32)
    target = int(spec.get("target") or 0)
    mod = 1 << bits
    min_x = int(spec.get("minX", 0))
    max_x = int(spec.get("maxX", mod - 1))
    min_y = int(spec.get("minY", 0))
    max_y = int(spec.get("maxY", mod - 1))
    lines = ["(set-option :produce-models true)", "(declare-const x Int)"]
    sorts = {"x": "Int"}
    lines.append(f"(assert (and (>= x {min_x}) (<= x {max_x})))")
    if kind == "truncate":
        lines.append(f"(assert (= (mod x {mod}) {target % mod}))")
    else:
        lines.append("(declare-const y Int)")
        sorts["y"] = "Int"
        lines.append(f"(assert (and (>= y {min_y}) (<= y {max_y})))")
        if kind == "mul-wrap":
            lines.append(f"(assert (>= (* x y) {mod}))")
            lines.append(f"(assert (= (mod (* x y) {mod}) {target % mod}))")
        elif kind == "add-wrap":
            lines.append(f"(assert (>= (+ x y) {mod}))")
            lines.append(f"(assert (= (mod (+ x y) {mod}) {target % mod}))")
        elif kind == "sub-underflow":
            lines.append("(assert (< x y))")
            lines.append(f"(assert (= (mod (- x y) {mod}) {target % mod}))")
        else:
            raise ValueError(f"unsupported z3 spec kind: {kind!r}")
    lines.append("(check-sat)")
    lines.append("(get-value (" + " ".join(sorts.keys()) + "))")
    return "\n".join(lines) + "\n", sorts


def _encode_seed_value(value: Any, bits: int, sort: str) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"sort": sort, "bool": value}
    if isinstance(value, int):
        unsigned = value % (1 << bits)
        wire = value if value >= 0 else unsigned
        nbytes = max(1, math.ceil(max(wire.bit_length(), bits) / 8))
        return {
            "sort": sort,
            "integer": value,
            "decimalAscii": str(value),
            "hexAscii": format(unsigned, "x"),
            "bigEndianHex": wire.to_bytes(nbytes, "big", signed=False).hex(),
            "littleEndianHex": wire.to_bytes(nbytes, "little", signed=False).hex(),
        }
    text = str(value)
    return {"sort": sort, "string": text, "utf8Hex": text.encode("utf-8").hex(), "length": len(text)}


def _solve_smtlib(smt: str, sorts: dict[str, str], *, timeout: int = 30) -> tuple[str, dict[str, Any]]:
    # Prefer Python z3 module (in .venv) for rich typed model extraction, fall back to `z3` CLI
    if importlib.util.find_spec("z3") is not None:
        import z3  # type: ignore[import-not-found]

        solver = z3.Solver()
        solver.set("timeout", max(1000, int(timeout) * 1000))
        # Strip (check-sat)/(get-value ...) for parse_smt2_string
        decl_lines = [ln for ln in smt.splitlines() if not ln.strip().startswith(("(check-sat", "(get-value", "(set-option"))]
        assertions = z3.parse_smt2_string("\n".join(decl_lines) + "\n")
        solver.add(assertions)
        chk = solver.check()
        if chk != z3.sat:
            return str(chk), {}
        model = solver.model()
        out: dict[str, Any] = {}
        for d in model.decls():
            name = d.name()
            if name not in sorts:
                continue
            val = model[d]
            if z3.is_bool(val):
                out[name] = z3.is_true(val)
            elif z3.is_int_value(val):
                out[name] = int(val.as_long())
            elif z3.is_bv_value(val):
                out[name] = int(val.as_long())
            elif z3.is_string_value(val):
                out[name] = str(val.as_string())
            else:
                out[name] = str(val)
        return "sat", out

    z3_bin = shutil.which("z3")
    if not z3_bin:
        raise ValueError("neither Python `z3-solver` nor `z3` CLI is installed")
    proc = subprocess.run([z3_bin, "-in"], input=smt, capture_output=True, text=True, check=False, timeout=max(1, timeout))
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise ValueError(f"z3 produced empty output: {proc.stderr.strip()}")
    sat_status = lines[0]
    if sat_status != "sat":
        return sat_status, {}
    body = " ".join(lines[1:])
    out = {}
    for name in sorts:
        m = re.search(rf"\({re.escape(name)}\s+(#x[0-9a-fA-F]+|#b[01]+|\(-\s+\d+\)|\d+|\"[^\"]*\"|true|false)\)", body)
        if not m:
            continue
        raw = m.group(1)
        if raw.startswith("#x"):
            out[name] = int(raw[2:], 16)
        elif raw.startswith("#b"):
            out[name] = int(raw[2:], 2)
        elif raw.startswith("(-"):
            out[name] = -int(re.search(r"\d+", raw).group(0))  # type: ignore[union-attr]
        elif raw.startswith('"'):
            out[name] = raw[1:-1]
        elif raw in ("true", "false"):
            out[name] = raw == "true"
        else:
            out[name] = int(raw)
    return "sat", out


def z3_solve_bound(
    store: CampaignStore,
    *,
    from_map: str,
    spec_path: Path,
    source_root: Path,
    emit_dir: Path | None = None,
    actor: str = "ai",
    timeout: int = 30,
) -> dict[str, Any]:
    """Run a strictly source-bound Z3 seed solver (no unbound mode; stamps runtimeValidated=False)."""
    map_info = _require_valid_map(store, from_map, source_root)
    sp = spec_path.expanduser().resolve()
    if not sp.is_file():
        raise ValueError(f"z3 spec file not found: {sp}")
    spec = json.loads(sp.read_text(encoding="utf-8"))
    if not isinstance(spec, dict):
        raise ValueError("z3 spec must be a JSON object")

    binding = _validate_z3_source_binding(spec, source_root)
    # Also ensure the bound source site itself has been mapped by the AI!
    ok_start, _ = is_site_mapped(store, binding["sourceFile"], binding["startLine"], source_root)
    if not ok_start:
        raise ValueError(
            f"bound source site {binding['sourceFile']}:{binding['startLine']} is not inside any AI MAP-* chunk; "
            "run `krineon map record` on that slice before solving"
        )

    smt, sorts = _build_smtlib_for_spec(spec)
    sat_status, raw_model = _solve_smtlib(smt, sorts, timeout=timeout)
    bits = int(spec.get("bits") or spec.get("consumerBits") or 32)
    encoded = {k: _encode_seed_value(v, bits, sorts.get(k, "Int")) for k, v in raw_model.items()}

    emitted_files: list[str] = []
    if sat_status == "sat" and emit_dir is not None:
        out_d = emit_dir.expanduser().resolve()
        out_d.mkdir(parents=True, exist_ok=True)
        for name, enc in encoded.items():
            if "bigEndianHex" in enc:
                be = out_d / f"{name}.big-endian.bin"
                le = out_d / f"{name}.little-endian.bin"
                dec = out_d / f"{name}.decimal.txt"
                hx = out_d / f"{name}.hex.txt"
                be.write_bytes(bytes.fromhex(enc["bigEndianHex"]))
                le.write_bytes(bytes.fromhex(enc["littleEndianHex"]))
                dec.write_text(enc["decimalAscii"] + "\n", encoding="ascii")
                hx.write_text(enc["hexAscii"] + "\n", encoding="ascii")
                emitted_files.extend([str(be), str(le), str(dec), str(hx)])
            elif "utf8Hex" in enc:
                uf = out_d / f"{name}.utf8.bin"
                uf.write_bytes(bytes.fromhex(enc["utf8Hex"]))
                emitted_files.append(str(uf))

    return _record_inert_tool_obs(
        store,
        prefix="Z3",
        tool="z3",
        actor=actor,
        payload={
            "action": "solve",
            "fromMap": map_info["mapId"],
            "status": sat_status,
            "runtimeValidated": False,
            "implementationBinding": binding,
            "model": encoded,
            "emittedSeeds": emitted_files,
            "provenance": {
                "staticConstraintLead": True,
                "runtimeValidated": False,
                "note": "Neither SAT nor UNSAT closes or confirms any hypothesis without a subsequent reached:true `probe` / `run-experiment`.",
            },
        },
        counts_toward_throttle=False,
    )


# ---------------------------------------------------------------------------
# P0-5: First-Class `krineon rea ingest` Artifact Differential Gate
# ---------------------------------------------------------------------------
def rea_ingest(
    store: CampaignStore,
    *,
    artifact_path: Path,
    evidence_json: Path,
    operation: str,
    source_root: Path | None = None,
    from_map: str = "",
    actor: str = "ai",
) -> dict[str, Any]:
    """Ingest and validate an REA static Evidence bundle pinned to a CAS SHA-256 artifact."""
    op = operation.strip().lower()
    if op not in REA_OPERATIONS:
        raise ValueError(f"rea ingest --operation must be one of {', '.join(REA_OPERATIONS)} (got {op!r})")
    art = artifact_path.expanduser().resolve()
    if not art.is_file():
        raise ValueError(f"artifact file not found: {art}")
    evp = evidence_json.expanduser().resolve()
    if not evp.is_file():
        raise ValueError(f"REA evidence JSON not found: {evp}")

    ev = json.loads(evp.read_text(encoding="utf-8"))
    if not isinstance(ev, dict):
        raise ValueError("REA evidence must be a JSON object")

    # Enforce strict REA Evidence contract (references/rea.md)
    evidence_id = str(ev.get("evidence_id") or "").strip()
    if not evidence_id:
        raise ValueError("REA evidence missing required `evidence_id`")
    if "normalized_result" not in ev or ev.get("normalized_result") is None:
        raise ValueError("REA evidence missing required `normalized_result`")
    if "analysis_profile" not in ev:
        raise ValueError("REA evidence missing required `analysis_profile` key (may be explicit null when unavailable)")
    coverage_val = ev.get("coverage")
    limitations = ev.get("limitations")
    if coverage_val is None and limitations is None:
        raise ValueError("REA evidence must declare explicit `coverage` and/or `limitations`")

    # Reject partial-coverage absence claims!
    cov_str = str(coverage_val or "unknown").strip().lower()
    if isinstance(coverage_val, dict):
        cov_str = str(coverage_val.get("status") or coverage_val.get("completeness") or "unknown").strip().lower()
    norm = ev.get("normalized_result")
    claims_absence = bool(ev.get("absenceClaim")) or str(ev.get("claimType") or "").lower() == "absence"
    if isinstance(norm, dict) and (bool(norm.get("absenceClaim")) or str(norm.get("claimType") or "").lower() == "absence"):
        claims_absence = True
    if claims_absence and cov_str != "complete":
        raise ValueError(
            f"REA absence claim rejected: coverage is {cov_str!r}, not 'complete'; "
            "an empty result with partial or unknown coverage is an unknown, not a negative proof"
        )

    # Pin artifact via CAS SHA-256 (`ingest_artifact`)
    art_out = store.root / "artifacts" / f"rea-{art.stem}"
    manifest = ingest_artifact(art, art_out, restore=False)
    actual_sha = str(manifest["artifact"]["sourceSha256"])
    declared_sha = str(ev.get("artifact_sha256") or "").strip().lower()
    if declared_sha and declared_sha != actual_sha.lower():
        raise ValueError(
            f"REA evidence artifact_sha256 mismatch: evidence says {declared_sha}, actual artifact is {actual_sha}"
        )
    manifest_blob = store.put_blob(json.dumps(manifest, sort_keys=True).encode("utf-8"), media_type="application/json")
    art_node_id = f"ART-{actual_sha[:16]}"
    store.upsert_node(
        art_node_id,
        "artifact_inventory",
        fingerprint=actual_sha,
        payload={
            "source": str(art),
            "kind": manifest["artifact"]["kind"],
            "memberCount": manifest["artifact"]["memberCount"],
            "decodedBytes": manifest["artifact"]["decodedBytes"],
            "output": str(art_out),
        },
        blob_sha256=manifest_blob,
    )

    map_info: dict[str, Any] | None = None
    if from_map.strip():
        map_info = _require_valid_map(store, from_map, source_root)

    # Sandbox ALL decompiled/artifact text strictly as an untrusted CAS blob
    untrusted_blob = store.put_blob(
        json.dumps({"untrustedTargetContent": True, "evidence": ev}, sort_keys=True).encode("utf-8"),
        media_type="application/json",
    )

    obs = _record_inert_tool_obs(
        store,
        prefix="REA",
        tool="rea",
        actor=actor,
        payload={
            "action": "ingest",
            "operation": op,
            "evidenceId": evidence_id,
            "artifactNodeId": art_node_id,
            "artifactSha256": actual_sha,
            "artifactPath": str(art),
            "analysisProfile": ev.get("analysis_profile"),
            "coverage": coverage_val,
            "limitations": limitations,
            "untrustedEvidenceBlobSha256": untrusted_blob,
            "untrustedContent": True,
            "runtimeValidated": False,
            "fromMap": map_info["mapId"] if map_info else None,
            "sourceBacked": bool(source_root is not None and source_root.is_dir()),
            "differentialRule": (
                "On source-backed repos, attach this OBS-TOOL-REA-* to a TENSION-*/HYP-* alongside a mapped source MAP-* site "
                "and confirm any source-vs-artifact divergence dynamically via `probe` / `verify`."
            ),
        },
        counts_toward_throttle=False,
    )
    store.link_if_exists(obs["observationId"], art_node_id, "observes_artifact")
    if map_info:
        store.link_if_exists(obs["observationId"], map_info["mapId"], "compares_map")
    return obs


# ---------------------------------------------------------------------------
# P1-2: AI-Authored Variant Sweeps (`krineon sweep`) & Epoch 3 Challenger Infer
# ---------------------------------------------------------------------------
def run_variant_sweep(
    store: CampaignStore,
    *,
    source_root: Path,
    from_verdict: str = "",
    from_map: str = "",
    query_file: Path | None = None,
    pysa_models: Path | None = None,
    codeql_db: Path | None = None,
    actor: str = "ai",
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Run an AI-authored custom `.ql` or `.pysa` sibling sweep (stock rule packs hard-banned)."""
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"source directory not found: {root}")

    vid = from_verdict.strip()
    mid = from_map.strip()
    if not vid and not mid:
        raise ValueError("sweep requires --from-verdict VRD-... or --from-map MAP-... (cannot sweep blindly at t=0)")
    if vid:
        known = {str(v["id"]) for v in list_verdicts(store.conn)}
        if vid not in known:
            raise ValueError(f"unknown verdict {vid!r} for --from-verdict")
    if mid:
        _require_valid_map(store, mid, root)

    if query_file is None and pysa_models is None:
        raise ValueError("sweep requires an AI-authored --query custom.ql OR --pysa-models <dir>")
    if query_file is not None and pysa_models is not None:
        raise ValueError("pass either --query custom.ql OR --pysa-models <dir>, not both")

    throttle = _check_query_throttle(store, actor)
    hits: list[dict[str, Any]] = []
    notes: list[str] = []
    status = "completed"
    engine = ""
    artifact_ref = ""

    if query_file is not None:
        raw_q = str(query_file)
        if _BANNED_CODEQL_PACK_RE.search(raw_q):
            raise ValueError(
                f"stock CodeQL rule packs are banned ({raw_q!r}); write a bespoke local .ql query file for your discovered pattern"
            )
        qf = query_file.expanduser().resolve()
        if not qf.is_file() or qf.suffix.lower() != ".ql":
            raise ValueError(f"--query must be an existing local AI-authored .ql file (got {raw_q!r})")
        qtext = qf.read_text(encoding="utf-8", errors="replace")
        if _BANNED_CODEQL_PACK_RE.search(qtext):
            raise ValueError("custom .ql query cannot import or invoke banned stock security-and-quality rule packs")
        engine = "codeql-custom-ql"
        artifact_ref = str(qf)
        cql = shutil.which("codeql")
        if not cql:
            status = "tool-unavailable"
            notes.append("`codeql` CLI not on PATH; custom .ql validated and recorded")
        elif codeql_db is None or not codeql_db.expanduser().resolve().is_dir():
            status = "needs-database"
            notes.append("pass --codeql-db <dir> created for this pinned checkout to execute the custom .ql query")
        else:
            with tempfile.TemporaryDirectory(prefix="krineon-ql-") as td:
                bqrs = Path(td) / "out.bqrs"
                proc = subprocess.run(
                    [cql, "query", "run", "-d", str(codeql_db.expanduser().resolve()), "-o", str(bqrs), str(qf)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=max(5.0, timeout),
                )
                if proc.returncode != 0:
                    status = "tool-error"
                    notes.append(proc.stderr.strip()[:400])
                elif bqrs.is_file():
                    dec = subprocess.run(
                        [cql, "bqrs", "decode", "--format=json", str(bqrs)],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=30.0,
                    )
                    if dec.returncode == 0 and dec.stdout.strip():
                        try:
                            data = json.loads(dec.stdout)
                            hits = [{"raw": data}]
                        except ValueError:
                            notes.append("could not parse decoded BQRS JSON")
    else:
        assert pysa_models is not None
        mdir = pysa_models.expanduser().resolve()
        if not mdir.is_dir():
            raise ValueError(f"--pysa-models must be a directory containing AI-authored .pysa model files: {mdir}")
        pysa_files = sorted(mdir.glob("*.pysa"))
        if not pysa_files:
            raise ValueError(f"--pysa-models directory {mdir} contains no .pysa files")
        engine = "pysa-custom-models"
        artifact_ref = str(mdir)
        pyre = shutil.which("pyre")
        if not pyre:
            status = "tool-unavailable"
            notes.append("`pyre` CLI not on PATH; custom .pysa models validated and recorded")
        else:
            proc = subprocess.run(
                [pyre, "--source-directory", str(root), "analyze", "--taint-models-path", str(mdir)],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
                timeout=max(10.0, timeout),
            )
            if proc.returncode != 0:
                status = "tool-error"
                notes.append((proc.stderr or proc.stdout).strip()[:400])
            elif proc.stdout.strip():
                try:
                    parsed = json.loads(proc.stdout)
                    if isinstance(parsed, list):
                        hits = parsed[:100]
                except ValueError:
                    notes.append("pyre output was non-JSON")

    return _record_inert_tool_obs(
        store,
        prefix="SWEEP",
        tool="sweep",
        actor=actor,
        payload={
            "action": "sweep",
            "engine": engine,
            "fromVerdict": vid or None,
            "fromMap": mid or None,
            "customSpec": artifact_ref,
            "status": status,
            "hitCount": len(hits),
            "hits": hits[:100],
            "notes": notes,
            "throttle": {**throttle, "queriesSinceReset": throttle["queriesSinceReset"] + 1},
            "reminder": "Every sweep hit requires reading source and recording `krineon map record` before entering `queue push`.",
        },
        counts_toward_throttle=True,
    )


def run_challenger_infer(
    store: CampaignStore,
    *,
    subsystem: str,
    challenger: str,
    build_spec: Path,
    source_root: Path,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Epoch 3 Challenger-only Infer Pulse run (strictly blocked in Epochs 1 & 2, originator-disjoint)."""
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"source directory not found: {root}")
    chal = challenger.strip()
    if not chal:
        raise ValueError("challenge infer requires --challenger")

    ep = epoch_status(store, root)
    if int(ep["currentEpoch"]) < 3:
        raise ValueError(
            f"challenge infer is locked until Epoch 3 (currentEpoch={ep['currentEpoch']}); "
            "Infer Pulse is reserved exclusively for Epoch 3 originator-disjoint Challengers after blind-reading raw source"
        )

    orig_set = _subsystem_originators(store, subsystem)
    if chal in orig_set:
        raise ValueError(
            f"challenger {chal!r} must be originator-disjoint from subsystem {subsystem!r} author(s): {sorted(orig_set)}"
        )

    sub_files = {
        f["filePath"]
        for f in production_files(root)
        if f["subsystem"] == subsystem or f["filePath"] == subsystem
    }
    if not sub_files:
        raise ValueError(f"unknown subsystem {subsystem!r} in {root}")

    bsp = build_spec.expanduser().resolve()
    if not bsp.is_file():
        raise ValueError(f"--build-spec JSON file not found: {bsp}")
    spec = json.loads(bsp.read_text(encoding="utf-8"))
    if not isinstance(spec, dict):
        raise ValueError("--build-spec must be a JSON object")
    cmd = spec.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) and x for x in cmd):
        raise ValueError("--build-spec `command` must be a non-empty argv array of strings (shell strings rejected)")
    wd_rel = str(spec.get("workingDirectory") or ".").strip()
    wd = (root / wd_rel).resolve()
    try:
        wd.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"--build-spec workingDirectory escapes source root: {wd_rel!r}") from exc

    infer_bin = shutil.which("infer")
    status = "completed"
    diagnostics: list[dict[str, Any]] = []
    notes: list[str] = []

    if not infer_bin:
        status = "tool-unavailable"
        notes.append("`infer` binary not installed on PATH; install Meta Infer via `install-tools --tool infer --apply`")
    else:
        with tempfile.TemporaryDirectory(prefix="krineon-infer-") as td:
            out_dir = Path(td) / "infer-out"
            proc = subprocess.run(
                [infer_bin, "run", "--pulse-only", "-o", str(out_dir), "--", *cmd],
                cwd=wd,
                capture_output=True,
                text=True,
                check=False,
                timeout=max(10.0, timeout),
            )
            rep = out_dir / "report.json"
            if rep.is_file():
                try:
                    raw_issues = json.loads(rep.read_text(encoding="utf-8"))
                    if isinstance(raw_issues, list):
                        for iss in raw_issues:
                            fp_rel = str(iss.get("file") or "").lstrip("./")
                            if not sub_files or fp_rel in sub_files or any(fp_rel.endswith(f"/{sf}") for sf in sub_files):
                                diagnostics.append(
                                    {
                                        "bugType": iss.get("bug_type"),
                                        "filePath": fp_rel,
                                        "line": iss.get("line"),
                                        "procedure": iss.get("procedure"),
                                        "qualifier": str(iss.get("qualifier") or "")[:240],
                                    }
                                )
                except ValueError:
                    notes.append("failed to parse infer report.json")
            elif proc.returncode != 0:
                status = "tool-error"
                notes.append((proc.stderr or proc.stdout).strip()[:400])

    return _record_inert_tool_obs(
        store,
        prefix="INFER",
        tool="infer",
        actor=chal,
        payload={
            "action": "challenger-infer",
            "subsystem": subsystem,
            "challenger": chal,
            "epoch": int(ep["currentEpoch"]),
            "buildCommand": cmd,
            "status": status,
            "diagnosticCount": len(diagnostics),
            "diagnostics": diagnostics[:100],
            "notes": notes,
            "reminder": (
                "If Infer Pulse reveals an interprocedural lifetime/ownership path Worker A missed, "
                "verify it in source and issue `krineon challenge submit --verdict REJECT_SHALLOW --new-tension ...`."
            ),
        },
        counts_toward_throttle=False,
    )
