"""First-Principles Researcher-Referee Loop: Territory Odometer, AI Blackboard, Tension Queue, Challenger Critique & 3 Epochs.

Division of labor (Krineon v2.4):
- Finding creepy areas: 100% AI reasoning (zero regexes, zero AST bug heuristics, zero risk scoring).
- Designing harnesses/flows: 100% AI-authored (zero generic auto-harness generation).
- Fighting laziness & fatigue: Krineon tracks unread production LoC (<=300-line bounded chunks),
  verifies execution reach (`reached: true`), dispatches fresh `fork_turns="none"` subagents from
  the AI's Tension Queue with compounded Notebook invariants, enforces originator-disjoint
  Challenger critique (`REJECT_SHALLOW` / `ATTEST_DEEP`), and locks `finish` across 3 Epochs.
- Proving truth: 100% ProofKernel (`verify`, `chain verify`, `repair`).

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from krineon.discovery.blindspots import TEST_PATH_RE
from krineon.discovery.cleanroom import is_cleanroom_excluded, list_cleanroom_files
from krineon.store.coverage import parse_guard_citation, standing_verdicts
from krineon.store.dag import CampaignStore, get_node, hash_source_snippet, list_nodes

MAX_CHUNK_LINES = 300
MAX_SUBSYSTEM_LOC = 2500
MIN_DECOMP_CHARS = 16
MIN_DECOMP_WORDS = 3
_PRODUCTION_EXTS = frozenset(
    {
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
        ".rs", ".go", ".py",
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
        ".java", ".kt", ".rb", ".php", ".cs", ".swift", ".sol",
    }
)
NOTEBOOK_CATEGORIES = ("invariant", "ownership", "lock_order", "trust_state", "lifecycle", "state_machine")
TENSION_PRIORITIES = ("high", "normal", "low")
TENSION_RESOLUTIONS = ("confirmed-bug", "falsified-safe", "unreachable")
CHALLENGE_VERDICTS = ("REJECT_SHALLOW", "ATTEST_DEEP")
_SITE_RE = re.compile(r"^(.+):(\d+)$")
_EPOCH_NODE_ID = "EPOCH-STATE"
_SCOPE_NODE_ID = "CAMPAIGN-SCOPE"


def _normalize_scope_dir(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/").strip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:].lstrip("/")
    p = Path(cleaned)
    if not cleaned or p.is_absolute() or ".." in p.parts:
        raise ValueError(f"--scope-dir must be a safe relative directory path inside source root (got {raw!r})")
    return cleaned


def set_campaign_scope(
    store: CampaignStore,
    *,
    scope_dirs: tuple[str, ...] = (),
    scope_subsystems: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Persist optional campaign attack-surface scope (`--scope-dir` / `--scope-subsystem`) in `store/krineon.db`."""
    dirs = sorted({_normalize_scope_dir(d) for d in scope_dirs if str(d).strip()})
    subs = sorted({str(s).strip().strip("/") for s in scope_subsystems if str(s).strip()})
    payload = {
        "stage": "scope",
        "scopeDirs": dirs,
        "scopeSubsystems": subs,
        "scoped": bool(dirs or subs),
        "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    store.upsert_node(_SCOPE_NODE_ID, "campaign_scope", fingerprint=_SCOPE_NODE_ID, payload=payload)
    return payload


def get_campaign_scope(
    store: CampaignStore | None,
    *,
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Resolve effective campaign scope from explicit overrides, DAG store, or `campaign.json`."""
    dirs: list[str] = []
    subs: list[str] = []
    if store is not None:
        snode = get_node(store.conn, _SCOPE_NODE_ID)
        if snode is not None:
            sp = snode.get("payload") or {}
            dirs = [str(d) for d in (sp.get("scopeDirs") or ()) if str(d).strip()]
            subs = [str(s) for s in (sp.get("scopeSubsystems") or ()) if str(s).strip()]
        else:
            meta_p = store.root / "campaign.json"
            if meta_p.is_file():
                try:
                    meta = json.loads(meta_p.read_text(encoding="utf-8"))
                    dirs = [str(d) for d in (meta.get("scopeDirs") or ()) if str(d).strip()]
                    subs = [str(s) for s in (meta.get("scopeSubsystems") or ()) if str(s).strip()]
                except (OSError, ValueError):
                    pass
    if scope_dirs:
        dirs = sorted({_normalize_scope_dir(d) for d in scope_dirs if str(d).strip()})
    if scope_subsystems:
        subs = sorted({str(s).strip().strip("/") for s in scope_subsystems if str(s).strip()})
    return {"scopeDirs": dirs, "scopeSubsystems": subs, "scoped": bool(dirs or subs)}


def file_in_scope(
    rel: str,
    *,
    subsystem: str = "",
    scope_dirs: tuple[str, ...] = (),
    scope_subsystems: tuple[str, ...] = (),
) -> bool:
    """Return True if ``rel`` falls within pinned ``scope_dirs`` / ``scope_subsystems`` (or unscoped)."""
    if not scope_dirs and not scope_subsystems:
        return True
    norm = rel.strip().replace("\\", "/").lstrip("./")
    if scope_dirs:
        for d in scope_dirs:
            dn = d.strip().replace("\\", "/").strip("/")
            if norm == dn or norm.startswith(dn + "/"):
                return True
    if scope_subsystems:
        sub = subsystem or _subsystem_for_file(norm)
        for wanted in scope_subsystems:
            wn = wanted.strip().strip("/")
            if sub == wn or sub.startswith(wn + "/") or sub.startswith(wn + "#") or norm == wn or norm.startswith(wn + "/"):
                return True
    return False


def _subsystem_for_file(rel: str) -> str:
    parts = Path(rel).parts
    if len(parts) >= 2:
        return parts[0]
    return Path(rel).name


def _stem_prefix(rel: str) -> str:
    p = Path(rel)
    dir_prefix = p.parts[0] if len(p.parts) >= 2 else ""
    segs = [s for s in re.split(r"[_-]", p.stem) if s]
    pref = "_".join(segs[:2]) if len(segs) >= 2 else p.stem
    return f"{dir_prefix}/{pref}" if dir_prefix else pref


def _partition_subsystems(entries: list[dict[str, Any]], *, max_loc: int = MAX_SUBSYSTEM_LOC) -> list[dict[str, Any]]:
    """Deterministically cap every challengeable subsystem unit at <= 2,500 LoC (prefix-grouped, then sharded)."""
    by_top: dict[str, list[dict[str, Any]]] = {}
    for item in entries:
        by_top.setdefault(_subsystem_for_file(item["filePath"]), []).append(item)

    result: list[dict[str, Any]] = []
    for top, group in sorted(by_top.items()):
        total = sum(int(x["lines"]) for x in group)
        if total <= max_loc or len(group) == 1:
            for x in group:
                result.append({**x, "subsystem": top})
            continue
        # Directory exceeds 2,500 LoC (e.g. nghttp2 lib/ or src/): group by filename prefix
        by_pref: dict[str, list[dict[str, Any]]] = {}
        for x in group:
            by_pref.setdefault(_stem_prefix(x["filePath"]), []).append(x)
        for pref, pgroup in sorted(by_pref.items()):
            ptot = sum(int(x["lines"]) for x in pgroup)
            if ptot <= max_loc or len(pgroup) == 1:
                for x in pgroup:
                    result.append({**x, "subsystem": pref})
                continue
            # Prefix bucket still exceeds 2,500 LoC: deterministically shard into <= 2,500 LoC slices
            shard_idx = 1
            acc: list[dict[str, Any]] = []
            acc_loc = 0
            for x in sorted(pgroup, key=lambda it: it["filePath"]):
                ln = int(x["lines"])
                if acc and acc_loc + ln > max_loc:
                    sname = f"{pref}#{shard_idx}"
                    for a in acc:
                        result.append({**a, "subsystem": sname})
                    shard_idx += 1
                    acc = [x]
                    acc_loc = ln
                else:
                    acc.append(x)
                    acc_loc += ln
            if acc:
                sname = f"{pref}#{shard_idx}" if shard_idx > 1 else pref
                for a in acc:
                    result.append({**a, "subsystem": sname})
    result.sort(key=lambda it: it["filePath"])
    return result


def _validate_substantive_text(label: str, text: str) -> str:
    cleaned = text.strip()
    words = [w for w in re.split(r"\s+", cleaned) if w]
    if len(cleaned) < MIN_DECOMP_CHARS or len(words) < MIN_DECOMP_WORDS:
        raise ValueError(
            f"{label} must be a substantive architectural description "
            f"(>= {MIN_DECOMP_CHARS} chars and >= {MIN_DECOMP_WORDS} words, got {cleaned!r})"
        )
    return cleaned


def _parse_site(raw: str, source_root: Path | None) -> dict[str, Any]:
    text = raw.strip()
    if not text:
        return {"filePath": "", "line": 0, "snippetSha256": None, "snippet": ""}
    m = _SITE_RE.match(text)
    if not m:
        raise ValueError(f"site {raw!r} must have format FILE:LINE")
    rel = m.group(1).strip().lstrip("./")
    line = int(m.group(2))
    if line < 1:
        raise ValueError("site line must be >= 1")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"site path must be relative inside source root: {rel!r}")
    digest = None
    snippet = ""
    if source_root is not None and source_root.is_dir():
        target = (source_root / rel).resolve()
        try:
            target.relative_to(source_root.resolve())
        except ValueError as exc:
            raise ValueError(f"site escapes source root: {rel!r}") from exc
        if not target.is_file():
            raise ValueError(f"site file not found in source root: {rel!r}")
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        if line > len(lines):
            raise ValueError(f"site line {line} exceeds {rel} length ({len(lines)} lines)")
        lo, hi = max(1, line - 1), min(len(lines), line + 1)
        digest = hash_source_snippet(source_root, rel, start_line=lo, end_line=hi)
        snippet = lines[line - 1].strip()[:160]
    return {"filePath": rel, "line": line, "snippetSha256": digest, "snippet": snippet}


# ---------------------------------------------------------------------------
# P0-2: Territory Read-and-Decomposition Odometer (`krineon map`)
# ---------------------------------------------------------------------------
def production_files(
    source_root: Path,
    *,
    scope_dirs: tuple[str, ...] = (),
    scope_subsystems: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Pure bookkeeping list of all production source files and exact line counts (zero heuristics)."""
    root = source_root.expanduser().resolve()
    out: list[dict[str, Any]] = []
    # When scoped to specific subdirectories inside huge repos (V8, MongoDB, Linux kernel),
    # walk ONLY those subdirectories directly so we never choke on 30M unrelated lines!
    if scope_dirs:
        rel_candidates: list[str] = []
        for sdir in scope_dirs:
            sn = _normalize_scope_dir(sdir)
            sub_root = (root / sn).resolve()
            try:
                sub_root.relative_to(root)
            except ValueError:
                continue
            if sub_root.is_file():
                rel_candidates.append(sub_root.relative_to(root).as_posix())
            elif sub_root.is_dir():
                sub_listing = list_cleanroom_files(sub_root)
                for r in sub_listing.get("files") or ():
                    rel_candidates.append(f"{sn}/{r}")
        rel_iter = sorted(set(rel_candidates))
    else:
        listing = list_cleanroom_files(root)
        rel_iter = sorted(listing.get("files") or ())
    for rel in rel_iter:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        if p.suffix.lower() not in _PRODUCTION_EXTS:
            continue
        if is_cleanroom_excluded(rel, exclude_markdown=True) or TEST_PATH_RE.search(rel):
            continue
        if any(part.startswith(".") for part in Path(rel).parts):
            continue
        try:
            line_count = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
        if line_count <= 0:
            continue
        out.append({"filePath": rel, "lines": line_count, "subsystem": _subsystem_for_file(rel)})
    partitioned = _partition_subsystems(out)
    if scope_dirs or scope_subsystems:
        partitioned = [
            item
            for item in partitioned
            if file_in_scope(
                item["filePath"],
                subsystem=item["subsystem"],
                scope_dirs=scope_dirs,
                scope_subsystems=scope_subsystems,
            )
        ]
    return partitioned


def _file_subsystem_map(
    source_root: Path,
    *,
    scope_dirs: tuple[str, ...] = (),
    scope_subsystems: tuple[str, ...] = (),
) -> dict[str, str]:
    return {
        f["filePath"]: f["subsystem"]
        for f in production_files(source_root, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    }


def _is_inert_tool_ref(store: CampaignStore, ref: str) -> bool:
    """Return True if ``ref`` is a static-microscope observation (OBS-TOOL-*/CPG-*/Z3-*/REA-*)."""
    upper = ref.strip().upper()
    if upper.startswith(("OBS-TOOL-", "CPG-", "Z3-", "REA-")):
        return True
    node = get_node(store.conn, ref.strip())
    if node is not None:
        p = node.get("payload") or {}
        if p.get("category") == "tool_microscope" or p.get("inert") is True:
            return True
    return False


def is_site_mapped(
    store: CampaignStore,
    file_path: str,
    line: int,
    source_root: Path | None = None,
) -> tuple[bool, str | None]:
    """Return ``(True, map_id)`` iff ``file_path:line`` falls inside an active (non-stale) AI ``MAP-*`` chunk."""
    rel = file_path.strip().lstrip("./")
    if not rel or line < 1:
        return False, None
    root = source_root.expanduser().resolve() if (source_root is not None and source_root.is_dir()) else None
    for node in list_nodes(store.conn, kind="territory_map"):
        p = node.get("payload") or {}
        if p.get("kind") != "chunk":
            continue
        if str(p.get("filePath") or "") != rel:
            continue
        lo, hi = int(p.get("startLine") or 0), int(p.get("endLine") or 0)
        if lo <= line <= hi:
            if root is not None and p.get("snippetSha256"):
                cur = hash_source_snippet(root, rel, start_line=lo, end_line=hi)
                if cur != p.get("snippetSha256"):
                    continue
            return True, str(node["id"])
    return False, None


def require_sites_mapped(
    store: CampaignStore,
    sites: list[dict[str, Any]],
    source_root: Path | None = None,
    *,
    label: str = "queue push",
) -> list[str]:
    """Enforce P0-1 Mapped-Both-Ends gate: every cited FILE:LINE must already be covered by an AI MAP-* chunk."""
    map_ids: list[str] = []
    unmapped: list[str] = []
    for s in sites:
        rel = str(s.get("filePath") or "")
        ln = int(s.get("line") or 0)
        if not rel or ln < 1:
            continue
        ok, mid = is_site_mapped(store, rel, ln, source_root)
        if ok and mid:
            if mid not in map_ids:
                map_ids.append(mid)
        else:
            unmapped.append(f"{rel}:{ln}")
    if unmapped:
        raise ValueError(
            f"{label} refused (Mapped-Both-Ends gate): unmapped site(s) {', '.join(unmapped)} do not fall inside any "
            "AI-recorded MAP-* chunk; open each file, read a <= 300-line slice yourself, and run `krineon map record` "
            "with substantive --invariants and --state-flow before pushing a hypothesis or tension"
        )
    return map_ids


def record_territory_map(
    store: CampaignStore,
    *,
    source_root: Path,
    file_path: str,
    start_line: int,
    end_line: int,
    actor: str,
    invariants: str,
    state_flow: str,
    creepy_notes: str = "",
) -> dict[str, Any]:
    """Record a bounded (<=300 lines) AI read-and-decomposition chunk for a production file."""
    if not actor.strip():
        raise ValueError("map record requires --actor")
    inv_clean = _validate_substantive_text("--invariants", invariants)
    flow_clean = _validate_substantive_text("--state-flow", state_flow)
    root = source_root.expanduser().resolve()
    rel = file_path.strip().lstrip("./")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"file_path must be relative inside source root: {rel!r}")
    target = (root / rel).resolve()
    target.relative_to(root)
    if not target.is_file():
        raise ValueError(f"file not found in source root: {rel!r}")
    total_lines = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
    if start_line < 1 or end_line < start_line or end_line > total_lines:
        raise ValueError(f"line range {start_line}-{end_line} is invalid for {rel} ({total_lines} lines)")
    span = end_line - start_line + 1
    if span > MAX_CHUNK_LINES:
        raise ValueError(
            f"map chunks must be <= {MAX_CHUNK_LINES} lines (requested {span} lines on {rel}:{start_line}-{end_line}); "
            "read bounded slices instead of whole-file skimming"
        )
    digest = hash_source_snippet(root, rel, start_line=start_line, end_line=end_line)
    sc = get_campaign_scope(store)
    sub_map = _file_subsystem_map(root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
    sub = sub_map.get(rel, _subsystem_for_file(rel))
    fp = hashlib.sha256(f"map|{rel}|{start_line}|{end_line}|{actor.strip()}".encode("utf-8")).hexdigest()
    map_id = f"MAP-{fp[:14]}"
    payload = {
        "stage": "map",
        "kind": "chunk",
        "filePath": rel,
        "subsystem": sub,
        "startLine": int(start_line),
        "endLine": int(end_line),
        "lineSpan": span,
        "snippetSha256": digest,
        "actor": actor.strip(),
        "invariants": inv_clean,
        "stateFlow": flow_clean,
        "creepyNotes": creepy_notes.strip(),
        "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "recordedAtNs": time.time_ns(),
    }
    store.upsert_node(map_id, "territory_map", fingerprint=fp, payload=payload)
    return {"mapId": map_id, **payload}


def justify_skip_file(
    store: CampaignStore,
    *,
    source_root: Path,
    file_path: str,
    actor: str,
    reason: str,
) -> dict[str, Any]:
    """Justify skipping a pure dead/generated data file (subject to originator-disjoint Challenger approval)."""
    if not actor.strip() or not reason.strip():
        raise ValueError("map justify-skip requires --actor and --reason")
    root = source_root.expanduser().resolve()
    rel = file_path.strip().lstrip("./")
    target = (root / rel).resolve()
    target.relative_to(root)
    if not target.is_file():
        raise ValueError(f"file not found in source root: {rel!r}")
    digest = hash_source_snippet(root, rel)
    sc = get_campaign_scope(store)
    sub = _file_subsystem_map(root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"])).get(rel, _subsystem_for_file(rel))
    fp = hashlib.sha256(f"skip|{rel}".encode("utf-8")).hexdigest()
    map_id = f"MAP-SKIP-{fp[:12]}"
    payload = {
        "stage": "map",
        "kind": "skip-justification",
        "filePath": rel,
        "subsystem": sub,
        "snippetSha256": digest,
        "actor": actor.strip(),
        "reason": reason.strip(),
        "challengeApproved": False,
        "approvedBy": None,
        "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "recordedAtNs": time.time_ns(),
    }
    store.upsert_node(map_id, "territory_map", fingerprint=fp, payload=payload)
    return {"mapId": map_id, **payload}


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged = [ordered[0]]
    for lo, hi in ordered[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi + 1:
            merged[-1] = (p_lo, max(p_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _uncovered_ranges(total_lines: int, covered: list[tuple[int, int]]) -> list[list[int]]:
    merged = _merge_intervals(covered)
    gaps: list[list[int]] = []
    cursor = 1
    for lo, hi in merged:
        if cursor < lo:
            gaps.append([cursor, lo - 1])
        cursor = max(cursor, hi + 1)
    if cursor <= total_lines:
        gaps.append([cursor, total_lines])
    return gaps


_FRAMEWORK_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)(?:app/(?:.+/)?route\.[jt]sx?|pages/api/.+\.[jt]sx?|(?:middleware|proxy)\.[jt]s)$"
)
_USE_SERVER_DIRECTIVE_RE = re.compile(r"""^\s*['"]use server['"]""", re.MULTILINE)


def _is_framework_entrypoint(root: Path, rel: str) -> bool:
    """Identify only explicit framework route exports (Next.js App/Pages/middleware/Server Actions); zero filename guessing."""
    if _FRAMEWORK_ROUTE_FILE_RE.search(rel):
        return True
    p = root / rel
    if p.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} and p.is_file():
        try:
            head = p.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            return False
        if _USE_SERVER_DIRECTIVE_RE.search(head):
            return True
    return False


def _reading_layer(rel: str, entrypoint_files: set[str]) -> tuple[int, str]:
    """Pure neutral ordering: real Trailmark/framework entrypoints first; all other files neutral (`unclassified`)."""
    if rel in entrypoint_files:
        return (0, "entrypoint")
    return (1, "unclassified")


def _probe_trailmark_entrypoints(root: Path, *, timeout: float = 10.0) -> dict[str, Any]:
    """Optional single-revision Trailmark outside-in compass (diff modes banned; 0 map credit, 0 leads)."""
    exe = shutil.which("trailmark")
    if not exe:
        return {"trailmarkAvailable": False, "entrypointFiles": [], "entrypoints": [], "summary": ""}
    entrypoints: list[dict[str, Any]] = []
    ep_files: set[str] = set()
    summary_text = ""
    try:
        ep_proc = subprocess.run(
            [exe, "entrypoints", str(root), "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=max(2.0, timeout),
        )
        if ep_proc.returncode == 0 and ep_proc.stdout.strip():
            data = json.loads(ep_proc.stdout)
            items = data if isinstance(data, list) else (data.get("entrypoints") if isinstance(data, dict) else [])
            for item in items or ():
                if isinstance(item, dict):
                    raw_f = str(item.get("file") or item.get("filePath") or item.get("path") or "").strip()
                    if raw_f:
                        try:
                            rel = Path(raw_f).resolve().relative_to(root).as_posix()
                        except ValueError:
                            rel = raw_f.lstrip("./")
                        ep_files.add(rel)
                        entrypoints.append({"filePath": rel, "name": str(item.get("name") or item.get("symbol") or rel), "kind": str(item.get("kind") or "entrypoint")})
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    try:
        sum_proc = subprocess.run(
            [exe, "analyze", str(root), "--summary"],
            capture_output=True,
            text=True,
            check=False,
            timeout=max(2.0, timeout),
        )
        if sum_proc.returncode == 0:
            summary_text = sum_proc.stdout.strip()[:1200]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {
        "trailmarkAvailable": True,
        "entrypointFiles": sorted(ep_files),
        "entrypoints": entrypoints[:100],
        "summary": summary_text,
    }


def territory_status(
    store: CampaignStore,
    source_root: Path,
    *,
    include_entrypoints: bool = False,
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Pure bookkeeping odometer of mapped vs. unmapped production files and line ranges."""
    root = source_root.expanduser().resolve()
    sc = get_campaign_scope(store, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    files = production_files(root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
    chunks_by_file: dict[str, list[tuple[int, int]]] = {}
    skips_by_file: dict[str, dict[str, Any]] = {}
    stale_maps: list[str] = []

    for node in list_nodes(store.conn, kind="territory_map"):
        p = node.get("payload") or {}
        rel = str(p.get("filePath") or "")
        if not rel or not (root / rel).is_file():
            continue
        if p.get("kind") == "skip-justification":
            cur = hash_source_snippet(root, rel)
            if p.get("snippetSha256") and cur != p.get("snippetSha256"):
                stale_maps.append(node["id"])
                continue
            skips_by_file[rel] = {"mapId": node["id"], **p}
        else:
            lo, hi = int(p.get("startLine") or 0), int(p.get("endLine") or 0)
            if lo < 1 or hi < lo:
                continue
            cur = hash_source_snippet(root, rel, start_line=lo, end_line=hi)
            if p.get("snippetSha256") and cur != p.get("snippetSha256"):
                stale_maps.append(node["id"])
                continue
            chunks_by_file.setdefault(rel, []).append((lo, hi))

    total_lines = 0
    mapped_lines = 0
    unmapped_files: list[str] = []
    unmapped_ranges: list[dict[str, Any]] = []
    unchallenged_skips: list[dict[str, Any]] = []
    subsystems: dict[str, list[str]] = {}

    for f in files:
        rel, nlines, sub = f["filePath"], f["lines"], f["subsystem"]
        subsystems.setdefault(sub, []).append(rel)
        if rel in skips_by_file:
            sk = skips_by_file[rel]
            if not sk.get("challengeApproved"):
                unchallenged_skips.append({"mapId": sk["mapId"], "filePath": rel, "actor": sk["actor"], "reason": sk["reason"]})
            continue
        total_lines += nlines
        gaps = _uncovered_ranges(nlines, chunks_by_file.get(rel, []))
        gap_lines = sum(hi - lo + 1 for lo, hi in gaps)
        mapped_lines += nlines - gap_lines
        if gap_lines == nlines:
            unmapped_files.append(rel)
        if gaps:
            unmapped_ranges.append({"filePath": rel, "subsystem": sub, "totalLines": nlines, "unmappedLines": gap_lines, "ranges": gaps})

    unmapped_code = total_lines - mapped_lines
    mapped_pct = round(100.0 * mapped_lines / total_lines, 1) if total_lines else 100.0
    extra: dict[str, Any] = {}
    if include_entrypoints:
        tm = _probe_trailmark_entrypoints(root)
        fw_eps = {f["filePath"] for f in files if _is_framework_entrypoint(root, f["filePath"])}
        ep_files = set(tm["entrypointFiles"]) | fw_eps
        # Neutral ordering: verified Trailmark / framework route entrypoints first; all other files sorted neutrally
        unmapped_files.sort(key=lambda r: (_reading_layer(r, ep_files)[0], r))
        for item in unmapped_ranges:
            rank, layer_name = _reading_layer(item["filePath"], ep_files)
            item["readingLayer"] = layer_name
            item["readingRank"] = rank
        unmapped_ranges.sort(key=lambda it: (int(it.get("readingRank", 1)), it["filePath"]))
        seeded_files = {
            str((n.get("payload") or {}).get("filePath") or "")
            for n in list_nodes(store.conn, kind="coverage_surface")
            if (n.get("payload") or {}).get("filePath")
        }
        detected_ingress = sorted(ep_files)
        unseeded = [fp for fp in detected_ingress if fp not in seeded_files]
        extra = {
            "readingOrder": "entrypoints-first (Trailmark / framework route exports -> neutral unclassified)",
            "trailmarkAvailable": tm["trailmarkAvailable"],
            "trailmarkEntrypoints": tm["entrypoints"],
            "trailmarkSummary": tm["summary"],
            "unseededEntrypoints": unseeded,
            "mapCreditLines": 0,
            "autoLeadsCreated": 0,
        }

    return {
        "stage": "map",
        "source": str(root),
        "totalProductionFiles": len(files),
        "skippedFiles": len(skips_by_file),
        "unchallengedSkips": unchallenged_skips,
        "totalProductionLines": total_lines,
        "mappedLines": mapped_lines,
        "unmappedCode": unmapped_code,
        "mappedPct": mapped_pct,
        "unmappedFiles": unmapped_files,
        "unmappedRanges": unmapped_ranges[:40],
        "staleMaps": stale_maps,
        "subsystems": sorted(subsystems),
        "scope": sc,
        **extra,
    }


# ---------------------------------------------------------------------------
# P0-3: AI-Authored Research Blackboard (`krineon notebook`) & Tension Queue (`krineon queue`)
# ---------------------------------------------------------------------------
def add_notebook_entry(
    store: CampaignStore,
    *,
    module: str,
    category: str,
    subject: str,
    note: str,
    site: str = "",
    source_root: Path | None = None,
    actor: str = "ai",
) -> dict[str, Any]:
    """Record an AI-discovered architectural invariant / ownership / lock / trust fact in the persistent blackboard."""
    cat = category.strip().lower()
    if cat not in NOTEBOOK_CATEGORIES:
        raise ValueError(f"notebook category must be one of {', '.join(NOTEBOOK_CATEGORIES)}")
    if not module.strip() or not subject.strip() or not note.strip():
        raise ValueError("notebook entry requires non-empty --module, --subject, and --note")
    parsed_site = _parse_site(site, source_root) if site.strip() else {"filePath": "", "line": 0, "snippetSha256": None, "snippet": ""}
    fp = hashlib.sha256(f"{module.strip()}|{cat}|{subject.strip()}|{note.strip()}".encode("utf-8")).hexdigest()
    note_id = f"NOTE-{fp[:14]}"
    payload = {
        "stage": "notebook",
        "module": module.strip(),
        "category": cat,
        "subject": subject.strip(),
        "note": note.strip(),
        "site": parsed_site,
        "filePath": parsed_site["filePath"],
        "actor": actor.strip() or "ai",
        "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    store.upsert_node(note_id, "notebook_entry", fingerprint=fp, payload=payload)
    return {"noteId": note_id, **payload}


def list_notebook_entries(
    store: CampaignStore,
    *,
    module: str = "",
    file_path: str = "",
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="notebook_entry"):
        p = dict(node.get("payload") or {})
        if module and module.strip().lower() not in str(p.get("module") or "").lower():
            continue
        if file_path and file_path.strip() != str(p.get("filePath") or "") and _subsystem_for_file(file_path) != str(p.get("module") or ""):
            continue
        out.append({"noteId": node["id"], **p})
    out.sort(key=lambda item: (str(item.get("module") or ""), str(item.get("category") or ""), item["noteId"]))
    return out


def render_notebook_card(
    store: CampaignStore,
    *,
    modules: tuple[str, ...] = (),
    file_path: str = "",
    max_lines: int = 30,
) -> str:
    """Render a compact accumulated AI Notebook card for injection into stateless `fork_turns="none"` workers."""
    entries = list_notebook_entries(store)
    if not entries:
        return ""
    wanted = {m.strip().lower() for m in modules if m.strip()}
    if file_path:
        wanted.add(_subsystem_for_file(file_path).lower())
        wanted.add(Path(file_path).stem.lower())

    def _rank(item: dict[str, Any]) -> tuple[int, str, str]:
        hay = f"{item.get('module','')} {item.get('subject','')} {item.get('filePath','')}".lower()
        hits = sum(1 for tok in wanted if tok and tok in hay)
        return (-hits, str(item.get("category") or ""), item["noteId"])

    lines = ["# AI Research Notebook (Compounded Invariants & Ownership)"]
    for item in sorted(entries, key=_rank):
        if len(lines) >= max_lines:
            break
        loc = f" ({item['site']['filePath']}:{item['site']['line']})" if (item.get("site") or {}).get("filePath") else ""
        lines.append(f"- [{item['noteId']}|{item['module']}|{item['category']}] {item['subject']}: {item['note']}{loc}")
    return "\n".join(lines[:max_lines])


def push_tension(
    store: CampaignStore,
    *,
    title: str,
    site: str,
    question: str,
    second_site: str = "",
    module: str = "",
    priority: str = "high",
    source_root: Path | None = None,
    rea_observation: str = "",
    actor: str = "ai",
) -> dict[str, Any]:
    """Push an AI-spotted cross-file creepy interaction (``TENSION-*``) onto the durable work queue."""
    prio = priority.strip().lower()
    if prio not in TENSION_PRIORITIES:
        raise ValueError(f"priority must be one of {', '.join(TENSION_PRIORITIES)}")
    if not title.strip() or not question.strip() or not site.strip():
        raise ValueError("queue push requires --title, --site FILE:LINE, and --question")
    s1 = _parse_site(site, source_root)
    s2 = _parse_site(second_site, source_root) if second_site.strip() else None
    sites = [s1, *([s2] if s2 else [])]
    # P0-1: Mapped-Both-Ends gate — every cited FILE:LINE must already be in an AI MAP-* chunk
    mapped_ids = require_sites_mapped(store, sites, source_root, label="queue push")
    rea_ref = rea_observation.strip()
    if rea_ref:
        rnode = get_node(store.conn, rea_ref)
        rp = (rnode.get("payload") or {}) if rnode is not None else {}
        if rnode is None or rp.get("tool") != "rea":
            raise ValueError(f"unknown REA observation {rea_ref!r}: ingest via `krineon rea ingest` first")
    mod = module.strip() or _subsystem_for_file(s1["filePath"])
    fp = hashlib.sha256(f"{title.strip()}|{s1['filePath']}:{s1['line']}|{question.strip()}".encode("utf-8")).hexdigest()
    tid = f"TENSION-{fp[:14]}"
    payload: dict[str, Any] = {
        "stage": "queue",
        "title": title.strip(),
        "question": question.strip(),
        "module": mod,
        "priority": prio,
        "status": "open",
        "sites": sites,
        "mappedBy": mapped_ids,
        "reaObservation": rea_ref or None,
        "filePath": s1["filePath"],
        "touchedFiles": sorted({s["filePath"] for s in sites if s.get("filePath")}),
        "author": actor.strip() or "ai",
        "claimedBy": None,
        "resolution": None,
        "evidence": None,
        "guards": [],
        "notes": "",
        "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    store.upsert_node(tid, "tension", fingerprint=fp, payload=payload)
    if rea_ref:
        store.link_if_exists(tid, rea_ref, "compares_artifact")
    return {"tensionId": tid, **payload}


def list_tensions(store: CampaignStore, *, status: str = "all") -> list[dict[str, Any]]:
    prio_rank = {"high": 0, "normal": 1, "low": 2}
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="tension"):
        p = dict(node.get("payload") or {})
        if status != "all" and p.get("status") != status:
            continue
        out.append({"tensionId": node["id"], **p})
    out.sort(key=lambda t: (t.get("status") == "resolved", prio_rank.get(str(t.get("priority")), 1), t["tensionId"]))
    return out


def claim_tension(
    store: CampaignStore,
    *,
    worker: str,
    tension_id: str = "",
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Claim the next open ``TENSION-*`` for a fresh stateless subagent, auto-injecting the Notebook card."""
    if not worker.strip():
        raise ValueError("queue claim requires --worker")
    chosen: dict[str, Any] | None = None
    if tension_id.strip():
        node = get_node(store.conn, tension_id.strip())
        if node is None or node.get("kind") != "tension":
            raise ValueError(f"unknown tension: {tension_id!r}")
        p = dict(node.get("payload") or {})
        if p.get("status") == "resolved":
            raise ValueError(f"{tension_id} is already resolved")
        chosen = {"tensionId": node["id"], **p}
    else:
        opens = list_tensions(store, status="open")
        if not opens:
            return {"claimed": False, "tension": None, "message": "no open tensions on queue"}
        chosen = opens[0]

    tid = chosen["tensionId"]
    node = get_node(store.conn, tid)
    assert node is not None
    payload = dict(node.get("payload") or {})
    payload["status"] = "claimed"
    payload["claimedBy"] = worker.strip()
    payload["claimedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    store.upsert_node(tid, "tension", fingerprint=str(node.get("fingerprint") or tid), payload=payload)

    mods = tuple({str(payload.get("module") or ""), *(_subsystem_for_file(f) for f in (payload.get("touchedFiles") or ()))})
    nb_card = render_notebook_card(store, modules=mods, file_path=str(payload.get("filePath") or ""))
    return {
        "claimed": True,
        "tensionId": tid,
        "worker": worker.strip(),
        "tension": {"tensionId": tid, **payload},
        "notebookCard": nb_card,
        "subagentDirective": (
            f"Fresh stateless worker ({worker.strip()}): investigate {tid} (`{payload['title']}`). "
            "Write a bespoke micro-driver/probe and run `krineon run-experiment --tension "
            f"{tid} ...` until `reached == true`. Close only via `krineon queue submit` with a "
            "ProofKernel `VRD-*` verdict or a `reached == true` `EXP-*` + `--guard FILE:START-END`."
        ),
    }


def submit_tension(
    store: CampaignStore,
    *,
    tension_id: str,
    worker: str,
    resolution: str,
    evidence: str = "",
    guards: tuple[str, ...] = (),
    notes: str = "",
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Close a ``TENSION-*`` strictly fail-closed (VRD-* confirmed bug OR reached:true EXP-* + --guard)."""
    res = resolution.strip().lower()
    if res not in TENSION_RESOLUTIONS:
        raise ValueError(f"resolution must be one of {', '.join(TENSION_RESOLUTIONS)}")
    if not worker.strip() or not notes.strip():
        raise ValueError("queue submit requires --worker and --notes")
    node = get_node(store.conn, tension_id.strip())
    if node is None or node.get("kind") != "tension":
        raise ValueError(f"unknown tension: {tension_id!r}")

    parsed_guards = [parse_guard_citation(g, source_root) for g in guards if g.strip()]
    ev_ref = evidence.strip()

    if res == "confirmed-bug":
        if ev_ref and _is_inert_tool_ref(store, ev_ref):
            raise ValueError(
                f"static microscope output {ev_ref!r} cannot prove confirmed-bug; provide a ProofKernel VRD-* verdict"
            )
        valid = standing_verdicts(store)
        if not ev_ref or ev_ref not in valid:
            raise ValueError(
                f"confirmed-bug resolution requires a standing ProofKernel confirmed verdict ID (VRD-*); got {ev_ref!r}"
            )
    elif res == "falsified-safe":
        if not ev_ref:
            raise ValueError("falsified-safe resolution requires an EXP-* experiment ID with reached == true")
        if _is_inert_tool_ref(store, ev_ref):
            raise ValueError(
                f"static microscope output {ev_ref!r} (OBS-TOOL-*/CPG-*/Z3-*/REA-*) grants zero safety credit; "
                "falsified-safe requires a reached:true dynamic EXP-* experiment + --guard"
            )
        enode = get_node(store.conn, ev_ref)
        if enode is None or enode.get("kind") != "experiment":
            raise ValueError(f"falsified-safe evidence {ev_ref!r} must be an EXP-* experiment node (prose/scans rejected)")
        ep = enode.get("payload") or {}
        if ep.get("targetReached") is not True:
            raise ValueError(
                f"cannot close {tension_id} as falsified-safe: experiment {ev_ref} has reached={ep.get('targetReached')} "
                f"(status={ep.get('status')}); adapt your setup/input until reached == true"
            )
        if not parsed_guards:
            raise ValueError("falsified-safe resolution requires at least one --guard FILE:START-END invariant citation")
    elif res == "unreachable":
        if ev_ref:
            if _is_inert_tool_ref(store, ev_ref):
                cnode = get_node(store.conn, ev_ref)
                cp = (cnode.get("payload") or {}) if cnode is not None else {}
                is_zero_caller_cpg = (
                    cnode is not None
                    and cp.get("tool") == "cpg"
                    and cp.get("queryKind") == "callers"
                    and cp.get("zeroCallers") is True
                )
                if not is_zero_caller_cpg:
                    raise ValueError(
                        f"evidence {ev_ref!r} rejected on unreachable: only a CPG 0-caller proof "
                        "(OBS-TOOL-CPG-* with queryKind=callers and zeroCallers=true) is accepted alongside --guard, "
                        "subject to Challenger sign-off"
                    )
        if not parsed_guards:
            raise ValueError("unreachable resolution requires at least one --guard FILE:START-END proving unreachable dead code")

    payload = dict(node.get("payload") or {})
    payload.update(
        {
            "status": "resolved",
            "resolvedBy": worker.strip(),
            "resolution": res,
            "evidence": ev_ref or None,
            "guards": parsed_guards,
            "notes": notes.strip(),
            "resolvedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    )
    store.upsert_node(tension_id, "tension", fingerprint=str(node.get("fingerprint") or tension_id), payload=payload)
    if ev_ref:
        store.link_if_exists(tension_id, ev_ref, "resolved_by")
    return {"tensionId": tension_id, **payload}


# ---------------------------------------------------------------------------
# P1-1: Mandatory Originator-Disjoint Adversarial Critique (`krineon challenge`)
# ---------------------------------------------------------------------------
def _subsystem_originators(store: CampaignStore, subsystem: str) -> set[str]:
    actors: set[str] = set()
    for node in list_nodes(store.conn, kind="territory_map"):
        p = node.get("payload") or {}
        if p.get("subsystem") == subsystem or p.get("filePath") == subsystem:
            if p.get("actor"):
                actors.add(str(p["actor"]).strip())
    for node in list_nodes(store.conn, kind="tension"):
        p = node.get("payload") or {}
        if p.get("module") == subsystem or p.get("filePath") == subsystem:
            if p.get("resolvedBy"):
                actors.add(str(p["resolvedBy"]).strip())
            if p.get("author") and not p.get("pushedByChallenger"):
                actors.add(str(p["author"]).strip())
    return actors


def build_subsystem_challenge_packet(
    store: CampaignStore,
    *,
    subsystem: str,
    source_root: Path,
) -> dict[str, Any]:
    """Build a strictly adversarial Challenger packet for an originator-disjoint `fork_turns="none"` agent."""
    root = source_root.expanduser().resolve()
    sc = get_campaign_scope(store)
    files = [
        f
        for f in production_files(root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
        if f["subsystem"] == subsystem or f["filePath"] == subsystem
    ]
    if not files:
        raise ValueError(f"unknown subsystem {subsystem!r} in {root}")
    file_set = {f["filePath"] for f in files}
    maps = [
        {"mapId": n["id"], **(n.get("payload") or {})}
        for n in list_nodes(store.conn, kind="territory_map")
        if (n.get("payload") or {}).get("filePath") in file_set
    ]
    tensions = [
        {"tensionId": n["id"], **(n.get("payload") or {})}
        for n in list_nodes(store.conn, kind="tension")
        if (n.get("payload") or {}).get("module") == subsystem or bool(file_set & set((n.get("payload") or {}).get("touchedFiles") or ()))
    ]
    exps = [
        {"experimentId": n["id"], **(n.get("payload") or {})}
        for n in list_nodes(store.conn, kind="experiment")
        if bool(file_set & set((n.get("payload") or {}).get("touchedFiles") or ()))
    ]
    originators = sorted(_subsystem_originators(store, subsystem))
    return {
        "stage": "challenge-packet",
        "subsystem": subsystem,
        "phase1BlindReadFiles": [str((root / f["filePath"]).resolve()) for f in files],
        "relativeFiles": [f["filePath"] for f in files],
        "originators": originators,
        "notebookCard": render_notebook_card(store, modules=(subsystem,)),
        "workerMaps": maps,
        "workerTensions": tensions,
        "workerExperiments": exps,
        "adversarialDirective": (
            f"ORIGINATOR-DISJOINT CHALLENGER (must NOT be in {originators}): "
            "1) Read every file in `phase1BlindReadFiles` independently BEFORE reading Worker A's maps/conclusions. "
            "2) Attack Worker A's decomposition: what subtle state transition, cross-layer assumption, lifetime edge, "
            "race, or spec mismatch did Worker A fail to notice or test too gently? "
            "3) Issue REJECT_SHALLOW if Worker A merely echoed static call-graph/decompiler edges without reading both endpoints, "
            "modeling state-machine invariants, and dynamically reaching the target lines via probe. "
            "4) Issue `REJECT_SHALLOW` (pushing concrete `--new-tension` items onto the queue) if you find ANY unexplored angle, "
            "or `ATTEST_DEEP` ONLY after your own counter-experiment (`--counter-experiment EXP-...`) reaches the target lines and fails to break it."
        ),
    }


def submit_subsystem_challenge(
    store: CampaignStore,
    *,
    subsystem: str,
    challenger: str,
    verdict: str,
    originator: str = "",
    counter_experiment: str = "",
    new_tensions: tuple[str, ...] = (),
    notes: str = "",
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Record a Challenger's adversarial critique (`REJECT_SHALLOW` or `ATTEST_DEEP`)."""
    v = verdict.strip().upper()
    if v not in CHALLENGE_VERDICTS:
        raise ValueError(f"challenge verdict must be one of {', '.join(CHALLENGE_VERDICTS)}")
    chal = challenger.strip()
    if not chal or not notes.strip():
        raise ValueError("challenge submit requires --challenger and --notes")
    orig_set = _subsystem_originators(store, subsystem)
    if originator.strip():
        orig_set.add(originator.strip())
    if chal in orig_set:
        raise ValueError(
            f"challenger {chal!r} must be originator-disjoint from subsystem {subsystem!r} author(s): {sorted(orig_set)}"
        )

    pushed_tensions: list[str] = []
    reopened_cells: list[str] = []
    approved_skips: list[str] = []

    if v == "ATTEST_DEEP":
        ce = counter_experiment.strip()
        if not ce:
            raise ValueError("ATTEST_DEEP requires --counter-experiment EXP-... (or PRB-...) proving you dynamically tested a counter-hypothesis")
        cnode = get_node(store.conn, ce)
        if cnode is None or cnode.get("kind") not in {"experiment", "probe"}:
            raise ValueError(f"counter-experiment {ce!r} must be an EXP-* or PRB-* node")
        cp = cnode.get("payload") or {}
        # P0-C(1): Challenger MUST have authored the counter-experiment themselves (cannot reuse Worker A's EXP-*)
        exp_actor = str(cp.get("actor") or "").strip()
        if not exp_actor or exp_actor != chal:
            raise ValueError(
                f"counter-experiment {ce!r} was authored by {exp_actor or 'unknown'!r}, not challenger {chal!r}; "
                "Challenger must run their own independent counter-experiment"
            )
        if exp_actor in orig_set:
            raise ValueError(f"counter-experiment {ce!r} actor {exp_actor!r} is not originator-disjoint")
        # P0-C(2) & (3): Verify targetReached (for EXP-*) AND non-empty executedLines overlapping a file in `subsystem`!
        if cnode.get("kind") == "experiment" and cp.get("targetReached") is not True:
            raise ValueError(f"counter-experiment {ce!r} did not reach target lines (reached={cp.get('targetReached')})")
        exec_map = cp.get("executedLinesByFile") if cnode.get("kind") == "experiment" else cp.get("executedLines")
        if not isinstance(exec_map, dict) or not any(bool(v) for v in exec_map.values()):
            raise ValueError(
                f"counter-experiment {ce!r} recorded 0 executed lines; ATTEST_DEEP requires non-empty dynamic execution inside {subsystem!r}"
            )
        sub_files: set[str] = set()
        if source_root is not None and source_root.is_dir():
            sc = get_campaign_scope(store)
            sub_files = {
                f["filePath"]
                for f in production_files(source_root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
                if f["subsystem"] == subsystem or f["filePath"] == subsystem
            }
        else:
            for mnode in list_nodes(store.conn, kind="territory_map"):
                mp = mnode.get("payload") or {}
                if mp.get("subsystem") == subsystem or mp.get("filePath") == subsystem:
                    if mp.get("filePath"):
                        sub_files.add(str(mp["filePath"]))
        if sub_files:
            hit_sub = False
            for k, lines_hit in exec_map.items():
                if not lines_hit:
                    continue
                if k in sub_files or any(k.endswith(f"/{sf}") or sf.endswith(f"/{k}") for sf in sub_files):
                    hit_sub = True
                    break
            if not hit_sub:
                raise ValueError(
                    f"counter-experiment {ce!r} executed lines in {sorted(exec_map.keys())}, "
                    f"none of which belong to subsystem {subsystem!r} ({sorted(sub_files)[:5]})"
                )
        # Approve skip justifications in this subsystem
        for mnode in list_nodes(store.conn, kind="territory_map"):
            mp = dict(mnode.get("payload") or {})
            if mp.get("kind") == "skip-justification" and (mp.get("subsystem") == subsystem or mp.get("filePath") == subsystem):
                mp["challengeApproved"] = True
                mp["approvedBy"] = chal
                store.upsert_node(mnode["id"], "territory_map", fingerprint=str(mnode.get("fingerprint") or mnode["id"]), payload=mp)
                approved_skips.append(mnode["id"])
    else:
        # REJECT_SHALLOW: push every new tension onto the queue and reopen any clean cells on this subsystem
        for raw in new_tensions:
            parts = [p.strip() for p in raw.split("|", 2)]
            if len(parts) != 3:
                raise ValueError(f"--new-tension {raw!r} must have format 'FILE:LINE|title|question'")
            t = push_tension(
                store,
                site=parts[0],
                title=parts[1],
                question=parts[2],
                module=subsystem,
                priority="high",
                source_root=source_root,
                actor=chal,
            )
            tnode = get_node(store.conn, t["tensionId"])
            if tnode is not None:
                tp = dict(tnode.get("payload") or {})
                tp["pushedByChallenger"] = True
                store.upsert_node(t["tensionId"], "tension", fingerprint=str(tnode.get("fingerprint") or t["tensionId"]), payload=tp)
            pushed_tensions.append(t["tensionId"])
        rej_sub_files: set[str] = set()
        if source_root is not None and source_root.is_dir():
            sc = get_campaign_scope(store)
            rej_sub_files = {
                f["filePath"]
                for f in production_files(source_root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
                if f["subsystem"] == subsystem or f["filePath"] == subsystem
            }
        surfs = {n["id"]: (n.get("payload") or {}) for n in list_nodes(store.conn, kind="coverage_surface")}
        for cnode in list_nodes(store.conn, kind="coverage_cell"):
            cp = dict(cnode.get("payload") or {})
            sf = str((surfs.get(cp.get("surfaceId")) or {}).get("filePath") or "")
            if cp.get("status") == "clean" and sf and (sf in rej_sub_files or _subsystem_for_file(sf) == subsystem or sf == subsystem):
                past = {k: cp[k] for k in ("status", "actor", "notes", "evidence", "guards") if k in cp}
                cp.update(
                    {
                        "status": "untested",
                        "challengeVerified": False,
                        "notes": f"reopened by Challenger REJECT_SHALLOW ({chal}): {notes.strip()}",
                        "history": [*(cp.get("history") or []), past],
                    }
                )
                store.upsert_node(cnode["id"], "coverage_cell", fingerprint=cnode["id"], payload=cp)
                reopened_cells.append(cnode["id"])
        # Revert Epoch 3 back to Epoch 2 when shallow work is rejected
        enode = get_node(store.conn, _EPOCH_NODE_ID)
        if enode is not None:
            ep = dict(enode.get("payload") or {})
            if int(ep.get("currentEpoch") or 1) >= 3:
                ep["currentEpoch"] = 2
                ep["revertedByChallenge"] = subsystem
                store.upsert_node(_EPOCH_NODE_ID, "epoch_state", fingerprint=_EPOCH_NODE_ID, payload=ep)

    fp = hashlib.sha256(f"{subsystem}|{chal}|{v}|{time.time_ns()}".encode("utf-8")).hexdigest()
    chal_id = f"CHAL-{fp[:14]}"
    payload = {
        "stage": "challenge",
        "subsystem": subsystem,
        "challenger": chal,
        "originators": sorted(orig_set),
        "verdict": v,
        "counterExperiment": counter_experiment.strip() or None,
        "pushedTensions": pushed_tensions,
        "reopenedCells": reopened_cells,
        "approvedSkips": approved_skips,
        "notes": notes.strip(),
        "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "recordedAtNs": time.time_ns(),
    }
    store.upsert_node(chal_id, "subsystem_challenge", fingerprint=fp, payload=payload)
    return {"challengeId": chal_id, **payload}


def unchallenged_subsystems(
    store: CampaignStore,
    source_root: Path,
    *,
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> list[str]:
    """Return every production subsystem lacking a standing originator-disjoint ``ATTEST_DEEP``."""
    tstat = territory_status(store, source_root, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    subs = list(tstat["subsystems"])
    latest_by_sub: dict[str, tuple[int, str, str]] = {}  # sub -> (ns, recordedAt, verdict)
    for node in list_nodes(store.conn, kind="subsystem_challenge"):
        p = node.get("payload") or {}
        sub = str(p.get("subsystem") or "")
        ns = int(p.get("recordedAtNs") or 0)
        ts = str(p.get("recordedAt") or node.get("createdAt") or "")
        ver = str(p.get("verdict") or "")
        if sub and (sub not in latest_by_sub or (ns, ts) >= (latest_by_sub[sub][0], latest_by_sub[sub][1])):
            latest_by_sub[sub] = (ns, ts, ver)
    return [s for s in subs if latest_by_sub.get(s, (0, "", ""))[2] != "ATTEST_DEEP"]


# ---------------------------------------------------------------------------
# P1-3: 3 Mandatory Exploration Epochs (`krineon epoch`)
# ---------------------------------------------------------------------------
def epoch_status(
    store: CampaignStore,
    source_root: Path | None,
    *,
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Compute live 3-epoch state and exact blockers for unlocking Epoch 2, Epoch 3, and `finish`."""
    enode = get_node(store.conn, _EPOCH_NODE_ID)
    current = int(((enode.get("payload") or {}).get("currentEpoch") if enode else 1) or 1)
    sc = get_campaign_scope(store, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)

    tstat = (
        territory_status(store, source_root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
        if (source_root is not None and source_root.is_dir())
        else None
    )
    notes = list_notebook_entries(store)
    tensions = list_tensions(store)
    open_tensions = [t for t in tensions if t.get("status") != "resolved"]
    exps = [n.get("payload") or {} for n in list_nodes(store.conn, kind="experiment")]
    reached_exps = [e for e in exps if e.get("targetReached") is True]
    unchallenged = (
        unchallenged_subsystems(store, source_root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"]))
        if (source_root is not None and source_root.is_dir())
        else []
    )

    e1_blockers: list[str] = []
    if tstat is None:
        e1_blockers.append("pass --source to verify territory mapping")
    else:
        if tstat["unmappedCode"] > 0:
            e1_blockers.append(
                f"Epoch 1 incomplete: {tstat['unmappedCode']} unmapped production line(s) across {len(tstat['unmappedRanges'])} file(s) (`krineon map record`)"
            )
        # P1-A: Require >= 1 notebook invariant and >= 1 tension (or skip justification) per subsystem unit!
        sub_to_files: dict[str, set[str]] = {}
        for f in production_files(source_root, scope_dirs=tuple(sc["scopeDirs"]), scope_subsystems=tuple(sc["scopeSubsystems"])):  # type: ignore[arg-type]
            sub_to_files.setdefault(f["subsystem"], set()).add(f["filePath"])
        skipped_files = {
            str((n.get("payload") or {}).get("filePath") or "")
            for n in list_nodes(store.conn, kind="territory_map")
            if (n.get("payload") or {}).get("kind") == "skip-justification"
        }
        missing_nb_subs: list[str] = []
        missing_ten_subs: list[str] = []
        for sub, sfiles in sorted(sub_to_files.items()):
            if sfiles.issubset(skipped_files):
                continue
            has_nb = any(
                n.get("module") == sub or n.get("filePath") in sfiles or _subsystem_for_file(str(n.get("filePath") or "")) == sub
                for n in notes
            )
            has_ten = any(
                t.get("module") == sub or bool(sfiles & set(t.get("touchedFiles") or ()))
                for t in tensions
            )
            if not has_nb:
                missing_nb_subs.append(sub)
            if not has_ten:
                missing_ten_subs.append(sub)
        if missing_nb_subs:
            e1_blockers.append(
                f"Epoch 1 incomplete: {len(missing_nb_subs)} subsystem(s) lack a `krineon notebook add` invariant ({', '.join(missing_nb_subs[:5])})"
            )
        if missing_ten_subs:
            e1_blockers.append(
                f"Epoch 1 incomplete: {len(missing_ten_subs)} subsystem(s) lack a `krineon queue push` tension ({', '.join(missing_ten_subs[:5])})"
            )
    if not notes and not any("notebook add" in b for b in e1_blockers):
        e1_blockers.append("Epoch 1 incomplete: record at least 1 architectural/ownership invariant in `krineon notebook add`")
    if not tensions and not any("queue push" in b for b in e1_blockers):
        e1_blockers.append("Epoch 1 incomplete: push at least 1 cross-file creepy-area thesis via `krineon queue push`")

    e2_blockers: list[str] = list(e1_blockers)
    if open_tensions:
        e2_blockers.append(
            f"Epoch 2 incomplete: {len(open_tensions)} tension(s) remain open/claimed on queue ({', '.join(t['tensionId'] for t in open_tensions[:4])})"
        )
    if not reached_exps:
        e2_blockers.append("Epoch 2 incomplete: run at least 1 bespoke `krineon run-experiment` achieving `reached: true`")

    e3_blockers: list[str] = list(e2_blockers)
    if current < 3:
        e3_blockers.append(f"campaign is in Epoch {current} (must advance to Epoch 3 via `krineon epoch --advance` before `finish` unlocks)")
    if unchallenged:
        e3_blockers.append(
            f"Epoch 3 incomplete: {len(unchallenged)} subsystem(s) lack originator-disjoint `challenge submit --verdict ATTEST_DEEP` ({', '.join(unchallenged[:5])})"
        )
    if tstat and tstat["unchallengedSkips"]:
        e3_blockers.append(
            f"Epoch 3 incomplete: {len(tstat['unchallengedSkips'])} skip justification(s) lack Challenger approval"
        )

    return {
        "stage": "epoch",
        "currentEpoch": current,
        "epochName": {
            1: "Epoch 1: Architecture & Invariant Mapping",
            2: "Epoch 2: Cross-Layer Synthesis & Bespoke Experimentation",
            3: "Epoch 3: Adversarial Challenge & Proof/Repair",
        }.get(current, f"Epoch {current}"),
        "unmappedCode": tstat["unmappedCode"] if tstat else None,
        "mappedPct": tstat["mappedPct"] if tstat else None,
        "notebookEntries": len(notes),
        "totalTensions": len(tensions),
        "openTensions": len(open_tensions),
        "reachedExperiments": len(reached_exps),
        "unchallengedSubsystems": unchallenged,
        "unchallengedSkips": len(tstat["unchallengedSkips"]) if tstat else 0,
        "epoch1Ready": not e1_blockers,
        "epoch2Ready": not e2_blockers,
        "finishUnlocked": not e3_blockers,
        "epoch1Blockers": e1_blockers,
        "epoch2Blockers": e2_blockers,
        "finishBlockers": e3_blockers,
        "scope": sc,
    }


def advance_epoch(
    store: CampaignStore,
    source_root: Path | None,
    *,
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Advance campaign epoch (`1 -> 2 -> 3`) fail-closed when the current epoch's exit gates are met."""
    st = epoch_status(store, source_root, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    cur = int(st["currentEpoch"])
    if cur >= 3:
        return {"advanced": False, "reason": "already in Epoch 3", **st}
    if cur == 1:
        if not st["epoch1Ready"]:
            return {"advanced": False, "blockers": st["epoch1Blockers"], **st}
        nxt = 2
    else:
        if not st["epoch2Ready"]:
            return {"advanced": False, "blockers": st["epoch2Blockers"], **st}
        nxt = 3
    store.upsert_node(
        _EPOCH_NODE_ID,
        "epoch_state",
        fingerprint=_EPOCH_NODE_ID,
        payload={
            "currentEpoch": nxt,
            "advancedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    )
    updated = epoch_status(store, source_root, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    return {"advanced": True, "previousEpoch": cur, **updated}
