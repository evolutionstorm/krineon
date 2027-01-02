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

from krineon.discovery.blindspots import NON_SHIPPED_TOOLING_RE, TEST_PATH_RE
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
NOTEBOOK_CATEGORIES = ("invariant", "ownership", "lock_order", "trust_state", "lifecycle", "state_machine", "guard_window")
TENSION_PRIORITIES = ("high", "normal", "low")
TENSION_RESOLUTIONS = ("confirmed-bug", "confirmed-primitive", "falsified-safe", "condition-blocked", "unreachable")
CHALLENGE_VERDICTS = ("REJECT_SHALLOW", "ATTEST_DEEP")
TARGET_ROLES = ("app", "framework", "library", "runtime", "kernel")
CROSS_BOUNDARY_WIRE_QUOTA_PCT = 30.0
_SITE_RE = re.compile(r"^(.+):(\d+)$")
_EPOCH_NODE_ID = "EPOCH-STATE"
_SCOPE_NODE_ID = "CAMPAIGN-SCOPE"

SANDBOX_TEMPORAL_WINDOW_RUBRIC: dict[str, str] = {
    "preGuardIntake": (
        "Pre-guard intake: inspect archive unpack, manifest hydration, and path canonicalization BEFORE "
        "the isolation/sandbox boundary starts."
    ),
    "postGuardCallbacks": (
        "Post-guard callbacks: check getters, toString(), .then(), finalizers, or overridden methods planted "
        "on host-reachable objects that the host invokes AFTER the sandbox guard turns off."
    ),
    "declaredVsOsEnforcement": (
        "Declared vs. OS enforcement: verify via lab-inspect / process telemetry whether a declared low-privilege "
        "role is enforced by real OS UID/seccomp/namespaces or merely an in-process flag."
    ),
}

FAIL_THEN_REUSE_DIRECTIVE = (
    "Fail-Then-Reuse Rollback Rule: A clean -EINVAL / error return on a setup, map, reset, or OOM/IO-fault path "
    "NEVER proves safety by itself. Before closing as `falsified-safe`, the probe/experiment MUST execute the 3-step "
    "post-error reuse sequence: [1. trigger late error/reset -> 2. free/close -> 3. reallocate & access surviving "
    "handle/VMA/rmap/queue], and check `/proc/self/fd` + `/proc/self/maps` via `kr_snapshot_fds_and_vmas()` / "
    "`kr_assert_rollback_clean()` in `krineon_fuzz.h`."
)

HANDLE_TO_PATH_FALLBACK_COACHING = (
    "Handle-to-Path Fallback & Symlink-Swap Races: When auditing VMMs, container runtimes, or filesystem proxies "
    "(virtio-fs, runc, gVisor DirectFS), delete an open file or its parent directory to force the server off safe "
    "inode/FD lookup onto re-resolving a saved path string, while racing `kr_race_barrier_t` + "
    "`kr_renameat2_exchange_loop()` (Linux `RENAME_EXCHANGE` atomic path/symlink swap)."
)

_ROLLBACK_RESET_RE = re.compile(
    r"\b(?:rollback|partial[- ]?cleanup|oom[- ]?inject|io[- ]?fault|setregs|virtio[_-]?\w*reset|"
    r"device[- ]?reset|session[- ]?reset|stream[- ]?reset|vma|mmap|rmap|page[- ]?map|"
    r"error[- ]?path|fail[- ]?then[- ]?reuse|teardown|unmap|unwind)\b",
    re.IGNORECASE,
)

GUARD_CHALLENGE_QUESTIONS: dict[str, str] = {
    "existentialVsUniversal": (
        "Existential vs. Universal Quantifier: Does the guard check any(valid) on a list, DNS answer, or batch "
        "(e.g., isAnyLoopBack approving mixed [127.0.0.1, 169.254.169.254]) and pass the unfiltered list downstream?"
    ),
    "cachedMetadataMutableBacking": (
        "Cached Metadata Across Mutable Backing: Are dimensions, bounds, or types cached on Pass 1 while the "
        "backing bytes (TypedArray, shared memory, unfrozen peer, retry loop) can mutate before Pass 2?"
    ),
    "flattenThenParse": (
        "Flatten-Then-Parse: Is a structured object (X.509 DN, URL, JSON, Markdown) serialized to a string and "
        "re-parsed differently downstream (e.g., subject.toString() comma-split CN= injection)?"
    ),
}

SIBLING_SWEEP_CHECKLIST: dict[str, str] = {
    "siblingRoutesAndOverrides": (
        "Sibling routes, RPCs, URI schemes, & HTTP verb overrides (e.g., X-Http-Method-Override, intent:// vs. "
        "market://, counterpart handlers) reaching the same backend — enumerate via `cpg query --kind callers|paired-consumers`."
    ),
    "splitStepWritePaths": (
        "Split-step write paths: check whether validation runs on `/validate` or UI preview while `/save`, "
        "`/update`, or `/test-case-create` accepts unvalidated parameters."
    ),
    "parentCheckedChildUnbound": (
        "Parent-checked / Child-unbound IDs: check whether an authorized parent route (`POST /projects/{auth_proj}/...`) "
        "accepts an unbound victim child UUID or unauthenticated worker callback (e.g., NotifyTaskExecutionResult)."
    ),
}

_SELF_OR_STORED_PRIMITIVE_RE = re.compile(
    r"\b(?:self[- ]?xss|self[- ]?only|self[- ]?bug|postmessage|iframe|login[- ]?csrf|session[- ]?swap|"
    r"device[- ]?code|flow[- ]?token|flow[- ]?session|stored|upload|polyglot|ingestion|reprocess|"
    r"export|report|digest|second[- ]?stage|markdown|colab|pdf)\b",
    re.IGNORECASE,
)

WEAPONIZATION_RUBRIC: dict[str, str] = {
    "authorityCarrier": (
        "Authority-Carrier Composition: What documented authority-bearing construct can live inside this "
        "cached/aliased/desynced object (.bind() Server Actions, signed tokens, capability IDs, descriptors, pointers)?"
    ),
    "twoPrincipalConfusedDeputy": (
        "Two-Principal Confused Deputy (Account B != Account A): Stop testing 1-account self-bugs. Model isolated "
        "low-privilege Account B creating a normal cross-user workflow (invite, link, comment, shared resource, "
        "pipelined request) that Account A opens in a separate browser/session."
    ),
    "uiValidatorVsExecutionDesync": (
        "UI / Validator vs. Execution Desync: Can one layer (URL bar, usePathname(), proxy matcher, pre-validator) "
        "display or validate Target Bravo while the execution layer acts on Target Alpha?"
    ),
    "sessionFlowSwap": (
        "Session / Flow Swap (Login CSRF): Can Login CSRF or a transferable flow/device-code token (lacking "
        "client_id/scope binding) place Victim's browser into Attacker's account or device-flow session to "
        "weaponize a self-only bug?"
    ),
    "downstreamReprocessors": (
        "Downstream Reprocessors & Exporters: Trace every secondary reader of stored data (export to Colab/PDF, "
        "media reprocessor renaming extensions, scheduled digest or admin-report SQL query) where ingestion-safe "
        "input triggers a second-stage vulnerability."
    ),
}


def framework_research_policy(target_role: str) -> dict[str, Any] | None:
    """Return Idiomatic Reference-App Composition coaching policy for framework/library targets."""
    role = str(target_role or "app").strip().lower()
    if role not in {"framework", "library"}:
        return None
    return {
        "targetRole": role,
        "idiomaticReferenceAppAuthorized": True,
        "requiresSingleVariableControl": True,
        "guidance": (
            f"Target role is `{role}`: do NOT assume the {role} source tree itself contains an RCE sink. "
            "Idiomatic Reference-App Composition is authorized: you may build a minimal consumer fixture using ONLY "
            "documented public APIs (e.g., routing, server actions/closures, middleware, caching, hooks) with mandatory "
            "operation-local authorization checks. To prevent fabricated app bugs, ProofKernel `verify` requires a "
            "single-variable matched control (`--control-env KEY=VAL` or `metadata.controlEnv`) proving that disabling "
            "or changing ONLY the defective framework/library trigger eliminates the privilege escalation while keeping "
            "all application authorization logic identical."
        ),
    }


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
    target_role: str | None = None,
) -> dict[str, Any]:
    """Persist optional campaign attack-surface scope and `--target-role` in `store/krineon.db`."""
    dirs = sorted({_normalize_scope_dir(d) for d in scope_dirs if str(d).strip()})
    subs = sorted({str(s).strip().strip("/") for s in scope_subsystems if str(s).strip()})
    existing = get_node(store.conn, _SCOPE_NODE_ID)
    prev_role = str(((existing.get("payload") or {}).get("targetRole") if existing else "") or "app")
    role = (target_role.strip().lower() if target_role is not None and target_role.strip() else prev_role)
    if role not in TARGET_ROLES:
        raise ValueError(f"--target-role must be one of {', '.join(TARGET_ROLES)} (got {role!r})")
    payload = {
        "stage": "scope",
        "scopeDirs": dirs,
        "scopeSubsystems": subs,
        "scoped": bool(dirs or subs),
        "targetRole": role,
        "frameworkResearchPolicy": framework_research_policy(role),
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
    """Resolve effective campaign scope & targetRole from explicit overrides, DAG store, or `campaign.json`."""
    dirs: list[str] = []
    subs: list[str] = []
    role = "app"
    if store is not None:
        snode = get_node(store.conn, _SCOPE_NODE_ID)
        if snode is not None:
            sp = snode.get("payload") or {}
            dirs = [str(d) for d in (sp.get("scopeDirs") or ()) if str(d).strip()]
            subs = [str(s) for s in (sp.get("scopeSubsystems") or ()) if str(s).strip()]
            role = str(sp.get("targetRole") or "app").strip().lower()
        else:
            meta_p = store.root / "campaign.json"
            if meta_p.is_file():
                try:
                    meta = json.loads(meta_p.read_text(encoding="utf-8"))
                    dirs = [str(d) for d in (meta.get("scopeDirs") or ()) if str(d).strip()]
                    subs = [str(s) for s in (meta.get("scopeSubsystems") or ()) if str(s).strip()]
                    role = str(meta.get("targetRole") or "app").strip().lower()
                except (OSError, ValueError):
                    pass
    if role not in TARGET_ROLES:
        role = "app"
    if scope_dirs:
        dirs = sorted({_normalize_scope_dir(d) for d in scope_dirs if str(d).strip()})
    if scope_subsystems:
        subs = sorted({str(s).strip().strip("/") for s in scope_subsystems if str(s).strip()})
    return {
        "scopeDirs": dirs,
        "scopeSubsystems": subs,
        "scoped": bool(dirs or subs),
        "targetRole": role,
        "frameworkResearchPolicy": framework_research_policy(role),
    }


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
        if is_cleanroom_excluded(rel, exclude_markdown=True) or TEST_PATH_RE.search(rel) or NON_SHIPPED_TOOLING_RE.search(rel):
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
    if NON_SHIPPED_TOOLING_RE.search(rel):
        raise ValueError(
            f"map record refused (0 map credit): {rel!r} is inside a non-shipped tooling/example/benchmark/eval/codemod directory; "
            "map shipped production runtime code instead"
        )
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
    sc = get_campaign_scope(store)
    is_esc = bool(payload.get("isEscalation") or tid.startswith("TENSION-ESC-"))
    prim_id = str(payload.get("primitiveId") or "")
    prim_node = get_node(store.conn, prim_id) if prim_id else None
    prim_payload = {"primitiveId": prim_id, **(prim_node.get("payload") or {})} if prim_node is not None else None

    if is_esc:
        directive = (
            f"Fresh stateless escalation worker ({worker.strip()}): weaponize & compose confirmed primitive {prim_id} "
            f"(`{payload['title']}`). Apparent limit claimed by earlier worker: {payload.get('apparentLimit') or '(see primitive)'}. "
            "EXHAUST-ALL-CONSUMERS GATE: before you may close this escalation tension as `falsified-safe` or `condition-blocked`, "
            "you MUST (1) run `krineon cpg query --from-map MAP-... --kind callers|paired-consumers --target <DEFECTIVE_CARRIER>` "
            "and pass `--consumer-query OBS-TOOL-CPG-...`, (2) test EVERY distinct consumer/lifetime via reached `EXP-*` "
            "(`--consumer-tested 'CONSUMER|EXP-...'`, >=2 distinct consumers/lifetimes — closing after 1 guessed scenario is banned), "
            "and (3) answer ALL axes of `weaponizationRubric` (`--rubric-authority`, `--rubric-two-principal`, `--rubric-desync`, "
            "plus `--rubric-session-swap` & `--rubric-downstream-readers` for self-only/flow/stored primitives) "
            "alongside `--guard`. If you construct an escalation, prove it via ProofKernel `verify` or `chain verify` and close with "
            "`--resolution confirmed-bug --evidence VRD-...`."
        )
    elif bool(payload.get("isSiblingSweep") or tid.startswith("TENSION-SIBLING-")):
        directive = (
            f"Fresh stateless sibling-sweep worker ({worker.strip()}): audit all siblings & fix-bypasses of confirmed verdict "
            f"{payload.get('originVerdictId') or ''} (`{payload['title']}`). Check ALL 3 axes in `siblingSweepChecklist`: "
            "(1) sibling routes, RPCs, URI schemes, & HTTP verb overrides via `cpg query --kind callers|paired-consumers`, "
            "(2) split-step write paths (`/validate` vs. `/save`/`/update`), and (3) parent-checked / child-unbound IDs or "
            "unauthenticated worker callbacks. Prove any sibling hit via `verify` (`--resolution confirmed-bug --evidence VRD-...`) "
            "or close with reached `EXP-*` + `--guard`."
        )
    else:
        directive = (
            f"Fresh stateless worker ({worker.strip()}): investigate {tid} (`{payload['title']}`). "
            "Write a bespoke micro-driver/probe and run `krineon run-experiment --tension "
            f"{tid} ...` until `reached == true`. Close via `krineon queue submit`: use `confirmed-bug` (with `VRD-*`), "
            "`confirmed-primitive` (if an invariant/differential breaks without full exploit yet — requires reached `EXP-*`, "
            "`--produces`, and `--apparent-limit`), or `falsified-safe` ONLY if the invariant truly holds (`reached == true` `EXP-*` + `--guard`)."
        )
    out: dict[str, Any] = {
        "claimed": True,
        "tensionId": tid,
        "worker": worker.strip(),
        "tension": {"tensionId": tid, **payload},
        "notebookCard": nb_card,
        "targetRole": sc["targetRole"],
        "frameworkResearchPolicy": sc["frameworkResearchPolicy"],
        "subagentDirective": directive,
    }
    if is_esc:
        out["isEscalation"] = True
        out["primitive"] = prim_payload
        out["weaponizationRubric"] = WEAPONIZATION_RUBRIC
        out["exhaustAllConsumersRequired"] = True
    if bool(payload.get("isSiblingSweep") or tid.startswith("TENSION-SIBLING-")):
        out["isSiblingSweep"] = True
        out["siblingSweepChecklist"] = SIBLING_SWEEP_CHECKLIST
    return out


def spawn_post_verdict_sibling_tension(
    store: CampaignStore,
    *,
    verdict_id: str,
    spec_id: str,
    oracle_id: str,
    file_path: str = "",
    start_line: int | None = None,
    siblings: tuple[dict[str, Any], ...] = (),
    patch_sha: str = "",
) -> dict[str, Any]:
    """Auto-push a mandatory ``TENSION-SIBLING-*`` onto the queue after any confirmed ``VRD-*`` or ``repair`` run.

    Blocks ``finish`` until the AI sweeps sibling routes/RPCs/verb overrides, split-step write paths
    (validate vs. save), and parent-checked / child-unbound IDs or worker callbacks.
    """
    vid = str(verdict_id or "").strip()
    if not vid:
        raise ValueError("spawn_post_verdict_sibling_tension requires a non-empty verdict_id")
    fp = hashlib.sha256(f"sibling-sweep|{vid}".encode("utf-8")).hexdigest()
    tid = f"TENSION-SIBLING-{fp[:12]}"
    existing = get_node(store.conn, tid)
    prev = dict(existing.get("payload") or {}) if existing is not None else {}

    rel_file = str(file_path or prev.get("filePath") or "").strip().lstrip("./")
    line_num = int(start_line) if start_line is not None else int(((prev.get("sites") or [{}])[0]).get("line") or 0)
    sites = [{"filePath": rel_file, "line": line_num, "snippetSha256": None, "snippet": ""}] if rel_file else list(prev.get("sites") or ())
    cand_sites = list(prev.get("candidateSites") or ())
    seen_cands = {(c.get("filePath"), c.get("line"), c.get("symbol")) for c in cand_sites if isinstance(c, dict)}
    for hit in siblings:
        if not isinstance(hit, dict):
            continue
        key = (hit.get("filePath"), hit.get("line"), hit.get("symbol"))
        if key not in seen_cands:
            seen_cands.add(key)
            cand_sites.append(
                {
                    "filePath": str(hit.get("filePath") or ""),
                    "line": int(hit.get("line") or 0),
                    "symbol": str(hit.get("symbol") or ""),
                }
            )
    touched = sorted({f for f in [rel_file, *(c.get("filePath") or "" for c in cand_sites)] if f})
    mod = _subsystem_for_file(rel_file) if rel_file else str(prev.get("module") or spec_id or "siblings")
    payload: dict[str, Any] = {
        "stage": "queue",
        "isSiblingSweep": True,
        "originVerdictId": vid,
        "specId": str(spec_id or prev.get("specId") or ""),
        "oracleId": str(oracle_id or prev.get("oracleId") or ""),
        "patchSha256": str(patch_sha or prev.get("patchSha256") or "") or None,
        "title": f"Sibling & Fix-Bypass Sweep for {vid} ({oracle_id} on {spec_id})",
        "question": (
            f"Confirmed verdict {vid} ({oracle_id} on {spec_id}"
            + (f", {rel_file}:{line_num}" if rel_file else "")
            + "). Sweep ALL 3 sibling/fix-bypass axes before closing: "
            "(1) sibling routes, RPCs, URI schemes, & HTTP verb overrides reaching the same backend "
            "(`cpg query --kind callers|paired-consumers`), "
            "(2) split-step write paths (`/validate` vs. `/save`, `/update`, `/test-case-create`), and "
            "(3) parent-checked / child-unbound IDs or unauthenticated worker callbacks."
        ),
        "siblingSweepChecklist": SIBLING_SWEEP_CHECKLIST,
        "candidateSites": cand_sites[:40],
        "module": mod,
        "priority": "high",
        "status": str(prev.get("status") or "open"),
        "sites": sites,
        "filePath": rel_file,
        "touchedFiles": touched,
        "author": "krineon-referee",
        "claimedBy": prev.get("claimedBy"),
        "resolution": prev.get("resolution"),
        "evidence": prev.get("evidence"),
        "guards": list(prev.get("guards") or ()),
        "notes": str(prev.get("notes") or ""),
        "createdAt": str(prev.get("createdAt") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
    }
    store.upsert_node(tid, "tension", fingerprint=fp, payload=payload)
    store.link_if_exists(tid, vid, "sweeps_siblings_of")
    return {"tensionId": tid, **payload}


def list_research_primitives(store: CampaignStore, *, unresolved_only: bool = False) -> list[dict[str, Any]]:
    """Return every AI-recorded `PRIM-*` node from `queue submit --resolution confirmed-primitive`."""
    valid = standing_verdicts(store)
    confirmed_chain_prims: set[str] = set()
    for cnode in list_nodes(store.conn, kind="chain"):
        cp = cnode.get("payload") or {}
        if cp.get("verdictId") in valid:
            for st in cp.get("steps") or ():
                if st.get("primitiveId"):
                    confirmed_chain_prims.add(str(st["primitiveId"]))

    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="primitive"):
        p = dict(node.get("payload") or {})
        if p.get("origin") != "research-primitive":
            continue
        pid = node["id"]
        promoted = (p.get("promotedVerdictId") in valid) or (pid in confirmed_chain_prims)
        attested = p.get("challengeStatus") == "attested_non_escalatable" and bool(p.get("challengedBy"))
        item = {
            "primitiveId": pid,
            "promoted": promoted,
            "challengerAttested": attested,
            "resolved": promoted or attested,
            **p,
        }
        if unresolved_only and item["resolved"]:
            continue
        out.append(item)
    out.sort(key=lambda it: it["primitiveId"])
    return out


def unresolved_research_primitives(store: CampaignStore) -> list[dict[str, Any]]:
    """Return `PRIM-*` research primitives that have neither a standing VRD-* nor Challenger weaponization sign-off."""
    return list_research_primitives(store, unresolved_only=True)


_REAL_BREAK_NOTES_RE = re.compile(
    r"\b(?:VIOLATED_PERMISSIVE|reproducible\s+desync|invariant\s+broken|confirmed\s+desync|"
    r"cache\s+desync\s+confirmed|state\s+desync\s+confirmed)\b",
    re.IGNORECASE,
)


def _experiment_or_spec_shows_real_break(
    store: CampaignStore,
    *,
    ev_ref: str,
    tension_payload: dict[str, Any],
    notes: str,
) -> str | None:
    """Return a non-empty reason if closing as `falsified-safe` would bury a real invariant/differential break."""
    if _REAL_BREAK_NOTES_RE.search(notes):
        return "notes describe a real invariant/differential break (`VIOLATED_PERMISSIVE` / reproducible desync)"
    enode = get_node(store.conn, ev_ref) if ev_ref else None
    ep = (enode.get("payload") or {}) if enode is not None else {}
    if ep.get("invariantBroken") is True or ep.get("differentialDetected") is True or ep.get("desyncConfirmed") is True:
        return f"experiment {ev_ref} recorded a broken invariant or differential"
    if str(ep.get("status") or "").upper() in {"VIOLATED_PERMISSIVE", "BROKEN_INVARIANT", "CONFIRMED_BREAK"}:
        return f"experiment {ev_ref} status is {ep.get('status')!r}"
    # Check if any SPEC-* rule linked to this tension or its touched files is VIOLATED_PERMISSIVE
    touched = set(tension_payload.get("touchedFiles") or ())
    for snode in list_nodes(store.conn, kind="spec_rule"):
        sp = snode.get("payload") or {}
        if sp.get("status") != "VIOLATED_PERMISSIVE":
            continue
        if snode["id"] in notes or (sp.get("surfaceId") and sp.get("surfaceId") == tension_payload.get("module")):
            return f"normative rule {snode['id']} ({sp.get('sourceRef')}) is VIOLATED_PERMISSIVE"
        if touched and sp.get("filePath") and str(sp["filePath"]) in touched:
            return f"normative rule {snode['id']} on {sp['filePath']} is VIOLATED_PERMISSIVE"
    return None


def _extract_cpg_consumers(cpg_payload: dict[str, Any]) -> list[dict[str, str]]:
    """Extract distinct consumer/caller identities from an OBS-TOOL-CPG-* callers|paired-consumers query."""
    seen: set[str] = set()
    consumers: list[dict[str, str]] = []
    for item in cpg_payload.get("results") or ():
        if not isinstance(item, dict):
            continue
        name = str(item.get("function") or item.get("name") or "").strip()
        fpath = str(item.get("filePath") or "").strip()
        key = (name or fpath).lower()
        if not key or key in seen:
            continue
        seen.add(key)
        consumers.append({"name": name or fpath, "filePath": fpath})
    return consumers


def _tension_requires_compose_probe(
    store: CampaignStore,
    *,
    ev_ref: str,
    tension_id: str,
) -> tuple[bool, list[str]]:
    """Return (True, probe_or_exp_ids) if any linked experiment/probe recorded HTTP duplicate-header/framing permissiveness."""
    flagged: list[str] = []
    checked_ids: set[str] = set()

    def _inspect_node(nid: str) -> None:
        if not nid or nid in checked_ids:
            return
        checked_ids.add(nid)
        n = get_node(store.conn, nid)
        if n is None:
            return
        p = n.get("payload") or {}
        if p.get("requiresComposeProbe") is True or p.get("headerDifferentialDetected") is True:
            flagged.append(nid)
        if p.get("probeId"):
            _inspect_node(str(p["probeId"]))

    _inspect_node(ev_ref)
    for enode in list_nodes(store.conn, kind="experiment"):
        ep = enode.get("payload") or {}
        if str(ep.get("tensionId") or "") == tension_id:
            _inspect_node(enode["id"])
    for pnode in list_nodes(store.conn, kind="probe"):
        pp = pnode.get("payload") or {}
        if str(pp.get("questionId") or "") == tension_id or str(pp.get("tensionId") or "") == tension_id:
            _inspect_node(pnode["id"])
    return bool(flagged), sorted(set(flagged))


def _has_compose_probe_coverage(
    store: CampaignStore,
    *,
    compose_probe: str,
    tension_id: str,
    tension_payload: dict[str, Any],
) -> tuple[bool, str]:
    """Verify a completed multi-tier `probe --compose-file` run exists for an HTTP header differential tension."""
    if compose_probe.strip():
        pnode = get_node(store.conn, compose_probe.strip())
        if pnode is None or pnode.get("kind") != "probe":
            raise ValueError(f"--compose-probe {compose_probe!r} is not a recorded PRB-* probe node")
        pp = pnode.get("payload") or {}
        if pp.get("mode") != "compose-multi-tier":
            raise ValueError(
                f"--compose-probe {compose_probe!r} has mode={pp.get('mode')!r}, not 'compose-multi-tier'; "
                "run `krineon probe --compose-file <compose.yml> --target-url <proxy-url>`"
            )
        return True, pnode["id"]
    touched = set(tension_payload.get("touchedFiles") or ())
    for pnode in list_nodes(store.conn, kind="probe"):
        pp = pnode.get("payload") or {}
        if pp.get("mode") != "compose-multi-tier":
            continue
        if str(pp.get("questionId") or "") == tension_id or str(pp.get("tensionId") or "") == tension_id:
            return True, pnode["id"]
        exec_files = set((pp.get("executedLines") or {}).keys())
        if touched and exec_files and (touched & exec_files or any(ef.endswith(f"/{tf}") for ef in exec_files for tf in touched)):
            return True, pnode["id"]
    return False, ""


def submit_tension(
    store: CampaignStore,
    *,
    tension_id: str,
    worker: str,
    resolution: str,
    evidence: str = "",
    guards: tuple[str, ...] = (),
    notes: str = "",
    produces: tuple[str, ...] = (),
    apparent_limit: str = "",
    requires: tuple[str, ...] = (),
    rubric_authority: str = "",
    rubric_two_principal: str = "",
    rubric_desync: str = "",
    rubric_session_swap: str = "",
    rubric_downstream_readers: str = "",
    consumer_query: str = "",
    consumers_tested: tuple[str, ...] = (),
    compose_probe: str = "",
    rollback_reuse_verified: bool = False,
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Close a ``TENSION-*`` fail-closed (`confirmed-bug`, `confirmed-primitive`, `falsified-safe`, `condition-blocked`, or `unreachable`)."""
    res = resolution.strip().lower()
    if res not in TENSION_RESOLUTIONS:
        raise ValueError(f"resolution must be one of {', '.join(TENSION_RESOLUTIONS)}")
    if not worker.strip() or not notes.strip():
        raise ValueError("queue submit requires --worker and --notes")
    node = get_node(store.conn, tension_id.strip())
    if node is None or node.get("kind") != "tension":
        raise ValueError(f"unknown tension: {tension_id!r}")

    payload = dict(node.get("payload") or {})
    parsed_guards = [parse_guard_citation(g, source_root) for g in guards if g.strip()]
    ev_ref = evidence.strip()
    is_escalation = bool(payload.get("isEscalation") or tension_id.strip().startswith("TENSION-ESC-"))
    created_prim_id: str | None = None
    spawned_esc_id: str | None = None
    rubric_record: dict[str, str] | None = None
    consumer_exhaustion_record: dict[str, Any] | None = None
    compose_probe_used: str = ""

    if res == "condition-blocked" and not is_escalation:
        raise ValueError(
            f"cannot mark non-escalation tension {tension_id} directly as condition-blocked: "
            "record it as `--resolution confirmed-primitive --evidence EXP-... --produces <CAP> --apparent-limit '...'` "
            "so Krineon auto-spawns a TENSION-ESC-* Exhaust-All-Consumers weaponization task"
        )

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
    elif res == "confirmed-primitive":
        if is_escalation:
            raise ValueError(
                f"{tension_id} is already an escalation tension for {payload.get('primitiveId')}; "
                "either promote it via `confirmed-bug --evidence VRD-...` or complete the Exhaust-All-Consumers + Weaponization Rubric gates"
            )
        if not ev_ref:
            raise ValueError("confirmed-primitive resolution requires a reached:true EXP-* experiment demonstrating the broken invariant")
        if _is_inert_tool_ref(store, ev_ref):
            raise ValueError(
                f"static microscope output {ev_ref!r} cannot confirm a primitive; provide a reached:true dynamic EXP-* experiment"
            )
        enode = get_node(store.conn, ev_ref)
        if enode is None or enode.get("kind") != "experiment":
            raise ValueError(f"confirmed-primitive evidence {ev_ref!r} must be an EXP-* experiment node")
        ep = enode.get("payload") or {}
        if ep.get("targetReached") is not True:
            raise ValueError(
                f"cannot record confirmed-primitive on {tension_id}: experiment {ev_ref} has reached={ep.get('targetReached')}; "
                "adapt setup/input until reached == true"
            )
        prod_clean = [p.strip() for p in produces if str(p).strip()]
        if not prod_clean:
            raise ValueError(
                "confirmed-primitive resolution requires at least one --produces capability/effect "
                "(e.g. --produces guard-bypass or --produces response-control)"
            )
        limit_clean = _validate_substantive_text("--apparent-limit", apparent_limit)
        req_clean = [r.strip() for r in requires if str(r).strip()]
        sites = list(payload.get("sites") or ())
        first_site = sites[0] if sites else {"filePath": payload.get("filePath") or "", "line": 0}
        prim_fp = hashlib.sha256(f"research-prim|{tension_id}|{ev_ref}|{'|'.join(sorted(prod_clean))}".encode("utf-8")).hexdigest()
        created_prim_id = f"PRIM-{prim_fp[:14]}"
        spawned_esc_id = f"TENSION-ESC-{prim_fp[:12]}"

        prim_payload: dict[str, Any] = {
            "origin": "research-primitive",
            "tensionId": tension_id,
            "experimentId": ev_ref,
            "produces": prod_clean,
            "requires": req_clean,
            "apparentLimit": limit_clean,
            "actor": worker.strip(),
            "module": str(payload.get("module") or ""),
            "subsystem": str(payload.get("module") or ""),
            "filePath": str(first_site.get("filePath") or payload.get("filePath") or ""),
            "startLine": int(first_site.get("line") or 0) or None,
            "sites": sites,
            "touchedFiles": list(payload.get("touchedFiles") or ()),
            "notes": notes.strip(),
            "status": "open",
            "promotedVerdictId": None,
            "escalationTensionId": spawned_esc_id,
            "challengeStatus": "pending",
            "challengedBy": None,
            "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        store.upsert_node(created_prim_id, "primitive", fingerprint=prim_fp, payload=prim_payload)
        store.link_if_exists(created_prim_id, tension_id, "from_tension")
        store.link_if_exists(created_prim_id, ev_ref, "demonstrated_by")

        esc_payload: dict[str, Any] = {
            "stage": "queue",
            "isEscalation": True,
            "primitiveId": created_prim_id,
            "parentTensionId": tension_id,
            "apparentLimit": limit_clean,
            "produces": prod_clean,
            "title": f"Weaponize & Compose Primitive {created_prim_id}: {payload.get('title') or tension_id}",
            "question": (
                f"Confirmed primitive {created_prim_id} produces {prod_clean} but worker {worker.strip()!r} claimed "
                f"apparent limit: {limit_clean!r}. Run `cpg query --kind callers|paired-consumers` on the defective carrier, "
                "exhaust EVERY distinct lifetime/consumer, and weaponize across (1) Authority-Carrier Composition, "
                "(2) Two-Principal Confused Deputy (Account B != Account A), and (3) UI/Validator vs. Execution Desync."
            ),
            "module": str(payload.get("module") or ""),
            "priority": "high",
            "status": "open",
            "sites": sites,
            "mappedBy": list(payload.get("mappedBy") or ()),
            "filePath": str(payload.get("filePath") or ""),
            "touchedFiles": list(payload.get("touchedFiles") or ()),
            "author": "krineon-referee",
            "originAuthor": worker.strip(),
            "claimedBy": None,
            "resolution": None,
            "evidence": None,
            "guards": [],
            "notes": "",
            "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        store.upsert_node(spawned_esc_id, "tension", fingerprint=f"esc|{prim_fp}", payload=esc_payload)
        store.link_if_exists(spawned_esc_id, created_prim_id, "escalates")
    elif res in {"falsified-safe", "condition-blocked"}:
        if not ev_ref:
            raise ValueError(f"{res} resolution requires an EXP-* experiment ID with reached == true")
        if _is_inert_tool_ref(store, ev_ref):
            raise ValueError(
                f"static microscope output {ev_ref!r} (OBS-TOOL-*/CPG-*/Z3-*/REA-*) grants zero safety credit; "
                f"{res} requires a reached:true dynamic EXP-* experiment + --guard"
            )
        enode = get_node(store.conn, ev_ref)
        if enode is None or enode.get("kind") != "experiment":
            raise ValueError(f"{res} evidence {ev_ref!r} must be an EXP-* experiment node (prose/scans rejected)")
        ep = enode.get("payload") or {}
        if ep.get("targetReached") is not True:
            raise ValueError(
                f"cannot close {tension_id} as {res}: experiment {ev_ref} has reached={ep.get('targetReached')} "
                f"(status={ep.get('status')}); adapt your setup/input until reached == true"
            )
        if not parsed_guards:
            raise ValueError(f"{res} resolution requires at least one --guard FILE:START-END invariant citation")
        # v2.8 Upgrade #4: Automatic Multi-Tier compose-probe gate on HTTP duplicate-header / framing differentials
        needs_compose, flagged_nodes = _tension_requires_compose_probe(
            store, ev_ref=ev_ref, tension_id=tension_id
        )
        if needs_compose:
            has_comp, comp_id = _has_compose_probe_coverage(
                store, compose_probe=compose_probe, tension_id=tension_id, tension_payload=payload
            )
            if not has_comp:
                raise ValueError(
                    f"standalone-server closure blocked on {tension_id}: {flagged_nodes} recorded HTTP "
                    "duplicate-header / framing permissiveness. Test behind a real reverse proxy via "
                    "`krineon probe --compose-file <compose.yml> --target-url <proxy-url>` and pass "
                    "`--compose-probe PRB-...` before closing as safe/condition-blocked"
                )
            compose_probe_used = comp_id
        # P0-1: Ban marking a real invariant/differential break as falsified-safe (except on escalation tensions
        # where the worker explicitly completes both the Exhaust-All-Consumers gate and the 3-Question Weaponization Rubric)
        if not is_escalation:
            break_reason = _experiment_or_spec_shows_real_break(
                store, ev_ref=ev_ref, tension_payload=payload, notes=notes
            )
            if break_reason:
                raise ValueError(
                    f"cannot close {tension_id} as falsified-safe ({break_reason}): "
                    "submit real invariant/differential breaks via `--resolution confirmed-primitive "
                    "--evidence EXP-... --produces <CAP> --apparent-limit '...'` so Krineon auto-spawns a TENSION-ESC-* escalation task"
                )
            # v3.1 Upgrade #1: Fail-Then-Reuse rollback gate on multi-step setup/map/reset/error paths
            tension_text = f"{payload.get('title') or ''} {payload.get('question') or ''}"
            if _ROLLBACK_RESET_RE.search(tension_text) and not (
                rollback_reuse_verified or ep.get("rollbackReuseVerified") is True
            ):
                raise ValueError(
                    f"Fail-Then-Reuse rollback gate: cannot close {tension_id} as falsified-safe on a "
                    "multi-step setup/map/reset/error path based on a single failing call alone. "
                    "Execute [1. trigger late error/reset -> 2. free/close -> 3. reallocate & access surviving "
                    "handle/queue] (plus `kr_snapshot_fds_and_vmas` / `kr_assert_rollback_clean`) and pass "
                    "`--rollback-reuse-verified` once post-error reuse is proven clean"
                )
        else:
            # P0-2: Mandatory 3-Question Weaponization Rubric on closing TENSION-ESC-* as low-impact / condition-blocked
            if not (rubric_authority.strip() and rubric_two_principal.strip() and rubric_desync.strip()):
                raise ValueError(
                    f"cannot close escalation tension {tension_id} as {res} without answering all 3 "
                    "Weaponization Rubric axes: pass substantive --rubric-authority, --rubric-two-principal, and --rubric-desync"
                )
            rubric_record = {
                "authorityCarrier": _validate_substantive_text("--rubric-authority", rubric_authority),
                "twoPrincipalConfusedDeputy": _validate_substantive_text("--rubric-two-principal", rubric_two_principal),
                "uiValidatorVsExecutionDesync": _validate_substantive_text("--rubric-desync", rubric_desync),
            }
            # v3.2 Upgrade #4: Self-Bug + Session Swap (Login CSRF) & Second-Stage Reader Escalation Rubric
            esc_text = " ".join(
                str(x or "")
                for x in (
                    payload.get("title"),
                    payload.get("question"),
                    payload.get("apparentLimit"),
                    notes,
                )
            )
            if _SELF_OR_STORED_PRIMITIVE_RE.search(esc_text):
                if not (rubric_session_swap.strip() and rubric_downstream_readers.strip()):
                    raise ValueError(
                        f"Self-Bug / Stored-Input Escalation Rubric: cannot close {tension_id} as {res} without "
                        "testing (1) Session / Flow Swap (Login CSRF / transferable device-code or flow token) via "
                        "`--rubric-session-swap` AND (2) Downstream Reprocessors & Exporters (PDF/Colab export, "
                        "media reprocessor, scheduled/admin report SQL reader) via `--rubric-downstream-readers`"
                    )
            if rubric_session_swap.strip():
                rubric_record["sessionFlowSwap"] = _validate_substantive_text("--rubric-session-swap", rubric_session_swap)
            if rubric_downstream_readers.strip():
                rubric_record["downstreamReprocessors"] = _validate_substantive_text(
                    "--rubric-downstream-readers", rubric_downstream_readers
                )
            # v2.8 Upgrade #1: Exhaust-All-Consumers Gate — ban closing PRIM-* after testing 1 guessed scenario!
            cq_ref = consumer_query.strip()
            if not cq_ref:
                raise ValueError(
                    f"Exhaust-All-Consumers gate: cannot close {tension_id} as {res} without "
                    "`--consumer-query OBS-TOOL-CPG-...` from `krineon cpg query --kind callers|paired-consumers` "
                    "on the defective carrier"
                )
            cq_node = get_node(store.conn, cq_ref)
            cq_payload = (cq_node.get("payload") or {}) if cq_node is not None else {}
            if (
                cq_node is None
                or cq_payload.get("tool") != "cpg"
                or cq_payload.get("queryKind") not in {"callers", "paired-consumers"}
            ):
                raise ValueError(
                    f"--consumer-query {cq_ref!r} must be an OBS-TOOL-CPG-* node with queryKind in "
                    "('callers', 'paired-consumers') on the defective carrier"
                )
            cpg_consumers = _extract_cpg_consumers(cq_payload)
            tested_records: list[dict[str, str]] = []
            seen_labels: set[str] = set()
            for raw_ct in consumers_tested:
                if "|" not in raw_ct:
                    raise ValueError(
                        f"--consumer-tested {raw_ct!r} must have format 'CONSUMER_OR_LIFETIME|EXP-...'"
                    )
                clabel, cexp = [part.strip() for part in raw_ct.split("|", 1)]
                if not clabel or not cexp:
                    raise ValueError(f"--consumer-tested {raw_ct!r} requires non-empty consumer label and EXP-* ID")
                if _is_inert_tool_ref(store, cexp):
                    raise ValueError(f"--consumer-tested experiment {cexp!r} cannot be an inert static observation")
                cenode = get_node(store.conn, cexp)
                if cenode is None or cenode.get("kind") != "experiment":
                    raise ValueError(f"--consumer-tested experiment {cexp!r} must be a recorded EXP-* node")
                cep = cenode.get("payload") or {}
                if cep.get("targetReached") is not True:
                    raise ValueError(
                        f"--consumer-tested experiment {cexp!r} for {clabel!r} has reached={cep.get('targetReached')}; "
                        "every distinct consumer/lifetime must be dynamically reached (reached == true)"
                    )
                if clabel.lower() not in seen_labels:
                    seen_labels.add(clabel.lower())
                    tested_records.append(
                        {
                            "consumer": clabel,
                            "experimentId": cexp,
                            "touchedFiles": sorted(str(f) for f in (cep.get("touchedFiles") or ())),
                        }
                    )
            min_required = max(2, len(cpg_consumers)) if (len(cpg_consumers) >= 2 or not cq_payload.get("zeroCallers")) else 1
            if len(tested_records) < min_required:
                raise ValueError(
                    f"Exhaust-All-Consumers gate: cannot close {tension_id} after testing only {len(tested_records)} "
                    f"scenario(s); at least {min_required} distinct consumer/lifetime scenarios must be tested via "
                    "`--consumer-tested 'CONSUMER|EXP-...'` (CPG query {cq_ref} found {len(cpg_consumers)} consumer(s): "
                    f"{[c['name'] for c in cpg_consumers[:8]]})"
                )
            # Verify every distinct CPG-enumerated consumer is covered by a tested entry
            uncovered: list[str] = []
            for cons in cpg_consumers:
                cname = cons["name"].lower()
                cfile = cons["filePath"].lower()
                matched = any(
                    cname in tr["consumer"].lower()
                    or tr["consumer"].lower() in cname
                    or (cfile and any(cfile in tf.lower() or tf.lower() in cfile for tf in tr["touchedFiles"]))
                    for tr in tested_records
                )
                if not matched:
                    uncovered.append(cons["name"])
            if uncovered:
                raise ValueError(
                    f"Exhaust-All-Consumers gate: CPG query {cq_ref} identified distinct consumer(s) not yet tested: "
                    f"{uncovered[:8]}. Test every distinct consumer/lifetime via `--consumer-tested 'CONSUMER|EXP-...'` "
                    "before closing this confirmed primitive"
                )
            consumer_exhaustion_record = {
                "consumerQueryId": cq_ref,
                "queryKind": cq_payload.get("queryKind"),
                "targetSymbol": cq_payload.get("target"),
                "cpgConsumers": cpg_consumers,
                "testedConsumers": tested_records,
            }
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
    if created_prim_id:
        payload["primitiveId"] = created_prim_id
        payload["escalationTensionId"] = spawned_esc_id
    if rubric_record is not None:
        payload["weaponizationRubricAnswers"] = rubric_record
    if consumer_exhaustion_record is not None:
        payload["consumerExhaustion"] = consumer_exhaustion_record
    if compose_probe_used:
        payload["composeProbeId"] = compose_probe_used
    if rollback_reuse_verified:
        payload["rollbackReuseVerified"] = True

    store.upsert_node(tension_id, "tension", fingerprint=str(node.get("fingerprint") or tension_id), payload=payload)
    if ev_ref:
        store.link_if_exists(tension_id, ev_ref, "resolved_by")
    if consumer_exhaustion_record is not None:
        store.link_if_exists(tension_id, consumer_exhaustion_record["consumerQueryId"], "exhausted_via")
    if compose_probe_used:
        store.link_if_exists(tension_id, compose_probe_used, "verified_behind_proxy")

    # If an escalation tension succeeded with a ProofKernel VRD-*, promote the linked PRIM-*!
    if is_escalation and res == "confirmed-bug" and payload.get("primitiveId"):
        pid = str(payload["primitiveId"])
        pnode = get_node(store.conn, pid)
        if pnode is not None:
            pp = dict(pnode.get("payload") or {})
            pp["status"] = "promoted"
            pp["promotedVerdictId"] = ev_ref
            pp["promotedBy"] = worker.strip()
            pp["promotedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            store.upsert_node(pid, "primitive", fingerprint=str(pnode.get("fingerprint") or pid), payload=pp)
            store.link_if_exists(pid, ev_ref, "promoted_to")

    result: dict[str, Any] = {"tensionId": tension_id, **payload}
    if created_prim_id:
        result["primitiveId"] = created_prim_id
        result["escalationTensionId"] = spawned_esc_id
    return result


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
            if p.get("author") and not p.get("pushedByChallenger") and p.get("author") != "krineon-referee":
                actors.add(str(p["author"]).strip())
    for node in list_nodes(store.conn, kind="primitive"):
        p = node.get("payload") or {}
        if p.get("origin") == "research-primitive" and (p.get("subsystem") == subsystem or p.get("module") == subsystem or p.get("filePath") == subsystem):
            if p.get("actor"):
                actors.add(str(p["actor"]).strip())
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
    all_unpromoted = [p for p in list_research_primitives(store) if not p.get("promoted")]
    sub_unpromoted = [
        p
        for p in all_unpromoted
        if p.get("subsystem") == subsystem
        or p.get("module") == subsystem
        or bool(file_set & set(p.get("touchedFiles") or ()))
        or str(p.get("filePath") or "") in file_set
    ]
    originators = sorted(_subsystem_originators(store, subsystem))
    prim_veto_directive = (
        "Worker A claimed this confirmed primitive cannot cross a security boundary. "
        "Construct a 2-principal or documented-feature composition (REJECT_SHALLOW) before ATTEST_DEEP is permitted. "
        "If after attempting weaponization you still cannot cross a boundary, pass `--primitive-attest PRIM-...` "
        "alongside your own independent `--counter-experiment` on `challenge submit --verdict ATTEST_DEEP`."
        if all_unpromoted
        else ""
    )
    return {
        "stage": "challenge-packet",
        "subsystem": subsystem,
        "targetRole": sc["targetRole"],
        "frameworkResearchPolicy": sc["frameworkResearchPolicy"],
        "phase1BlindReadFiles": [str((root / f["filePath"]).resolve()) for f in files],
        "relativeFiles": [f["filePath"] for f in files],
        "originators": originators,
        "notebookCard": render_notebook_card(store, modules=(subsystem,)),
        "workerMaps": maps,
        "workerTensions": tensions,
        "workerExperiments": exps,
        "unpromotedPrimitives": sub_unpromoted,
        "allUnpromotedPrimitives": all_unpromoted,
        "primitiveVetoDirective": prim_veto_directive,
        "weaponizationRubric": WEAPONIZATION_RUBRIC if all_unpromoted else None,
        "sandboxTemporalWindowRubric": SANDBOX_TEMPORAL_WINDOW_RUBRIC,
        "failThenReuseDirective": FAIL_THEN_REUSE_DIRECTIVE,
        "handleToPathFallbackCoaching": HANDLE_TO_PATH_FALLBACK_COACHING,
        "guardChallengeQuestions": GUARD_CHALLENGE_QUESTIONS,
        "adversarialDirective": (
            f"ORIGINATOR-DISJOINT CHALLENGER (must NOT be in {originators}): "
            "1) Read every file in `phase1BlindReadFiles` independently BEFORE reading Worker A's maps/conclusions. "
            "2) Attack Worker A's decomposition: what subtle state transition, cross-layer assumption, lifetime edge, "
            "race, or spec mismatch did Worker A fail to notice or test too gently? "
            "3) Issue REJECT_SHALLOW if Worker A merely echoed static call-graph/decompiler edges without reading both endpoints, "
            "modeling state-machine invariants, and dynamically reaching the target lines via probe. "
            "4) TEMPORAL-WINDOW CHECK: for any sandbox/isolation guard, verify ALL 3 phases in "
            "`sandboxTemporalWindowRubric` (pre-guard intake, post-guard host callbacks, declared vs. OS enforcement). "
            "5) GUARD-AUDIT & FAIL-THEN-REUSE CHECK: before accepting any validator `--guard` as clean, answer ALL 3 "
            "`guardChallengeQuestions` (Existential any() vs. Universal all() on lists/DNS answers, Cached Metadata Across "
            "Mutable Backing between Pass 1 and Pass 2, and Flatten-Then-Parse serialization differentials); for any "
            "multi-step setup/map/reset/error path, reject `falsified-safe` unless the probe executed "
            "[1. trigger late error/reset -> 2. free/close -> 3. reallocate & access surviving handle/queue]; "
            "for filesystem/container/VMM proxies, test Handle-to-Path Fallback + `RENAME_EXCHANGE` symlink swaps. "
            "6) Issue `REJECT_SHALLOW` (pushing concrete `--new-tension` items onto the queue) if you find ANY unexplored angle, "
            "or `ATTEST_DEEP` ONLY after your own counter-experiment (`--counter-experiment EXP-...`) reaches the target lines and fails to break it."
            + (f" 7) PRIMITIVE VETO: {prim_veto_directive}" if prim_veto_directive else "")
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
    primitive_attests: tuple[str, ...] = (),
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
    attested_primitives: list[str] = []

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
        # P1-1: Challenger Primitive Veto — every unpromoted PRIM-* in this subsystem must be explicitly attested
        # (or promoted to a standing VRD-*) before ATTEST_DEEP is permitted!
        unpromoted_here = [
            p
            for p in unresolved_research_primitives(store)
            if p.get("subsystem") == subsystem
            or p.get("module") == subsystem
            or bool(sub_files & set(p.get("touchedFiles") or ()))
            or (sub_files and str(p.get("filePath") or "") in sub_files)
        ]
        requested_attests = {a.strip() for a in primitive_attests if a.strip()}
        missing_attests = [p["primitiveId"] for p in unpromoted_here if p["primitiveId"] not in requested_attests]
        if missing_attests:
            raise ValueError(
                f"ATTEST_DEEP vetoed on {subsystem!r}: unpromoted confirmed primitive(s) {missing_attests} exist. "
                "Attempt a 2-principal or documented-feature composition (`REJECT_SHALLOW`), or explicitly attest "
                "each non-escalatable primitive with `--primitive-attest PRIM-...` after running your counter-experiment"
            )
        for pid in sorted(requested_attests):
            pnode = get_node(store.conn, pid)
            if pnode is None or pnode.get("kind") != "primitive":
                raise ValueError(f"unknown primitive in --primitive-attest: {pid!r}")
            pp = dict(pnode.get("payload") or {})
            if str(pp.get("actor") or "").strip() == chal:
                raise ValueError(f"challenger {chal!r} cannot self-attest primitive {pid!r} that they originated")
            pp["challengeStatus"] = "attested_non_escalatable"
            pp["challengedBy"] = chal
            pp["challengeCounterExperiment"] = ce
            pp["challengedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            store.upsert_node(pid, "primitive", fingerprint=str(pnode.get("fingerprint") or pid), payload=pp)
            attested_primitives.append(pid)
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
        # Revert any prior primitive attestations in this subsystem back to pending
        for pnode in list_nodes(store.conn, kind="primitive"):
            pp = dict(pnode.get("payload") or {})
            if pp.get("origin") == "research-primitive" and (pp.get("subsystem") == subsystem or pp.get("module") == subsystem):
                if pp.get("challengeStatus") == "attested_non_escalatable":
                    pp["challengeStatus"] = "pending"
                    store.upsert_node(pnode["id"], "primitive", fingerprint=str(pnode.get("fingerprint") or pnode["id"]), payload=pp)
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
        "attestedPrimitives": attested_primitives,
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
def _scope_dir_for_file(rel: str, scope_dirs: list[str]) -> str | None:
    norm = rel.strip().replace("\\", "/").lstrip("./")
    matches = [
        d for d in scope_dirs
        if norm == d or norm.startswith(d.rstrip("/") + "/")
    ]
    return max(matches, key=len) if matches else None


def _evaluate_cross_boundary_wire_quota(
    tensions: list[dict[str, Any]],
    scope_dirs: list[str],
) -> dict[str, Any]:
    """v2.8 Upgrade #2: On multi-dir scopes (e.g. server <-> client), >=30% of tensions must span two scope dirs."""
    active = len(scope_dirs) >= 2
    base = [t for t in tensions if not t.get("isEscalation")]
    cross_ids: list[str] = []
    if active:
        for t in base:
            sides: set[str] = set()
            for s in t.get("sites") or ():
                if isinstance(s, dict) and s.get("filePath"):
                    sd = _scope_dir_for_file(str(s["filePath"]), scope_dirs)
                    if sd:
                        sides.add(sd)
            if len(sides) >= 2:
                cross_ids.append(str(t.get("tensionId") or ""))
    total = len(base)
    actual_pct = round(100.0 * len(cross_ids) / total, 1) if total else 0.0
    satisfied = (not active) or (total > 0 and len(cross_ids) >= 1 and actual_pct >= CROSS_BOUNDARY_WIRE_QUOTA_PCT)
    return {
        "active": active,
        "scopeDirs": list(scope_dirs),
        "requiredPct": CROSS_BOUNDARY_WIRE_QUOTA_PCT,
        "actualPct": actual_pct,
        "crossBoundaryTensions": len(cross_ids),
        "crossBoundaryTensionIds": cross_ids,
        "totalBaseTensions": total,
        "satisfied": satisfied,
    }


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

    # v2.8 Upgrade #2: Cross-Boundary Wire Quota (>=30% producer <-> consumer tensions on multi-dir scopes)
    wire_quota = _evaluate_cross_boundary_wire_quota(tensions, list(sc["scopeDirs"]))
    if wire_quota["active"] and not wire_quota["satisfied"]:
        e1_blockers.append(
            f"Epoch 1 incomplete (Cross-Boundary Wire Quota): multi-directory scope {wire_quota['scopeDirs']} requires "
            f">= {wire_quota['requiredPct']:.0f}% of tensions to span producer (`--site`) and consumer (`--second-site`) "
            f"across distinct --scope-dir boundaries (currently {wire_quota['crossBoundaryTensions']}/{wire_quota['totalBaseTensions']} = {wire_quota['actualPct']}%)"
        )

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
    all_prims = list_research_primitives(store)
    unresolved_prims = [p for p in all_prims if not p.get("resolved")]
    if unresolved_prims:
        sample = ", ".join(p["primitiveId"] for p in unresolved_prims[:5])
        e3_blockers.append(
            f"Epoch 3 incomplete: {len(unresolved_prims)} confirmed primitive(s) ({sample}) have neither a standing "
            "ProofKernel VRD-* finding nor originator-disjoint Challenger weaponization sign-off (`--primitive-attest`)"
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
        "researchPrimitives": len(all_prims),
        "unresolvedPrimitives": [p["primitiveId"] for p in unresolved_prims],
        "unchallengedSubsystems": unchallenged,
        "unchallengedSkips": len(tstat["unchallengedSkips"]) if tstat else 0,
        "epoch1Ready": not e1_blockers,
        "epoch2Ready": not e2_blockers,
        "finishUnlocked": not e3_blockers,
        "epoch1Blockers": e1_blockers,
        "epoch2Blockers": e2_blockers,
        "finishBlockers": e3_blockers,
        "scope": sc,
        "crossBoundaryQuota": wire_quota,
        "targetRole": sc["targetRole"],
        "frameworkResearchPolicy": sc["frameworkResearchPolicy"],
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
