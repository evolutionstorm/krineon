"""Entry-point discovery for the coverage ledger, polyglot module partitioning, and fail-closed finish gate."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from krineon.discovery.blindspots import TEST_PATH_RE, resolve_source_root, run_blindspot_audit
from krineon.discovery.chains import plan_chains
from krineon.discovery.cleanroom import list_cleanroom_files
from krineon.discovery.compose import _ROUTE_PATTERNS
from krineon.discovery.mental_model import list_assumptions
from krineon.discovery.prepass import list_questions
from krineon.discovery.research_loop import (
    epoch_status,
    file_in_scope,
    get_campaign_scope,
    territory_status,
    unresolved_research_primitives,
)
from krineon.discovery.risk_spec import list_spec_rules
from krineon.store import CampaignStore, list_edges, list_nodes
from krineon.store.chains import undecided_chains
from krineon.store.coverage import BUG_CLASSES, add_surface, audit_ledger, record_closure, surface_key
from krineon.store.dag import find_active_suppression
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index

_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_NATIVE_EXTS = frozenset({".c", ".cc", ".cpp", ".cxx"})
_HEADER_EXTS = frozenset({".h", ".hpp"})
_SYSTEMS_EXTS = _NATIVE_EXTS | {".rs", ".go"}
_SCANNED_EXTS = _JS_EXTS | _NATIVE_EXTS | _HEADER_EXTS | {".py", ".go", ".rs"}
_MAX_FILE_BYTES = 1_000_000
_APP_FILE_RE = re.compile(r"(?:^|/)app/(?:(.*)/)?(route|page)\.[jt]sx?$")
_PAGES_FILE_RE = re.compile(r"(?:^|/)pages/((?!_)(?:.+/)?[^/_][^/]*)\.[jt]sx?$")
_PROXY_RE = re.compile(r"(?:^|/)(?:middleware|proxy)\.[jt]s$")
_HTTP_EXPORT_RE = re.compile(
    r"export\s+(?:async\s+)?(?:function\s+|const\s+|let\s+|\{[^}]*?\b)(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b"
)
_USE_SERVER_RE = re.compile(r"""^\s*['"]use server['"]""", re.MULTILINE)
_PAGE_INPUT_RE = re.compile(
    r"\b(?:searchParams|params|useSearchParams|getServerSideProps|getInitialProps)\b|\b(?:cookies|headers|draftMode|useRouter)\(\)"
)
_PROXY_EXPORT_RE = re.compile(r"next/server|export\s+(?:default\s+)?(?:async\s+)?(?:function|const)\s+(?:middleware|proxy)\b")
_KERNEL_HINT_RE = re.compile(r"\b(?:module_init|MODULE_LICENSE|unlocked_ioctl|file_operations|copy_from_user|netlink_rcv|kfree|kmalloc)\b")
_FUNC_DEF_RE = re.compile(
    r"(?m)^(?:[A-Za-z_][\w\s\*]+?\s+\*?[A-Za-z_]\w*\s*\([^;{}]*\)\s*\{|\s*(?:pub\s+)?(?:async\s+)?fn\s+\w+|\s*func\s+(?:\([^)]*\)\s*)?\w+|\s*(?:async\s+)?def\s+\w+)"
)
_STATEFUL_KINDS = frozenset({"parser", "native", "web", "kernel"})

_DEPTH_THRESHOLDS: dict[str, dict[str, float | int | bool]] = {
    "standard": {
        "minStatefulBespokePct": 0.0,
        "minCrossLayerHypotheses": 0,
        "minPlateauAdaptations": 0,
        "requireChallengeClean": False,
        "minCoverageRatio": 0.0,
    },
    "deep": {
        "minStatefulBespokePct": 50.0,
        "minCrossLayerHypotheses": 2,
        "minPlateauAdaptations": 2,
        "requireChallengeClean": True,
        "minCoverageRatio": 0.5,
    },
    "exhaustive": {
        "minStatefulBespokePct": 80.0,
        "minCrossLayerHypotheses": 4,
        "minPlateauAdaptations": 3,
        "requireChallengeClean": True,
        "minCoverageRatio": 0.8,
    },
}


def _next_route(folder: str) -> str:
    """URL of an App Router folder: route groups and parallel slots are not part of the path."""
    parts = [p for p in folder.split("/") if p and not (p.startswith("(") and p.endswith(")")) and not p.startswith("@")]
    return "/" + "/".join(parts)


def _file_surfaces(rel: str, text: str) -> list[str]:
    names: list[str] = []
    if Path(rel).suffix in _JS_EXTS:
        app, page = _APP_FILE_RE.search(rel), _PAGES_FILE_RE.search(rel)
        if app and app.group(2) == "route":
            methods = "|".join(sorted(set(_HTTP_EXPORT_RE.findall(text)))) or "ANY"
            names.append(f"{methods} {_next_route(app.group(1) or '')}")
        elif app and _PAGE_INPUT_RE.search(text):
            names.append(f"page {_next_route(app.group(1) or '')}")
        if page:
            route = "/" + re.sub(r"(?:^|/)index$", "", page.group(1))
            if route == "/api" or route.startswith("/api/"):
                names.append(f"ANY {route}")
            elif "[" in route or _PAGE_INPUT_RE.search(text):
                names.append(f"page {route}")
        if _PROXY_RE.search(rel) and _PROXY_EXPORT_RE.search(text):
            names.append("Next.js middleware")
        if _USE_SERVER_RE.search(text):
            names.append("server actions")
    for _, pattern in _ROUTE_PATTERNS:
        names += [f"route {route}" for route in pattern.findall(text) if "/" in route or route == "*"]
    return list(dict.fromkeys(names))


def _load_cpg_modules(store: CampaignStore) -> dict[str, dict[str, Any]]:
    cpg_path = store.root / "cpg" / "prepass-cpg.json"
    if cpg_path.is_file():
        try:
            doc = json.loads(cpg_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("moduleFiles"), dict):
                return doc["moduleFiles"]
        except (OSError, ValueError):
            pass
    return {}


def _classify_module_kind(rel: str, text: str) -> str:
    if _KERNEL_HINT_RE.search(text):
        return "kernel"
    return "native"


def discover_surfaces(
    store: CampaignStore,
    source_root: Path | None,
    *,
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """List the entry points and polyglot subsystem modules the ledger must account for."""
    found: list[dict[str, str]] = []
    skipped: list[str] = []
    seen_web_files: set[str] = set()
    module_candidates: list[tuple[str, str]] = []  # (rel, kind)
    sc = get_campaign_scope(store, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    s_dirs = tuple(sc["scopeDirs"])
    s_subs = tuple(sc["scopeSubsystems"])

    if source_root is not None:
        found.append({"kind": "codebase", "name": "whole codebase", "filePath": "", "specId": ""})
        cpg_modules = _load_cpg_modules(store)
        if s_dirs:
            rel_list: list[str] = []
            for sd in s_dirs:
                sub_root = (source_root / sd).resolve()
                if sub_root.is_file():
                    rel_list.append(sub_root.relative_to(source_root.resolve()).as_posix())
                elif sub_root.is_dir():
                    sub_listing = list_cleanroom_files(sub_root)
                    if sub_listing.get("truncated"):
                        skipped.append(f"file listing truncated in {sd}")
                    for r in sub_listing.get("files") or []:
                        rel_list.append(f"{sd.strip('/')}/{r}")
            files_to_scan = sorted(set(rel_list))
        else:
            listing = list_cleanroom_files(source_root)
            if listing.get("truncated"):
                skipped.append("the file listing was truncated")
            files_to_scan = list(listing.get("files") or [])
        for rel in files_to_scan:
            if (s_dirs or s_subs) and not file_in_scope(rel, scope_dirs=s_dirs, scope_subsystems=s_subs):
                continue
            path = source_root / rel
            generated = any(part.startswith(".") for part in path.relative_to(source_root).parts)
            suf = path.suffix.lower()
            if suf not in _SCANNED_EXTS or generated or TEST_PATH_RE.search(rel):
                continue
            if path.stat().st_size > _MAX_FILE_BYTES:
                skipped.append(rel)
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            web_names = _file_surfaces(rel, text)
            if web_names:
                seen_web_files.add(rel)
                found += [{"kind": "web", "name": name, "filePath": rel, "specId": ""} for name in web_names]
                continue
            # P0-2: Auto-partition C/C++/Rust/Go (and stateful parser/daemon Python) modules into subsystem surfaces
            in_cpg = rel in cpg_modules and bool((cpg_modules[rel] or {}).get("functions"))
            if suf in _SYSTEMS_EXTS and (in_cpg or _FUNC_DEF_RE.search(text)):
                module_candidates.append((rel, _classify_module_kind(rel, text)))
            elif suf == ".py" and (in_cpg or _FUNC_DEF_RE.search(text)):
                module_candidates.append((rel, _classify_module_kind(rel, text)))

        # If a large polyglot repo has > 24 native/parser files, group cleanly by subsystem directory
        if len(module_candidates) > 24:
            by_sub: dict[str, tuple[str, str]] = {}
            for rel, mkind in module_candidates:
                parts = Path(rel).parts
                sub = "/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) > 1 else Path(rel).stem)
                if sub not in by_sub:
                    by_sub[sub] = (rel, mkind)
            for sub, (rep_rel, mkind) in sorted(by_sub.items()):
                found.append({"kind": mkind, "name": f"module {sub}", "filePath": rep_rel, "specId": ""})
        else:
            for rel, mkind in module_candidates:
                found.append({"kind": mkind, "name": f"module {rel}", "filePath": rel, "specId": ""})

    for node in list_nodes(store.conn, kind="target_spec"):
        spec = node.get("payload") or {}
        kind = {"web-contract": "web", "kernel-image": "kernel"}.get(str(spec.get("kind")), "native")
        if spec.get("ingress") in {"http-server", "http-steps"}:
            kind = "web"
        found.append({"kind": kind, "name": f"target {spec['specId']}", "filePath": "", "specId": str(spec["specId"])})
    return {"surfaces": found, "skipped": skipped}


def seed_ledger(store: CampaignStore, source_root: Path | None) -> dict[str, Any]:
    discovered = discover_surfaces(store, source_root)
    created = 0
    with store.write_transaction():
        for item in discovered["surfaces"]:
            created += add_surface(
                store,
                kind=item["kind"],
                name=item["name"],
                file_path=item["filePath"],
                spec_id=item["specId"],
            )["created"]
    return {"discovered": len(discovered["surfaces"]), "created": created, "skipped": discovered["skipped"]}


def _missing_surfaces(store: CampaignStore, found: list[dict[str, str]]) -> list[dict[str, str]]:
    known = {node["id"] for node in list_nodes(store.conn, kind="coverage_surface")}
    return [item for item in found if surface_key(item["kind"], item["name"], item["filePath"]) not in known]


def ledger_report(store: CampaignStore, source_root: Path | None, *, max_items: int = 40) -> dict[str, Any]:
    """Summarize the ledger, with the open cells first and how to work on each bug class."""
    ledger = audit_ledger(store, source_root)
    items = ledger.pop("items")
    open_cells = [item for item in items if item["status"] == "untested"]
    classes = sorted({item["bugClass"] for item in open_cells})
    return {
        **ledger,
        "openCells": len(open_cells),
        "open": open_cells[:max_items],
        "decided": [item for item in items if item["status"] != "untested"][:max_items],
        "bugClasses": {
            c: {"guide": BUG_CLASSES[c].guide, "oracles": [o.value for o in BUG_CLASSES[c].oracles]} for c in classes
        },
    }


def _unaddressed_frontiers_and_anomalies(
    store: CampaignStore,
    root: Path | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Find high-priority unaddressed coverage-frontier blockers and un-triaged invariant/variant anomalies."""
    states = lifecycle_index(store)
    experiments = [n.get("payload") or {} for n in list_nodes(store.conn, kind="experiment")]
    probes = [n.get("payload") or {} for n in list_nodes(store.conn, kind="probe")]
    reviews = {
        str((n.get("payload") or {}).get("findingId") or "")
        for n in list_nodes(store.conn, kind="review_attestation")
    }
    linked_targets = {e["dstId"] for e in list_edges(store.conn)}

    def _reached_by_dynamic(fp: str, line_no: int) -> bool:
        for obj in (*experiments, *probes):
            emap = obj.get("executedLinesByFile") or obj.get("executedLines") or {}
            if not isinstance(emap, dict):
                continue
            lines = emap.get(fp) or next((v for k, v in emap.items() if k.endswith(f"/{fp}")), [])
            if any(abs(int(ln) - line_no) <= 2 for ln in lines):
                return True
        return False

    frontier_open: list[dict[str, Any]] = []
    anomaly_open: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="lead"):
        nid = str(node["id"])
        if states.get(nid) in INVALIDATING_STATES or nid in reviews or nid in linked_targets:
            continue
        p = node.get("payload") or {}
        rule_id = str(p.get("ruleId") or "")
        stage = str(p.get("stage") or "")
        prio = int(p.get("priority") or 0)
        fp = str(p.get("filePath") or "")
        ln = int(p.get("startLine") or 0)
        if root is not None and fp and find_active_suppression(store.conn, oracle_id=str(p.get("oracleId") or "semantic-review"), file_path=fp, source_root=root):
            continue
        if rule_id == "coverage-frontier-blocker" and prio >= 70:
            unreached_ln = int(p.get("unreachedLine") or ln)
            if fp and unreached_ln and _reached_by_dynamic(fp, unreached_ln):
                continue
            frontier_open.append({"leadId": nid, "filePath": fp, "line": ln, "predicate": p.get("blockingPredicate") or p.get("summary")})
        elif (stage in {"mine-invariants", "variants"} or rule_id.startswith(("invariant-", "variant-"))) and prio >= 75:
            if fp and ln and _reached_by_dynamic(fp, ln):
                continue
            anomaly_open.append({"leadId": nid, "ruleId": rule_id, "filePath": fp, "line": ln, "summary": p.get("summary")})
    return frontier_open, anomaly_open


def depth_report(
    store: CampaignStore,
    source_root: Path | None,
    *,
    depth: str = "standard",
) -> dict[str, Any]:
    """Evaluate measurable campaign depth & iteration budgets for ``--depth standard|deep|exhaustive`` (P1-3)."""
    if depth not in _DEPTH_THRESHOLDS:
        raise ValueError(f"depth must be one of {', '.join(_DEPTH_THRESHOLDS)}")
    cfg = _DEPTH_THRESHOLDS[depth]
    ledger = audit_ledger(store, source_root)
    surfaces = [n for n in list_nodes(store.conn, kind="coverage_surface")]
    stateful = [n for n in surfaces if (n.get("payload") or {}).get("kind") in _STATEFUL_KINDS]

    exps = [n.get("payload") or {} for n in list_nodes(store.conn, kind="experiment")]
    bespoke_reached_exps = [e for e in exps if e.get("origin") == "ai-bespoke" and e.get("targetReached") is True]
    hyps = [n.get("payload") or {} for n in list_nodes(store.conn, kind="hypothesis") if (n.get("payload") or {}).get("stage") == "hypothesize"]
    cross_hyps_tested = [h for h in hyps if h.get("crossModule") and (h.get("experiments") or [])]

    covered_stateful = 0
    for snode in stateful:
        sp = snode.get("payload") or {}
        sfile = str(sp.get("filePath") or "")
        sspec = str(sp.get("specId") or "")
        matched = False
        for e in bespoke_reached_exps:
            emap = e.get("executedLinesByFile") or {}
            if (sspec and e.get("specId") == sspec) or (
                sfile and (sfile in emap or sfile in (e.get("touchedFiles") or []) or any(k.endswith(f"/{sfile}") for k in emap))
            ):
                matched = True
                break
        if matched:
            covered_stateful += 1
    stateful_pct = round(100.0 * covered_stateful / len(stateful), 1) if stateful else 100.0

    # Frontier adaptation iterations for any target plateaued below 40% module line coverage
    hunt_runs = [
        n.get("payload") or {}
        for n in list_nodes(store.conn, kind="observation")
        if (n.get("payload") or {}).get("category") == "hunt_run"
    ]
    probes = [n.get("payload") or {} for n in list_nodes(store.conn, kind="probe")]
    plateau_targets: list[dict[str, Any]] = []
    by_spec_cov: dict[str, list[float]] = {}
    for hr in hunt_runs:
        sid = str(hr.get("specId") or "")
        cov = hr.get("moduleLineCoveragePct")
        if sid and cov is not None:
            by_spec_cov.setdefault(sid, []).append(float(cov))
    for sid, covs in by_spec_cov.items():
        best = max(covs)
        if best < 40.0:
            adaptations = (
                sum(1 for e in exps if e.get("specId") == sid or e.get("origin") == "ai-bespoke")
                + sum(1 for pr in probes if pr.get("specId") == sid or pr.get("origin") == "ai-bespoke")
                + max(0, len(covs) - 1)
            )
            plateau_targets.append({"specId": sid, "bestCoveragePct": best, "adaptationIterations": adaptations})

    unchallenged_clean = [
        c["cellId"]
        for c in ledger["items"]
        if c["status"] == "clean" and c.get("surfaceKind") in _STATEFUL_KINDS and not c.get("challengeVerified")
    ]

    depth_blockers: list[str] = []
    min_pct = float(cfg["minStatefulBespokePct"])
    if stateful and stateful_pct < min_pct:
        depth_blockers.append(
            f"depth={depth}: only {stateful_pct}% ({covered_stateful}/{len(stateful)}) of stateful surfaces have a targetReached=true AI experiment (requires >= {min_pct:.0f}%)"
        )
    req_hyps = min(int(cfg["minCrossLayerHypotheses"]), max(1, len(stateful))) if stateful and int(cfg["minCrossLayerHypotheses"]) > 0 else 0
    if req_hyps and len(cross_hyps_tested) < req_hyps:
        depth_blockers.append(
            f"depth={depth}: only {len(cross_hyps_tested)} cross-layer HYP-* tested dynamically (requires >= {req_hyps})"
        )
    min_adapt = int(cfg["minPlateauAdaptations"])
    if min_adapt > 0:
        for pt in plateau_targets:
            if pt["adaptationIterations"] < min_adapt:
                depth_blockers.append(
                    f"depth={depth}: target {pt['specId']} plateaued at {pt['bestCoveragePct']}% line coverage with only {pt['adaptationIterations']} frontier-adaptation iteration(s) (requires >= {min_adapt})"
                )
    if bool(cfg["requireChallengeClean"]) and unchallenged_clean:
        depth_blockers.append(
            f"depth={depth}: {len(unchallenged_clean)} stateful clean cell(s) lack originator-disjoint `review --kind challenge-clean`: {', '.join(unchallenged_clean[:5])}"
        )

    return {
        "depth": depth,
        "statefulSurfaces": len(stateful),
        "statefulSurfacesWithReachedExperiment": covered_stateful,
        "statefulBespokeCoveragePct": stateful_pct,
        "crossLayerHypothesesTested": len(cross_hyps_tested),
        "plateauTargets": plateau_targets,
        "unchallengedCleanCells": unchallenged_clean[:20],
        "depthBlockers": depth_blockers,
    }


def finish_campaign(
    store: CampaignStore,
    source_root: Path | None = None,
    *,
    max_items: int = 40,
    depth: str = "standard",
    scope_dirs: tuple[str, ...] | None = None,
    scope_subsystems: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Close the campaign, or list every reason it cannot be closed. Anything missing is a refusal."""
    if depth not in _DEPTH_THRESHOLDS:
        raise ValueError(f"depth must be one of {', '.join(_DEPTH_THRESHOLDS)}")
    root = source_root
    if root is None:
        try:
            root = resolve_source_root(store, None)
        except ValueError:
            root = None
    sc = get_campaign_scope(store, scope_dirs=scope_dirs, scope_subsystems=scope_subsystems)
    s_dirs = tuple(sc["scopeDirs"])
    s_subs = tuple(sc["scopeSubsystems"])
    specs = list_nodes(store.conn, kind="target_spec")
    black_box = bool(specs) and all((node.get("payload") or {}).get("kind") == "web-contract" for node in specs)
    discovered = discover_surfaces(store, root, scope_dirs=s_dirs, scope_subsystems=s_subs)
    missing = _missing_surfaces(store, discovered["surfaces"])
    report = ledger_report(store, root, max_items=max_items)
    dreport = depth_report(store, root, depth=depth)

    blockers: list[str] = []
    if not report["cells"]:
        blockers.append("there is no coverage ledger: run `coverage seed`, then decide every cell")
    elif all((node.get("payload") or {}).get("kind") == "codebase" for node in list_nodes(store.conn, kind="coverage_surface")):
        blockers.append("the ledger has no entry point: add them with `coverage add`")
    if root is None and not black_box:
        blockers.append("the source could not be checked for missing entry points: pass --source")
    if missing:
        blockers.append(f"{len(missing)} entry point(s) are not in the ledger: run `coverage seed`")
    if report["openCells"]:
        blockers.append(f"{report['openCells']} of {report['cells']} cells are untested")

    # P0-2: Hard blindspot + zero-coverage package + frontier + anomaly + question gates
    blindspot_summary: dict[str, Any] | None = None
    if root is not None and root.is_dir():
        bs = run_blindspot_audit(store, root)
        cov = bs["coverage"]
        zero_pkgs = cov["zeroCoveragePackages"]
        if sc["scoped"]:
            zero_pkgs = [
                p
                for p in zero_pkgs
                if file_in_scope(str(p.get("package") or ""), scope_dirs=s_dirs, scope_subsystems=s_subs)
            ]
        blindspot_summary = {
            "coverageRatio": cov["coverageRatio"],
            "examinedProductionFiles": cov["examinedProductionFiles"],
            "totalProductionFiles": cov["totalProductionFiles"],
            "zeroCoveragePackages": zero_pkgs[:10],
        }
        if zero_pkgs:
            pkgs = ", ".join(f"{p['package']} ({p['productionFiles']})" for p in zero_pkgs[:5])
            blockers.append(f"blindspots: {len(zero_pkgs)} production package(s) have 0% examination: {pkgs}")
        min_cov = float(_DEPTH_THRESHOLDS[depth]["minCoverageRatio"])
        if not sc["scoped"] and cov["totalProductionFiles"] > 0 and min_cov > 0 and cov["coverageRatio"] < min_cov:
            blockers.append(
                f"blindspots: production file examination ratio is {cov['coverageRatio']:.0%} (depth={depth} requires >= {min_cov:.0%})"
            )

    frontier_open, anomaly_open = _unaddressed_frontiers_and_anomalies(store, root)
    if frontier_open:
        sample = ", ".join(f"{f['filePath']}:{f['line']}" for f in frontier_open[:4])
        blockers.append(
            f"{len(frontier_open)} high-priority coverage-frontier blocker(s) sit at 0 hits without an unblocking experiment or guard citation ({sample})"
        )
    if anomaly_open:
        sample = ", ".join(f"{a['leadId']}({a['ruleId']})" for a in anomaly_open[:4])
        blockers.append(
            f"{len(anomaly_open)} high-priority invariant/variant anomaly lead(s) remain un-triaged ({sample})"
        )

    open_questions = [q for q in list_questions(store) if not q["answered"] and int(q.get("priority") or 0) >= 85]
    if open_questions and depth in {"deep", "exhaustive"}:
        sample = ", ".join(q["questionId"] for q in open_questions[:4])
        blockers.append(f"{len(open_questions)} high-priority strange-coupling question(s) remain unanswered via probe/experiment ({sample})")

    # v2.3 gates: falsified assumptions, permissive SPEC-* violations, and blind mutant calibration standing
    assumptions = list_assumptions(store)
    falsified_assumptions = [a for a in assumptions if a.get("status") == "falsified"]
    if falsified_assumptions:
        sample = ", ".join(a["assumptionId"] for a in falsified_assumptions[:4])
        blockers.append(f"{len(falsified_assumptions)} global assumption(s) were falsified and must be resolved/verified ({sample})")

    spec_rules = list_spec_rules(store)
    spec_violated = [s for s in spec_rules if s.get("status") == "VIOLATED_PERMISSIVE"]
    spec_untested = [s for s in spec_rules if s.get("status") == "untested"]
    if spec_violated:
        sample = ", ".join(f"{s['specRuleId']}({s['sourceRef']})" for s in spec_violated[:4])
        blockers.append(f"{len(spec_violated)} normative SPEC-* rule(s) are VIOLATED_PERMISSIVE ({sample})")
    if spec_untested and depth in {"deep", "exhaustive"}:
        sample = ", ".join(s["specRuleId"] for s in spec_untested[:4])
        blockers.append(f"{len(spec_untested)} normative SPEC-* rule(s) remain untested ({sample})")

    # v2.4 P0-2 / P0-3 / P1-1 / P1-3: Territory Odometer, Tension Queue, Disjoint Challenger & 3 Mandatory Epochs
    ep_state = epoch_status(store, root, scope_dirs=s_dirs, scope_subsystems=s_subs) if (root is not None and root.is_dir()) else None
    terr_state = territory_status(store, root, scope_dirs=s_dirs, scope_subsystems=s_subs) if (root is not None and root.is_dir()) else None
    unresolved_prims = unresolved_research_primitives(store)
    if ep_state is not None and not ep_state["finishUnlocked"]:
        blockers.extend(ep_state["finishBlockers"])
    elif unresolved_prims:
        sample = ", ".join(p["primitiveId"] for p in unresolved_prims[:5])
        blockers.append(
            f"{len(unresolved_prims)} confirmed primitive(s) ({sample}) lack either a standing VRD-* finding "
            "or originator-disjoint Challenger weaponization sign-off"
        )

    blockers.extend(dreport["depthBlockers"])

    plan_chains(store)
    undecided = undecided_chains(store)
    if undecided:
        blockers.append(
            f"{len(undecided)} possible chain(s) of confirmed bugs are open: run `chain verify` or `chain dismiss` ({', '.join(undecided[:5])})"
        )
    if not blockers:
        ledger = audit_ledger(store, root)
        record_closure(store, ledger, root)
    return {
        "stage": "finish",
        "depth": depth,
        "finished": not blockers,
        "blockers": blockers,
        "missingSurfaces": missing[:max_items],
        "skippedFiles": discovered["skipped"][:max_items],
        "blindspots": blindspot_summary,
        "unaddressedFrontiers": frontier_open[:max_items],
        "untriagedAnomalies": anomaly_open[:max_items],
        "openQuestions": open_questions[:max_items],
        "assumptions": {"total": len(assumptions), "falsified": len(falsified_assumptions)},
        "specMatrix": {"total": len(spec_rules), "violated": len(spec_violated), "untested": len(spec_untested)},
        "unresolvedPrimitives": [p["primitiveId"] for p in unresolved_prims],
        "territory": terr_state,
        "epoch": ep_state,
        "scope": sc,
        "depthReport": dreport,
        "source": str(root) if root else None,
        **report,
    }
