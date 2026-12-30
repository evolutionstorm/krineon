"""First-class Hypothesis -> Experiment Scientific Loop (`krineon hypothesize` / `krineon experiment`) (P0-3).

Forces AI investigators to articulate concrete cross-layer hypotheses citing >= 2 interacting
code sites (producer at ``fileA:lineA``, consumer at ``fileB:lineB``, disputed state invariant,
and predicted failure), then mechanically verifies via ``llvm-cov`` / execution counters whether
the AI's bespoke harness or input actually reached both target sites (``targetReached: true``).

When ``targetReached == false``, Krineon marks the experiment ``INCONCLUSIVE_UNREACHED`` and
returns the exact upstream blocking branch where execution stalled—never letting an unreached
run masquerade as a clean bill of health.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from krineon.discovery.flows import explore_flow
from krineon.discovery.probe import run_probe
from krineon.kernel import ProofKernel
from krineon.runtime.trace import record_trace
from krineon.store import CampaignStore, get_node, hash_source_snippet, list_nodes

_SITE_RE = re.compile(r"^(.+):(\d+)$")


def _parse_site(raw: str, label: str, source_root: Path | None) -> dict[str, Any]:
    m = _SITE_RE.match(raw.strip())
    if not m:
        raise ValueError(f"{label} {raw!r} must have format FILE:LINE")
    rel = m.group(1).strip().lstrip("./")
    line = int(m.group(2))
    if line < 1:
        raise ValueError(f"{label} line must be >= 1")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"{label} path must be relative inside source root: {rel!r}")
    digest: str | None = None
    snippet = ""
    if source_root is not None and source_root.is_dir():
        target = (source_root / rel).resolve()
        try:
            target.relative_to(source_root.resolve())
        except ValueError as exc:
            raise ValueError(f"{label} escapes source root: {rel!r}") from exc
        if not target.is_file():
            raise ValueError(f"{label} file not found in source root: {rel!r}")
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        if line > len(lines):
            raise ValueError(f"{label} line {line} exceeds {rel} length ({len(lines)} lines)")
        lo, hi = max(1, line - 1), min(len(lines), line + 1)
        digest = hash_source_snippet(source_root, rel, start_line=lo, end_line=hi)
        snippet = lines[line - 1].strip()[:160]
    return {"filePath": rel, "line": line, "snippetSha256": digest, "snippet": snippet}


def record_hypothesis(
    store: CampaignStore,
    *,
    title: str,
    producer: str,
    consumer: str,
    invariant: str,
    predicted_failure: str,
    source_root: Path | None = None,
    surface_id: str = "",
    bug_class: str = "",
    question_id: str = "",
    actor: str = "ai",
) -> dict[str, Any]:
    """Record a target-specific cross-layer hypothesis (``HYP-*``) citing >= 2 interacting code sites."""
    if not title.strip() or not invariant.strip() or not predicted_failure.strip():
        raise ValueError("hypothesis requires non-empty title, invariant, and predicted_failure")
    prod = _parse_site(producer, "producer", source_root)
    cons = _parse_site(consumer, "consumer", source_root)
    if prod["filePath"] == cons["filePath"] and prod["line"] == cons["line"]:
        raise ValueError("hypothesis must cite >= 2 distinct interacting code sites (producer != consumer)")

    cross_module = (
        prod["filePath"] != cons["filePath"]
        or Path(prod["filePath"]).parent != Path(cons["filePath"]).parent
    )
    fp = hashlib.sha256(
        f"{title.strip()}|{prod['filePath']}:{prod['line']}|{cons['filePath']}:{cons['line']}|{invariant.strip()}".encode("utf-8")
    ).hexdigest()
    hyp_id = f"HYP-{fp[:14]}"
    payload = {
        "stage": "hypothesize",
        "origin": "ai-bespoke",
        "status": "open",
        "title": title.strip(),
        "producer": prod,
        "consumer": cons,
        "filePath": prod["filePath"],
        "touchedFiles": sorted({prod["filePath"], cons["filePath"]}),
        "crossModule": cross_module,
        "invariant": invariant.strip(),
        "predictedFailure": predicted_failure.strip(),
        "surfaceId": surface_id.strip(),
        "bugClass": bug_class.strip(),
        "questionId": question_id.strip(),
        "actor": actor.strip() or "ai",
        "experiments": [],
    }
    store.upsert_node(hyp_id, "hypothesis", fingerprint=fp, payload=payload)
    if surface_id:
        store.link_if_exists(hyp_id, surface_id, "targets")
    if question_id:
        store.link_if_exists(hyp_id, question_id, "investigates")
    return {"hypothesisId": hyp_id, **payload}


def _site_reached(executed_lines: dict[str, list[int]], site: dict[str, Any], *, tolerance: int = 2) -> bool:
    rel = str(site.get("filePath") or "")
    target_ln = int(site.get("line") or 0)
    if not rel or target_ln < 1:
        return False
    lines = executed_lines.get(rel)
    if lines is None:
        lines = next(
            (v for k, v in executed_lines.items() if k.endswith(f"/{rel}") or rel.endswith(f"/{k}") or Path(k).name == Path(rel).name),
            [],
        )
    return any(abs(ln - target_ln) <= tolerance for ln in lines)


def _find_blocking_branch(
    branch_hits: list[dict[str, Any]],
    unreached_site: dict[str, Any],
) -> dict[str, Any] | None:
    """Locate the closest upstream branch guard where enteringHits > 0 and branch body had 0 hits."""
    rel = str(unreached_site.get("filePath") or "")
    target_ln = int(unreached_site.get("line") or 0)
    unreached_branches = [b for b in branch_hits if b.get("unreachedBody")]
    if not unreached_branches:
        return None
    same_file_above = [
        b for b in unreached_branches
        if (b["filePath"] == rel or Path(str(b["filePath"])).name == Path(rel).name) and int(b["line"]) < target_ln
    ]
    if same_file_above:
        return max(same_file_above, key=lambda b: int(b["line"]))
    same_file = [b for b in unreached_branches if b["filePath"] == rel or Path(str(b["filePath"])).name == Path(rel).name]
    if same_file:
        return min(same_file, key=lambda b: abs(int(b["line"]) - target_ln))
    return max(unreached_branches, key=lambda b: int(b.get("enteringHits") or 0))


def run_experiment(
    store: CampaignStore,
    kernel: ProofKernel | None = None,
    *,
    hypothesis_id: str,
    spec_id: str = "",
    harness_file: Path | None = None,
    source_root: Path | None = None,
    input_bytes: bytes = b"",
    input_file: Path | None = None,
    flow_file: Path | None = None,
    cflags: tuple[str, ...] = (),
    link_args: tuple[str, ...] = (),
    sanitizer: str = "address",
    question_id: str = "",
    actor: str = "ai",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Execute an AI-authored experiment for ``HYP-*`` and mechanically verify ``targetReached``."""
    hyp_node = get_node(store.conn, hypothesis_id)
    if hyp_node is None or hyp_node.get("kind") != "hypothesis":
        raise ValueError(f"unknown hypothesis: {hypothesis_id!r}")
    hyp = dict(hyp_node.get("payload") or {})
    prod = hyp.get("producer") or {}
    cons = hyp.get("consumer") or {}

    started = time.monotonic()
    executed_lines: dict[str, list[int]] = {}
    branch_hits: list[dict[str, Any]] = []
    module_cov_pct = 0.0
    triggered = False
    probe_id = ""
    detail_summary = ""
    flow_result: dict[str, Any] | None = None

    if flow_file is not None and flow_file.is_file():
        if kernel is None or not spec_id:
            raise ValueError("flow-based experiment requires --spec-id and ProofKernel")
        flow_doc = json.loads(flow_file.read_text(encoding="utf-8"))
        flow_doc["origin"] = "ai-bespoke"
        flow_result = explore_flow(store, kernel, spec_id, flow_doc, max_variants=24)
        triggered = bool(flow_result.get("findings"))
        replayed = int(flow_result.get("flowsReplayed") or 0)
        prod_reached = replayed > 0
        cons_reached = replayed > 0 and int(flow_result.get("uniqueStatesExplored") or 0) > 0
        detail_summary = f"replayed {replayed} flow(s), findings={len(flow_result.get('findings') or [])}"
    else:
        probe = run_probe(
            store,
            kernel,
            spec_id=spec_id,
            driver_file=harness_file,
            source_root=source_root,
            input_bytes=input_bytes,
            input_file=input_file,
            cflags=cflags,
            link_args=link_args,
            watch_lines=(
                f"{prod.get('filePath')}:{prod.get('line')}",
                f"{cons.get('filePath')}:{cons.get('line')}",
            ),
            sanitizer=sanitizer,
            question_id=question_id or str(hyp.get("questionId") or ""),
            actor=actor,
            timeout=timeout,
        )
        probe_id = str(probe["probeId"])
        executed_lines = probe.get("executedLines") or {}
        branch_hits = probe.get("branchHits") or []
        module_cov_pct = float(probe.get("moduleLineCoveragePct") or 0.0)
        triggered = bool(probe.get("sanitizerDetected"))
        prod_reached = _site_reached(executed_lines, prod)
        cons_reached = _site_reached(executed_lines, cons)
        detail_summary = (
            f"exit={probe.get('exitCode')}, cov={module_cov_pct}%, "
            f"sanitizer={probe.get('sanitizerDetected')}"
        )

    target_reached = bool(prod_reached and cons_reached)
    blocked_at: dict[str, Any] | None = None
    next_step = ""
    if not target_reached:
        status = "INCONCLUSIVE_UNREACHED"
        missing_site = prod if not prod_reached else cons
        blocked_at = _find_blocking_branch(branch_hits, missing_site)
        if blocked_at:
            next_step = (
                f"Execution stopped before {missing_site['filePath']}:{missing_site['line']} at guard "
                f"{blocked_at['filePath']}:{blocked_at['line']} (`{blocked_at['predicate']}`: "
                f"entered {blocked_at['enteringHits']}x, passed 0x). Adapt harness/input to satisfy this branch and re-run."
            )
        else:
            next_step = (
                f"Target site {missing_site['filePath']}:{missing_site['line']} was not executed (0 hits). "
                "Inspect callers/preconditions and adapt your bespoke harness or input to reach both producer and consumer."
            )
    elif triggered:
        status = "TRIGGERED"
        next_step = "Hypothesis triggered a dynamic fault; promote via `krineon verify` to obtain a ProofKernel verdict."
    else:
        status = "REACHED_SAFE"
        next_step = (
            "Both producer and consumer lines executed cleanly without triggering the predicted failure. "
            "If you claim the surface is clean, cite this EXP-* ID plus `--guard FILE:START-END` and run `review --kind challenge-clean`."
        )

    fp = hashlib.sha256(f"{hypothesis_id}|{spec_id}|{harness_file}|{probe_id}|{time.time_ns()}".encode("utf-8")).hexdigest()
    exp_id = f"EXP-{fp[:14]}"
    touched = sorted({*(hyp.get("touchedFiles") or []), *executed_lines.keys()})
    payload: dict[str, Any] = {
        "stage": "experiment",
        "origin": "ai-bespoke",
        "hypothesisId": hypothesis_id,
        "status": status,
        "producerReached": prod_reached,
        "consumerReached": cons_reached,
        "targetReached": target_reached,
        "triggered": triggered,
        "blockedAt": blocked_at,
        "nextStep": next_step,
        "probeId": probe_id or None,
        "specId": spec_id,
        "harness": str(harness_file) if harness_file else "",
        "moduleLineCoveragePct": module_cov_pct,
        "executedLinesByFile": executed_lines,
        "filePath": str(prod.get("filePath") or ""),
        "touchedFiles": touched,
        "actor": actor,
        "summary": detail_summary,
        **({"flowResult": flow_result} if flow_result is not None else {}),
    }
    store.upsert_node(exp_id, "experiment", fingerprint=fp, payload=payload)
    store.link(exp_id, hypothesis_id, "tests")
    if probe_id:
        store.link_if_exists(exp_id, probe_id, "uses_probe")
    q_ref = question_id or str(hyp.get("questionId") or "")
    if q_ref:
        store.link_if_exists(exp_id, q_ref, "answers")

    # Update parent hypothesis with latest experiment outcome
    hyp["experiments"] = [*(hyp.get("experiments") or []), {"experimentId": exp_id, "status": status, "targetReached": target_reached}]
    hyp["status"] = "confirmed-trigger" if triggered else ("reached-safe" if target_reached else "inconclusive-unreached")
    store.upsert_node(hypothesis_id, "hypothesis", fingerprint=str(hyp_node.get("fingerprint") or hypothesis_id), payload=hyp)

    record_trace(
        store,
        {
            "callId": exp_id,
            "name": "experiment",
            "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "durationMs": round((time.monotonic() - started) * 1000.0, 2),
            "status": status,
            "origin": "ai-bespoke",
            "hypothesisId": hypothesis_id,
            "targetReached": target_reached,
            "specId": spec_id,
        },
    )
    return {"experimentId": exp_id, **payload}


def list_hypotheses(store: CampaignStore) -> list[dict[str, Any]]:
    """Return all AI-authored hypotheses (``HYP-*``) and their latest experiment outcomes."""
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="hypothesis"):
        p = node.get("payload") or {}
        if p.get("stage") == "hypothesize":
            out.append({"hypothesisId": node["id"], **p})
    return out
