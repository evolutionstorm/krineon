#!/usr/bin/env python3
"""Turn runtime evidence into one bounded, evidence-driven next action."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    from .source_ast import AstUnavailable, language_for_path, parse_path, walk
except ImportError:
    from source_ast import AstUnavailable, language_for_path, parse_path, walk


PROJECT = Path(__file__).resolve().parents[1]
HARNESS = PROJECT / "scripts" / "research_harness.py"


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError(f"expected JSON object: {path}")
    return value


def digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


GUARD_NODE_TYPES = {
    "if_statement",
    "while_statement",
    "do_statement",
    "for_statement",
    "switch_statement",
    "conditional_expression",
    "match_expression",
    "match_statement",
}


def _safe_coverage_source(root: Path, filename: str) -> Path | None:
    raw = Path(filename)
    candidates = [raw] if raw.is_absolute() else [root / raw]
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root.resolve())
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            return resolved
    return None


def _guard_at_line(path: Path, line: int) -> tuple[str | None, str | None]:
    """Return the smallest AST guard and its exact source slice at ``line``."""
    if language_for_path(path) is None:
        return None, None
    try:
        parsed = parse_path(path)
    except (OSError, AstUnavailable):
        return None, None
    matches = []
    target = max(0, line - 1)
    for node in walk(parsed.root):
        if node.type not in GUARD_NODE_TYPES:
            continue
        if int(node.start_point[0]) <= target <= int(node.end_point[0]):
            matches.append(node)
    if not matches:
        return None, None
    guard = min(matches, key=lambda node: int(node.end_byte) - int(node.start_byte))
    condition = (
        guard.child_by_field_name("condition")
        or guard.child_by_field_name("value")
        or guard.child_by_field_name("predicate")
    )
    expression = parsed.text(condition or guard).strip()
    return expression[:4096], parsed.text(guard)[:8192]


def llvm_cov_branch_barriers(export: dict[str, Any], source_root: Path) -> list[dict[str, Any]]:
    """Lift uncovered llvm-cov branches into source-bound refinement barriers.

    LLVM's JSON schema has changed slightly over time, so only the stable prefix
    of branch and segment tuples is consumed.  A barrier is reported only when
    one side of a branch has executed and the other side has not, or when the
    first counted zero segment follows a covered segment.  No reachability is
    inferred from a merely red line.
    """
    barriers: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()
    for data in export.get("data", []) if isinstance(export.get("data"), list) else []:
        if not isinstance(data, dict):
            continue
        for file_record in data.get("files", []) if isinstance(data.get("files"), list) else []:
            if not isinstance(file_record, dict):
                continue
            filename = str(file_record.get("filename") or "")
            path = _safe_coverage_source(source_root, filename)
            if path is None:
                continue
            relative = path.relative_to(source_root.resolve()).as_posix()
            source_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            branches = file_record.get("branches")
            if isinstance(branches, list):
                for branch in branches:
                    if not isinstance(branch, list) or len(branch) < 6:
                        continue
                    try:
                        line, column = int(branch[0]), int(branch[1])
                        true_count, false_count = int(branch[4]), int(branch[5])
                    except (TypeError, ValueError):
                        continue
                    if min(true_count, false_count) != 0 or max(true_count, false_count) <= 0:
                        continue
                    key = (relative, line, column)
                    if key in seen:
                        continue
                    seen.add(key)
                    expression, source_slice = _guard_at_line(path, line)
                    barriers.append(
                        {
                            "kind": "uncovered-branch-arm",
                            "file": relative,
                            "line": line,
                            "column": column,
                            "expression": expression,
                            "sourceSlice": source_slice,
                            "sourceSha256": source_hash,
                            "takenCount": max(true_count, false_count),
                            "missingArm": "true" if true_count == 0 else "false",
                            "evidence": "llvm-cov-export",
                        }
                    )
            if not isinstance(branches, list) or not branches:
                previous_covered = False
                for segment in file_record.get("segments", []) if isinstance(file_record.get("segments"), list) else []:
                    if not isinstance(segment, list) or len(segment) < 4:
                        continue
                    try:
                        line, column, count = int(segment[0]), int(segment[1]), int(segment[2])
                    except (TypeError, ValueError):
                        continue
                    has_count = bool(segment[3])
                    if has_count and count == 0 and previous_covered:
                        key = (relative, line, column)
                        if key not in seen:
                            seen.add(key)
                            expression, source_slice = _guard_at_line(path, line)
                            barriers.append(
                                {
                                    "kind": "first-uncovered-region",
                                    "file": relative,
                                    "line": line,
                                    "column": column,
                                    "expression": expression,
                                    "sourceSlice": source_slice,
                                    "sourceSha256": source_hash,
                                    "evidence": "llvm-cov-export",
                                }
                            )
                    previous_covered = has_count and count > 0
    return sorted(barriers, key=lambda row: (row["file"], row["line"], row["column"]))


def enrich_coverage_with_barriers(
    coverage: dict[str, Any] | None, source_root: Path | None
) -> dict[str, Any] | None:
    if coverage is None or source_root is None:
        return coverage
    enriched = dict(coverage)
    barriers = llvm_cov_branch_barriers(coverage, source_root.resolve())
    enriched["coverageBarriers"] = barriers
    if barriers:
        existing = coverage.get("coverageHoles")
        enriched["coverageHoles"] = [
            *(existing if isinstance(existing, list) else []), *barriers
        ]
        enriched["harnessRefinement"] = {
            "kind": "source-bound-branch-barrier",
            "barrier": barriers[0],
            "instruction": (
                "Refine only the seed generator or mutator needed to satisfy this exact "
                "expression; preserve the existing negative and baseline cases."
            ),
            "promotionAuthorized": False,
        }
    return enriched


def unique_crashes(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[str, dict[str, Any]] = {}
    for record in records:
        forwarded = record.get("forwarded")
        candidate = forwarded if isinstance(forwarded, dict) else record
        stack = candidate.get("stack") if isinstance(candidate.get("stack"), dict) else {}
        cluster = str(stack.get("clusterId") or candidate.get("clusterId") or "")
        minimized_record = candidate.get("minimized")
        minimized = (
            minimized_record.get("sha256")
            if isinstance(minimized_record, dict)
            else candidate.get("minimizedInput") or candidate.get("minimizedSha256")
        )
        replayed = (
            candidate.get("confirmed") is True
            or candidate.get("replayConfirmed") is True
            or candidate.get("status") == "verified"
            or bool(candidate.get("replay", {}).get("confirmed"))
        )
        if cluster and minimized and replayed:
            unique.setdefault(cluster, candidate)
    return list(unique.values())


def oracle_violations(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for record in records:
        for result in record.get("results", []) if isinstance(record.get("results"), list) else []:
            evaluation = result.get("evaluation") if isinstance(result, dict) else None
            if isinstance(evaluation, dict) and evaluation.get("verdict") == "oracle-violated":
                violations.append(result)
        if record.get("verdict") in {"oracle-violated", "confirmed-invariant-disagreement"}:
            violations.append(record)
    return violations


def normalized_web_outcomes(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Read producer fields exactly; do not infer outcomes from similar prose."""

    rows: list[dict[str, Any]] = []
    for record in records:
        candidates = [record]
        oracle_result = record.get("oracleResult")
        if isinstance(oracle_result, dict):
            candidates.append(oracle_result)
        for field in ("oracleResults", "results"):
            values = record.get(field)
            if isinstance(values, list):
                candidates.extend(value for value in values if isinstance(value, dict))
        for value in candidates:
            outcome = value.get("outcome")
            if outcome in {
                "confirmed-disagreement",
                "observed-preservation",
                "inconclusive",
            }:
                rows.append(value)
    return rows


def decide_web(
    ir: dict[str, Any],
    *,
    coverage: dict[str, Any] | None,
    observations: list[dict[str, Any]],
) -> dict[str, Any]:
    outcomes = normalized_web_outcomes(observations)
    unsafe = next(
        (
            row
            for row in outcomes
            if row.get("reason")
            in {"cleanup-failure", "cleanup-failed", "unsafe-effect", "third-party-data"}
            or row.get("cleanupComplete") is False
        ),
        None,
    )
    confirmed = next(
        (row for row in outcomes if row.get("outcome") == "confirmed-disagreement"),
        None,
    )
    inconclusive = next(
        (row for row in outcomes if row.get("outcome") == "inconclusive"),
        None,
    )
    web_coverage = coverage or {}
    ledger = web_coverage.get("actorResourceActionHistory")
    if not isinstance(ledger, dict):
        ledger = {}
    gaps = [value for value in ledger.get("unattempted", []) if isinstance(value, dict)]
    candidates = [
        value
        for value in ir.get("experimentCandidates", [])
        if isinstance(value, dict)
    ]
    executable = [value for value in candidates if value.get("executableOracle")]
    if unsafe is not None:
        action = {
            "kind": "safety-stop-and-cleanup-review",
            "reason": str(unsafe.get("reason") or "cleanup did not complete"),
            "target": str(unsafe.get("contractId") or "web-experiment"),
            "machineEvidence": True,
            "successCriterion": "confirm cleanup and authority containment before any further target action",
        }
    elif confirmed is not None:
        action = {
            "kind": "independent-authority-violation-replay",
            "reason": "a typed web oracle measured an authority disagreement",
            "target": str(confirmed.get("contractId") or "web-invariant"),
            "machineEvidence": True,
            "successCriterion": "fresh owned identity and resource reproduce the disagreement with the enforcing negative intact",
        }
    elif inconclusive is not None:
        reason = str(inconclusive.get("reason") or "missing-telemetry")
        action_kind = {
            "authentication-expiry-or-state": "refresh-owned-auth-baseline",
            "deployment-drift": "rebind-prerequisite-version",
            "challenge-or-environment-blocked": "request-approved-access-path",
            "missing-telemetry": "add-one-missing-discriminator",
            "consistency-window-unresolved": "wait-approved-consistency-window",
            "control-failure": "repair-enforcing-control",
            "inaccessible-business-state": "add-authoritative-state-readback",
            "cleanup-failed": "safety-stop-and-cleanup-review",
        }.get(reason, "add-one-missing-discriminator")
        action = {
            "kind": action_kind,
            "reason": reason,
            "target": str(inconclusive.get("contractId") or "web-experiment"),
            "machineEvidence": True,
            "successCriterion": "restore the missing actor, resource, state, or deployment discriminator without treating the run as safe",
        }
    elif gaps:
        action = {
            "kind": "expand-legitimate-workflow-coverage",
            "reason": "an owned actor/resource/action/history combination is unattempted",
            "target": str(gaps[0].get("id") or "coverage-gap"),
            "machineEvidence": bool(coverage),
            "successCriterion": "exercise one approved owned-state combination with a typed oracle and bounded cleanup",
        }
    elif executable:
        action = {
            "kind": "execute-best-bounded-web-experiment",
            "reason": "an admitted experiment can distinguish the remaining explanations",
            "target": str(executable[0].get("id") or "web-experiment"),
            "machineEvidence": False,
            "successCriterion": "broker returns a typed three-valued outcome and complete effect accounting",
        }
    elif candidates:
        action = {
            "kind": "prepare-replay-adapter-or-oracle",
            "reason": "the candidate is useful planning knowledge but cannot execute safely",
            "target": str(candidates[0].get("id") or "web-candidate"),
            "machineEvidence": False,
            "successCriterion": "bind a registered runner, approved sequence, exact fixtures, budgets, and machine assertion",
        }
    else:
        action = {
            "kind": "bounded-input-exploration",
            "reason": "no authority violation or missing discriminator remains in current evidence",
            "target": "owned-web-surface",
            "machineEvidence": False,
            "successCriterion": "produce a new observed operation or falsifiable invariant without increasing load",
        }
    return {
        "schemaVersion": 1,
        "producer": "krineon-runtime-feedback",
        "profile": "web-app",
        "decisionId": "RF-" + digest(action)[:20],
        "action": action,
        "inputs": {
            "normalizedOutcomes": len(outcomes),
            "confirmedDisagreements": sum(
                row.get("outcome") == "confirmed-disagreement" for row in outcomes
            ),
            "inconclusive": sum(row.get("outcome") == "inconclusive" for row in outcomes),
            "actorResourceActionHistoryGaps": len(gaps),
        },
        "promotionAuthorized": False,
    }


def coverage_state(record: dict[str, Any] | None) -> dict[str, Any]:
    if not record:
        return {"newEdges": 0, "plateau": False, "holes": []}
    coverage = record.get("coverage") if isinstance(record.get("coverage"), dict) else {}
    summary = record.get("summary") if isinstance(record.get("summary"), dict) else {}
    plateau_summary = (
        summary.get("plateau") if isinstance(summary.get("plateau"), dict) else {}
    )
    new_edges = int(
        coverage.get("newEdges")
        or summary.get("newEdges")
        or record.get("newEdges")
        or 0
    )
    plateau = bool(
        coverage.get("plateauReached")
        or summary.get("plateauReached")
        or plateau_summary.get("reached")
        or record.get("plateauReached")
    )
    holes = record.get("coverageHoles") or record.get("coverageBarriers") or coverage.get("holes") or []
    return {
        "newEdges": new_edges,
        "plateau": plateau,
        "holes": [row for row in holes if isinstance(row, dict)],
    }


def next_unreached_consumer(ir: dict[str, Any]) -> dict[str, Any] | None:
    paths = [
        row
        for row in ir.get("securityPaths", [])
        if isinstance(row, dict) and row.get("status") != "runtime-verified"
    ]
    if not paths:
        return None
    return max(
        paths,
        key=lambda row: (
            len(row.get("unknowns", [])),
            str(row.get("id") or ""),
        ),
    )


def decide(
    ir: dict[str, Any],
    *,
    coverage: dict[str, Any] | None = None,
    crashes: list[dict[str, Any]] | None = None,
    observations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if ir.get("profile") == "web-app" or isinstance(ir.get("web"), dict):
        return decide_web(
            ir,
            coverage=coverage,
            observations=observations or [],
        )
    crash_rows = unique_crashes(crashes or [])
    violation_rows = oracle_violations(observations or [])
    coverage_row = coverage_state(coverage)
    consumer = next_unreached_consumer(ir)
    if crash_rows:
        cluster = str((crash_rows[0].get("stack") or {}).get("clusterId") or crash_rows[0].get("clusterId"))
        action = {
            "kind": "minimize-and-independent-replay",
            "reason": "a unique replay-confirmed stack outranks new corpus growth",
            "target": cluster,
            "machineEvidence": True,
            "successCriterion": "fresh-process replay preserves the minimized first fault and controlled input influence",
        }
    elif violation_rows:
        action = {
            "kind": "verify-invariant-differential",
            "reason": "a machine observation violated an executable security oracle",
            "target": str(violation_rows[0].get("model", {}).get("id") or "runtime-invariant"),
            "machineEvidence": True,
            "successCriterion": "coordinator replay reproduces the violation while the enforcing negative control restores the invariant",
        }
    elif coverage_row["holes"] and coverage_row["holes"][0].get("kind") in {
        "uncovered-branch-arm",
        "first-uncovered-region",
    }:
        barrier = coverage_row["holes"][0]
        action = {
            "kind": "refine-mutator-for-branch-barrier",
            "reason": "llvm-cov identified an exact source-bound branch barrier",
            "target": f"{barrier.get('file')}:{barrier.get('line')}",
            "machineEvidence": True,
            "branchBarrier": barrier,
            "successCriterion": (
                "a reviewed seed or custom-mutator refinement reaches this exact branch arm "
                "without regressing the baseline and negative controls"
            ),
        }
    elif coverage_row["plateau"] and consumer is not None:
        action = {
            "kind": "change-harness-or-grammar",
            "reason": "coverage plateaued before the highest-uncertainty security consumer",
            "target": str(consumer.get("consumer", {}).get("factId") or consumer.get("id")),
            "machineEvidence": bool(coverage),
            "successCriterion": "a justified harness or structured grammar change reaches the source-mapped consumer and records new edges",
            "unresolvedPath": consumer.get("id"),
        }
        if coverage_row["holes"]:
            action["branchBarrier"] = coverage_row["holes"][0]
    elif coverage_row["newEdges"] > 0:
        action = {
            "kind": "continue-bounded-corpus-growth",
            "reason": "the current harness still gains coverage",
            "target": "current-corpus",
            "machineEvidence": True,
            "successCriterion": "continue only until the next measured plateau or security-relevant differential",
        }
    elif consumer is not None:
        action = {
            "kind": "instrument-unreached-consumer",
            "reason": "the semantic IR has an unresolved consumer but no runtime telemetry",
            "target": str(consumer.get("consumer", {}).get("factId") or consumer.get("id")),
            "machineEvidence": False,
            "successCriterion": "produce an executable oracle and fact-linked runtime identity telemetry before scheduling an attack experiment",
            "unresolvedPath": consumer.get("id"),
        }
    else:
        action = {
            "kind": "no-action",
            "reason": "no unique crash, invariant violation, coverage gain, or unresolved semantic consumer was retained",
            "target": "none",
            "machineEvidence": False,
            "successCriterion": "none",
        }
    return {
        "schemaVersion": 1,
        "producer": "krineon-runtime-feedback",
        "decisionId": "RF-" + digest(action)[:20],
        "action": action,
        "inputs": {
            "uniqueReplayConfirmedCrashes": len(crash_rows),
            "oracleViolations": len(violation_rows),
            "coverage": coverage_row,
            "unreachedConsumer": consumer.get("id") if consumer else None,
        },
        "promotionAuthorized": False,
    }


def schedule(campaign: Path, decision: dict[str, Any]) -> str | None:
    action = decision["action"]
    if action["kind"] in {"no-action", "continue-bounded-corpus-growth"}:
        return None
    task_id = "runtime-feedback-" + decision["decisionId"].split("-", 1)[-1]
    command = [
        sys.executable,
        str(HARNESS),
        "task-add",
        str(campaign),
        task_id,
        "--title",
        f"Runtime feedback: {action['kind']}",
        "--lane",
        "runtime-feedback",
        "--objective",
        f"Resolve {action['target']}: {action['reason']}",
        "--approach-family",
        "chain-composition",
        "--success-criterion",
        action["successCriterion"],
        "--priority",
        "2400" if action["machineEvidence"] else "900",
        "--max-attempts",
        "2",
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True, timeout=30)
    if completed.returncode != 0 and "already exists" not in completed.stderr.lower():
        raise RuntimeError(f"failed to schedule runtime feedback: {completed.stderr.strip()}")
    return task_id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("semantic_ir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--coverage", type=Path)
    parser.add_argument(
        "--coverage-source-root",
        type=Path,
        help="source root used to bind llvm-cov file/line barriers to exact AST guards",
    )
    parser.add_argument("--crash", action="append", type=Path, default=[])
    parser.add_argument("--observation", action="append", type=Path, default=[])
    parser.add_argument("--campaign", type=Path)
    parser.add_argument("--ingest", action="store_true")
    args = parser.parse_args(argv)
    try:
        ir = read_object(args.semantic_ir.expanduser().resolve())
        coverage = read_object(args.coverage.expanduser().resolve()) if args.coverage else None
        coverage = enrich_coverage_with_barriers(
            coverage,
            args.coverage_source_root.expanduser().resolve()
            if args.coverage_source_root
            else None,
        )
        crashes = [read_object(path.expanduser().resolve()) for path in args.crash]
        observations = [read_object(path.expanduser().resolve()) for path in args.observation]
        decision = decide(ir, coverage=coverage, crashes=crashes, observations=observations)
        task_id = None
        if args.ingest:
            if args.campaign is None:
                raise RuntimeError("--ingest requires --campaign")
            task_id = schedule(args.campaign.expanduser().resolve(), decision)
        decision["scheduledTask"] = task_id
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(decision, indent=2) + "\n", encoding="utf-8")
        print(args.output)
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
