"""Shared verdict selection, sandbox extraction, and deduplication for Krineon exporters.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable

from krineon.kernel.exclusions import check_finding_exclusions
from krineon.store.dag import CampaignStore, get_node, list_nodes, list_verdicts
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index


@dataclass(frozen=True)
class SelectedVerdict:
    verdict: dict[str, Any]
    receipt: dict[str, Any]
    meta: dict[str, Any]
    is_rejected: bool
    rejection_reasons: list[dict[str, str]]
    sandbox_kind: str
    patch_verified: bool
    superseded_verdict_ids: tuple[str, ...] = ()


def load_receipt(store: CampaignStore, blob_sha: str) -> dict[str, Any]:
    raw = store.get_blob(blob_sha)
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def run_metadata_by_derivation(store: CampaignStore) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for node in list_nodes(store.conn, kind="run"):
        fp = str(node.get("fingerprint") or "")
        if fp:
            index[fp] = node.get("payload") or {}
    return index


def extract_sandbox_kind(receipt: dict[str, Any]) -> str:
    """Derive execution sandbox kind(s) from Proof Kernel telemetry blobs."""
    kinds: list[str] = []

    def _add(val: Any) -> None:
        text = str(val or "").strip()
        if text and text not in kinds:
            kinds.append(text)

    _add(receipt.get("sandboxKind"))
    telemetry = receipt.get("telemetryBlobs")
    if isinstance(telemetry, dict):
        witness_runs = telemetry.get("witnessRuns")
        if isinstance(witness_runs, list):
            for run in witness_runs:
                if isinstance(run, dict):
                    _add(run.get("sandboxKind"))
        baseline = telemetry.get("baseline")
        if isinstance(baseline, dict):
            _add(baseline.get("sandboxKind"))
        patch_tel = telemetry.get("patch")
        if isinstance(patch_tel, dict):
            _add(patch_tel.get("sandboxKind"))
            for key in ("baseline", "witness", "runs", "witnessRuns"):
                sub = patch_tel.get(key)
                if isinstance(sub, dict):
                    _add(sub.get("sandboxKind"))
                elif isinstance(sub, list):
                    for item in sub:
                        if isinstance(item, dict):
                            _add(item.get("sandboxKind"))

    if not kinds:
        return "unknown"
    return ",".join(kinds)


def chain_links(store: CampaignStore, receipt: dict[str, Any]) -> list[dict[str, Any]]:
    """The links of a chain verdict, with the source location the campaign has for each."""
    summary = (receipt.get("differentialMatrix") or {}).get("chain") or {}
    links = [dict(link) for link in summary.get("steps") or []]
    if links:
        for node in list_nodes(store.conn, kind="chain"):
            if node["payload"].get("derivationSha256") == receipt.get("derivationSha256"):
                known = {step["stepId"]: step for step in node["payload"]["steps"]}
                for link in links:
                    step = known.get(link["stepId"]) or {}
                    primitive = get_node(store.conn, str(step.get("primitiveId") or "")) or {"payload": {}}
                    for key in ("filePath", "startLine"):
                        link[key] = step.get(key) or primitive["payload"].get(key)
    return links


def is_patch_verified(receipt: dict[str, Any]) -> bool:
    chain = (receipt.get("differentialMatrix") or {}).get("chain")
    if chain and receipt.get("status") == "confirmed":
        return any(link.get("evidence") == "patch" for link in chain["steps"])
    patch_info = (receipt.get("differentialMatrix") or {}).get("patch")
    return bool(
        isinstance(patch_info, dict)
        and patch_info.get("applied")
        and patch_info.get("pinnedTestsPassed")
        and not patch_info.get("witnessViolatedAfterPatch")
    )


def _dedup_key(receipt: dict[str, Any], meta: dict[str, Any]) -> tuple[str, str, str]:
    target_id = str(receipt.get("targetSpecId") or "unknown")
    oracle_id = str(receipt.get("oracleId") or "unknown")
    telemetry = receipt.get("telemetryBlobs")
    witness_sha = ""
    if isinstance(telemetry, dict) and telemetry.get("chainSha256"):
        return (target_id, oracle_id, f"chain:{telemetry['chainSha256']}")
    if isinstance(telemetry, dict):
        witness_sha = str(telemetry.get("witnessSha256") or "").strip().lower()
    if witness_sha:
        return (target_id, oracle_id, f"witness:{witness_sha}")
    file_path = str(meta.get("filePath") or "")
    start_line = str(meta.get("startLine") or "")
    deriv = str(receipt.get("derivationSha256") or "")
    if file_path:
        return (target_id, oracle_id, f"loc:{file_path}:{start_line}")
    return (target_id, oracle_id, f"drv:{deriv}")


def _rank_entry(entry: SelectedVerdict) -> tuple[int, int, int, str, str]:
    dm = entry.receipt.get("differentialMatrix") or {}
    runs = dm.get("witnessRuns")
    run_count = len(runs) if isinstance(runs, list) else 0
    has_loc = 1 if entry.meta.get("filePath") else 0
    return (
        1 if entry.patch_verified else 0,
        has_loc,
        run_count,
        str(entry.verdict.get("createdAt") or ""),
        str(entry.verdict.get("id") or ""),
    )


def select_verdicts(
    store: CampaignStore,
    *,
    include_non_confirmed: bool = False,
    verdict_ids: Iterable[str] | None = None,
    spec_ids: Iterable[str] | None = None,
    deduplicate: bool | None = None,
) -> list[SelectedVerdict]:
    """Select, optionally scope, and deduplicate verdicts for export."""
    run_meta = run_metadata_by_derivation(store)
    verdict_filter = {str(v) for v in verdict_ids} if verdict_ids is not None else None
    spec_filter = {str(s) for s in spec_ids} if spec_ids is not None else None
    should_dedup = (not include_non_confirmed) if deduplicate is None else bool(deduplicate)

    candidates: list[SelectedVerdict] = []
    lifecycles = lifecycle_index(store)
    for verdict in list_verdicts(store.conn):
        vid = str(verdict.get("id") or "")
        if verdict_filter is not None and vid not in verdict_filter:
            continue
        deriv_id = str(verdict.get("derivationId") or "")
        if lifecycles.get(vid) in INVALIDATING_STATES or lifecycles.get(deriv_id) in INVALIDATING_STATES:
            continue
        receipt = load_receipt(store, str(verdict["receiptBlobSha256"]))
        target_id = str(receipt.get("targetSpecId") or "")
        if spec_filter is not None and target_id not in spec_filter:
            continue

        rejection_reasons = check_finding_exclusions(receipt=receipt)
        is_rejected = bool((receipt.get("differentialMatrix") or {}).get("rejected")) or bool(
            rejection_reasons
        )
        status = str(verdict.get("status") or "")
        if not include_non_confirmed and (status != "confirmed" or is_rejected):
            continue

        deriv_id = str(verdict["derivationId"])
        meta = run_meta.get(deriv_id, {})
        candidates.append(
            SelectedVerdict(
                verdict=verdict,
                receipt=receipt,
                meta=meta,
                is_rejected=is_rejected,
                rejection_reasons=rejection_reasons,
                sandbox_kind=extract_sandbox_kind(receipt),
                patch_verified=is_patch_verified(receipt),
            )
        )

    if not should_dedup:
        return candidates

    grouped: dict[tuple[str, str, str], list[SelectedVerdict]] = {}
    order: list[tuple[str, str, str]] = []
    for item in candidates:
        key = _dedup_key(item.receipt, item.meta)
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(item)

    deduped: list[SelectedVerdict] = []
    for key in order:
        group = grouped[key]
        if len(group) == 1:
            deduped.append(group[0])
            continue
        winner = max(group, key=_rank_entry)
        superseded = tuple(
            str(entry.verdict["id"])
            for entry in group
            if str(entry.verdict["id"]) != str(winner.verdict["id"])
        )
        deduped.append(
            SelectedVerdict(
                verdict=winner.verdict,
                receipt=winner.receipt,
                meta=winner.meta,
                is_rejected=winner.is_rejected,
                rejection_reasons=winner.rejection_reasons,
                sandbox_kind=winner.sandbox_kind,
                patch_verified=winner.patch_verified,
                superseded_verdict_ids=superseded,
            )
        )
    return deduped
