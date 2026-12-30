"""Monotonic finding lifecycle, disjoint review, and cascading staleness."""

from __future__ import annotations

import hashlib
import re
from collections import deque
from typing import Any

from krineon.store.dag import CampaignStore, get_node, list_edges, list_nodes


LIFECYCLE_STATES = (
    "STATIC_CANDIDATE",
    "VERIFYING",
    "DYNAMIC_EXISTS",
    "INDEPENDENTLY_CONFIRMED",
    "EXPORTED_0DAY",
    "CONDITION_BLOCKED",
    "NOT_REPRODUCED",
    "REFUTED",
    "WITHDRAWN",
    "STALE",
)
INVALIDATING_STATES = frozenset({"REFUTED", "WITHDRAWN", "STALE"})
_PROGRESS = {
    "STATIC_CANDIDATE": 0,
    "VERIFYING": 1,
    "DYNAMIC_EXISTS": 2,
    "INDEPENDENTLY_CONFIRMED": 3,
    "EXPORTED_0DAY": 4,
}


def lifecycle_node_id(finding_id: str) -> str:
    return f"LIFE-{finding_id.strip()}"


def store_node_id(finding_id: str) -> str:
    """The node behind a finding. A verdict is a table row, and its run node carries the edges."""
    text = finding_id.strip()
    if text.startswith("VRD-"):
        return "DRV-" + text[4:]
    return f"DRV-{text[:16]}" if re.fullmatch(r"[0-9a-f]{64}", text) else text


def current_lifecycle(store: CampaignStore, finding_id: str) -> dict[str, Any] | None:
    return get_node(store.conn, lifecycle_node_id(finding_id))


def transition_lifecycle(
    store: CampaignStore,
    finding_id: str,
    state: str,
    *,
    actor: str,
    reason: str,
    evidence_sha256: str = "",
    expected_revision: int | None = None,
) -> dict[str, Any]:
    target = state.strip().upper()
    if target not in LIFECYCLE_STATES:
        raise ValueError(f"unknown lifecycle state: {state}")
    existing = current_lifecycle(store, finding_id)
    previous = str((existing or {}).get("payload", {}).get("state") or "")
    if previous in _PROGRESS and target in _PROGRESS and _PROGRESS[target] < _PROGRESS[previous]:
        raise ValueError(f"non-monotonic lifecycle transition {previous} -> {target}")
    event_raw = f"{finding_id}|{previous}|{target}|{actor}|{reason}|{evidence_sha256}"
    event_id = "EVT-" + hashlib.sha256(event_raw.encode()).hexdigest()[:18]
    event = store.upsert_node(
        event_id,
        "lifecycle_event",
        fingerprint=hashlib.sha256(event_raw.encode()).hexdigest(),
        payload={
            "findingId": finding_id,
            "from": previous or None,
            "to": target,
            "actor": actor,
            "reason": reason,
            "evidenceSha256": evidence_sha256 or None,
        },
    )
    node = store.upsert_node(
        lifecycle_node_id(finding_id),
        "finding_lifecycle",
        fingerprint=finding_id,
        payload={
            "findingId": finding_id,
            "state": target,
            "previousState": previous or None,
            "reason": reason,
            "actor": actor,
            "latestEvent": event_id,
            "stale": target == "STALE",
        },
        expected_revision=expected_revision,
    )
    store.link(node["id"], event["id"], "has_event")
    store.link_if_exists(node["id"], finding_id, "governs")
    cascaded: list[str] = []
    if target in INVALIDATING_STATES:
        queue = deque([finding_id])
        seen = {finding_id}
        while queue:
            invalid = queue.popleft()
            for edge in list_edges(store.conn, dst_id=store_node_id(invalid), relation="depends_on"):
                source = edge["srcId"]
                # Exports and the coverage ledger look up a verdict by its own ID.
                dependent = f"VRD-{source[4:]}" if source.startswith("DRV-") else source
                if dependent in seen:
                    continue
                seen.add(dependent)
                queue.append(dependent)
                dep = current_lifecycle(store, dependent)
                if dep and (dep.get("payload") or {}).get("state") in INVALIDATING_STATES:
                    continue
                transition_lifecycle(
                    store,
                    dependent,
                    "STALE",
                    actor="cascade",
                    reason=f"upstream {finding_id} transitioned to {target}",
                )
                cascaded.append(dependent)
    return {**node, "cascaded": cascaded}


def record_review(
    store: CampaignStore,
    finding_id: str,
    *,
    review_kind: str,
    reviewer: str,
    originator: str,
    outcome: str,
    evidence_sha256: str,
    notes: str,
) -> dict[str, Any]:
    if not reviewer.strip() or not originator.strip():
        raise ValueError("reviewer and originator must be non-empty")
    if reviewer.strip() == originator.strip():
        raise ValueError("reviewer must be originator-disjoint")
    normalized = outcome.strip().lower()
    if normalized not in {"confirmed", "not-reproduced", "refuted"}:
        raise ValueError("review outcome must be confirmed, not-reproduced, or refuted")
    raw = f"{finding_id}|{review_kind}|{reviewer}|{normalized}|{evidence_sha256}"
    node_id = "REV-" + hashlib.sha256(raw.encode()).hexdigest()[:18]
    node = store.upsert_node(
        node_id,
        "review_attestation",
        fingerprint=hashlib.sha256(raw.encode()).hexdigest(),
        payload={
            "findingId": finding_id,
            "reviewKind": review_kind,
            "reviewer": reviewer.strip(),
            "originator": originator.strip(),
            "originatorDisjoint": True,
            "outcome": normalized,
            "evidenceSha256": evidence_sha256,
            "notes": notes,
        },
    )
    store.link_if_exists(node_id, finding_id, "reviews")

    # P1-1: 'challenge-clean' adversarial gate against a CELL-... coverage ledger node
    if review_kind == "challenge-clean":
        cell_node = get_node(store.conn, finding_id)
        if cell_node is None or cell_node.get("kind") != "coverage_cell":
            raise ValueError(f"challenge-clean target {finding_id!r} must be a coverage_cell (CELL-...)")
        cell = dict(cell_node.get("payload") or {})
        cell_actor = str(cell.get("actor") or "").strip()
        if cell_actor and reviewer.strip() == cell_actor:
            raise ValueError("challenger must be originator-disjoint from the cell's recorded actor")
        if normalized == "refuted":
            # Challenger broke the clean claim -> reopen cell to untested!
            past = {k: cell[k] for k in ("status", "actor", "notes", "evidence", "guards") if k in cell}
            updated_cell = {
                **cell,
                "status": "untested",
                "challengeVerified": False,
                "challengeReviewId": node_id,
                "reopenedByChallenge": node_id,
                "notes": f"reopened by challenge-clean ({reviewer.strip()}): {notes}",
                "history": [*(cell.get("history") or []), past],
            }
            store.upsert_node(finding_id, "coverage_cell", fingerprint=finding_id, payload=updated_cell)
        elif normalized == "confirmed":
            # Challenger's counter-experiment failed to break the guard -> clean stands verified!
            updated_cell = {
                **cell,
                "challengeVerified": True,
                "challengeReviewId": node_id,
                "challenger": reviewer.strip(),
            }
            store.upsert_node(finding_id, "coverage_cell", fingerprint=finding_id, payload=updated_cell)
        else:
            updated_cell = {**cell, "challengeReviewId": node_id}
            store.upsert_node(finding_id, "coverage_cell", fingerprint=finding_id, payload=updated_cell)
        return {"review": node, "cell": updated_cell, "outcome": normalized}

    state = {
        "confirmed": "INDEPENDENTLY_CONFIRMED",
        "not-reproduced": "NOT_REPRODUCED",
        "refuted": "REFUTED",
    }[normalized]
    lifecycle = transition_lifecycle(
        store,
        finding_id,
        state,
        actor=reviewer,
        reason=f"{review_kind}: {notes}",
        evidence_sha256=evidence_sha256,
    )
    return {"review": node, "lifecycle": lifecycle}


def lifecycle_index(store: CampaignStore) -> dict[str, str]:
    return {
        str((node.get("payload") or {}).get("findingId")): str((node.get("payload") or {}).get("state"))
        for node in list_nodes(store.conn, kind="finding_lifecycle")
    }
