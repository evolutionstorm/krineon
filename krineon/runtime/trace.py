"""Structured execution traces, honest metering, and context accounting."""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any, Iterable

from krineon.store.dag import CampaignStore, list_nodes


def record_trace(store: CampaignStore, event: dict[str, Any]) -> dict[str, Any]:
    required = ("callId", "name", "startedAt", "durationMs", "status")
    missing = [key for key in required if key not in event]
    if missing:
        raise ValueError(f"trace event missing fields: {', '.join(missing)}")
    call_id = str(event["callId"])
    payload = {
        "schemaVersion": "expert-trace/v1",
        **event,
        "durationMs": float(event["durationMs"]),
        "inputBytes": event.get("inputBytes"),
        "outputBytes": event.get("outputBytes"),
        "tokenUsage": event.get("tokenUsage"),
        "parentCallId": event.get("parentCallId"),
        "attempt": int(event.get("attempt") or 1),
    }
    fingerprint = hashlib.sha256(repr(sorted(payload.items())).encode()).hexdigest()
    return store.upsert_node(f"TRACE-{call_id}", "execution_trace", fingerprint=fingerprint, payload=payload)


def trace_report(store: CampaignStore) -> dict[str, Any]:
    events = [node.get("payload") or {} for node in list_nodes(store.conn, kind="execution_trace")]
    ordered = sorted(events, key=lambda event: (str(event.get("startedAt")), str(event.get("callId"))))
    slowest = sorted(ordered, key=lambda event: float(event.get("durationMs") or 0), reverse=True)[:10]
    attempts = Counter(str(event.get("name") or "unknown") for event in ordered)
    duplicates = Counter(
        str(event.get("contextSha256")) for event in ordered if event.get("contextSha256")
    )
    def sum_known(key: str) -> int | None:
        values = [event.get(key) for event in ordered]
        if not values or any(value is None for value in values):
            return None
        return sum(int(value) for value in values)

    exps = [n.get("payload") or {} for n in list_nodes(store.conn, kind="experiment")]
    probes = [n.get("payload") or {} for n in list_nodes(store.conn, kind="probe")]
    hyps = [n.get("payload") or {} for n in list_nodes(store.conn, kind="hypothesis") if (n.get("payload") or {}).get("stage") == "hypothesize"]
    questions = list_nodes(store.conn, kind="question")
    return {
        "schemaVersion": "expert-trace/v1",
        "events": ordered,
        "eventCount": len(ordered),
        "slowest": slowest,
        "reworkLoops": {name: count for name, count in attempts.items() if count > 1},
        "depthMetrics": {
            "hypothesesRecorded": len(hyps),
            "crossLayerHypotheses": sum(1 for h in hyps if h.get("crossModule")),
            "experimentsRun": len(exps),
            "experimentsReachedTarget": sum(1 for e in exps if e.get("targetReached") is True),
            "probesRun": len(probes),
            "questionsSynthesized": len(questions),
        },
        "metering": {
            "inputBytes": sum_known("inputBytes"),
            "outputBytes": sum_known("outputBytes"),
            "tokenUsage": sum_known("tokenUsage"),
            "unknownIsZero": False,
        },
        "duplicateContexts": {digest: count for digest, count in duplicates.items() if count > 1},
    }
