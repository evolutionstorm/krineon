"""Primitives and chains in the campaign store: what a bug needs, what it gives, what it is part of.

A capability is ``class[@boundary][:subject]``, for example ``secret@admin:session-token`` or
``file-write:/etc/app/plugins``. A primitive *requires* some capabilities and *produces* others.
Nothing in this module is a verdict: only ``ProofKernel.verify_chain`` confirms a chain.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable

from krineon.store.coverage import standing_verdicts
from krineon.store.dag import CampaignStore, get_node, list_edges, list_nodes
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index, store_node_id, transition_lifecycle

CAPABILITIES: dict[str, str] = {
    "input": "attacker-controlled data reaches the subject",
    "session": "an authenticated session, at the given role",
    "secret": "a credential, key or token",
    "data-read": "another principal's data",
    "file-read": "content of a file outside the allowed directory",
    "file-write": "attacker-controlled content in a file",
    "state-write": "a changed record or setting",
    "internal-request": "a request sent from inside the network",
    "guard-bypass": "a check that no longer applies",
    "memory-leak": "an address or memory content",
    "memory-corruption": "an invalid memory access",
    "script-exec": "script in a victim's browser",
    "response-control": "attacker content in a victim's response",
    "sql-control": "a condition evaluated by the database",
    "argv-control": "attacker-chosen options for a command that is run",
    "service-restart": "a service that starts or reloads",
    "code-exec": "a command or code on the target",
    "denial-of-service": "a service that stops answering",
}
# What a confirmed verdict shows by itself.
ORACLE_PRODUCES: dict[str, str] = {
    "asan-fault": "memory-corruption",
    "ubsan-fault": "memory-corruption",
    "kasan-splat": "memory-corruption",
    "controlled-pc": "code-exec",
    "native-path-escape": "file-write",
    "native-integrity-bypass": "file-write",
    "native-command-exec": "code-exec",
    "web-server-rce": "code-exec",
    "web-cross-tenant-read": "data-read",
    "web-authz-mutation": "state-write",
    "web-confused-deputy": "state-write",
    "web-token-leak": "secret",
    "web-ssrf-oob": "internal-request",
    "web-dos": "denial-of-service",
    "web-cache-poisoning": "response-control",
    "web-request-smuggling": "response-control",
    "web-sql-injection": "sql-control",
    "web-xss": "script-exec",
    "web-limit-bypass": "state-write",
    "web-state-leak": "data-read",
    "web-interference": "state-write",
    "web-cost-amplification": "denial-of-service",
    "electron-ipc-rce": "code-exec",
    "electron-preload-escape": "secret",
    "v8-sandbox-violation": "code-exec",
    "container-escape": "code-exec",
    "kernel-lpe": "code-exec",
}
_CAPABILITY_RE = re.compile(r"([a-z-]+)(?:@([\w.-]{1,64}))?(?::(\S.{0,199}))?")
# compose hypotheses end in privileged execution, so only these oracles can settle one
_HYPOTHESIS_ORACLES = frozenset({"native-command-exec", "web-server-rce", "native-integrity-bypass", "native-path-escape"})


@dataclass(frozen=True)
class Capability:
    name: str
    boundary: str = ""
    subject: str = ""

    @classmethod
    def parse(cls, text: str) -> Capability:
        match = _CAPABILITY_RE.fullmatch(str(text).strip())
        if match is None or match[1] not in CAPABILITIES:
            raise ValueError(f"capability {text!r} must be CLASS[@BOUNDARY][:SUBJECT] with a class of: {', '.join(CAPABILITIES)}")
        return cls(match[1], match[2] or "", (match[3] or "").strip())

    def __str__(self) -> str:
        return self.name + (f"@{self.boundary}" if self.boundary else "") + (f":{self.subject}" if self.subject else "")

    def satisfies(self, need: Capability) -> bool:
        """Whether this may serve ``need``. A side that names no boundary or subject matches any, see ``assumes``."""
        if self.name != need.name or (self.boundary and need.boundary and self.boundary != need.boundary):
            return False
        if not self.subject or not need.subject or self.subject == need.subject:
            return True
        ours, theirs = PurePosixPath(self.subject), PurePosixPath(need.subject)
        return ours.is_absolute() and theirs.is_absolute() and (ours in theirs.parents or theirs in ours.parents)


    def assumes(self, need: Capability) -> bool:
        """True when ``need`` names a boundary or subject that this capability does not state."""
        return bool((need.boundary and not self.boundary) or (need.subject and not self.subject))


def capability_list(values: Iterable[str] | None) -> list[str]:
    return list(dict.fromkeys(str(Capability.parse(value)) for value in values or []))


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()


def record_primitive(
    store: CampaignStore,
    verdict_id: str,
    *,
    requires: Iterable[str] = (),
    produces: Iterable[str] = (),
    surface: str = "",
    principal: str = "",
    controlled_fields: Iterable[str] = (),
    notes: str = "",
) -> dict[str, Any]:
    """Describe what a confirmed verdict needs and gives, so that it can become a link of a chain."""
    receipt = standing_verdicts(store).get(verdict_id)
    if receipt is None:
        raise ValueError(f"{verdict_id} is not a standing confirmed verdict; describe unproven bugs with `record-lead`")
    if (receipt.get("differentialMatrix") or {}).get("chain"):
        raise ValueError(f"{verdict_id} is a chain; record its links instead")
    shown = ORACLE_PRODUCES.get(str(receipt.get("oracleId")), "")
    produced = capability_list(produces) or capability_list([shown] if shown else [])
    if not produced:  # kcsan-race: a data race alone gives nothing
        raise ValueError(f"{receipt.get('oracleId')} does not say what it gives an attacker: pass --produces")
    run = get_node(store.conn, store_node_id(verdict_id)) or {}
    payload = {
        "requires": capability_list(requires),
        "produces": produced,
        # The verdict shows its oracle's own effect. Any other capability is the worker's reading of it.
        "declared": [c for c in produced if Capability.parse(c).name != shown],
        "surface": surface.strip(),
        "principal": principal.strip(),
        "controlledFields": [str(f) for f in controlled_fields],
        "notes": notes.strip(),
        "verdictId": verdict_id,
        "specId": receipt.get("targetSpecId"),
        "oracleId": receipt.get("oracleId"),
        "witnessSha256": (receipt.get("telemetryBlobs") or {}).get("witnessSha256"),
        **{key: (run.get("payload") or {}).get(key) for key in ("filePath", "startLine")},
    }
    fingerprint = _digest("primitive", verdict_id)
    node = store.upsert_node(f"PRIM-{fingerprint[:16]}", "primitive", fingerprint=fingerprint, payload=payload)
    store.link(node["id"], store_node_id(verdict_id), "depends_on")
    return node


def link_dependencies(store: CampaignStore, node_id: str, targets: Iterable[str]) -> None:
    """``node_id`` stops standing when one of ``targets`` is refuted or withdrawn."""
    for target in targets:
        if not store.link_if_exists(node_id, store_node_id(target), "depends_on"):
            raise ValueError(f"cannot depend on {target}: it is not in the store")


def save_chain(
    store: CampaignStore,
    *,
    terminal_oracle: str,
    steps: list[dict[str, Any]],
    chain_id: str = "",
    **fields: Any,
) -> dict[str, Any]:
    """Create or update a chain. The payload keeps the order, edges connect the parts."""
    members = [step.get("primitiveId") or [step.get("specId"), step.get("witnessSha256")] for step in steps]
    fingerprint = _digest("chain", terminal_oracle, members)
    existing = get_node(store.conn, chain_id or f"CHAIN-{fingerprint[:16]}")
    if chain_id and (existing is None or existing["kind"] != "chain"):
        raise ValueError(f"unknown chain: {chain_id}")
    if existing and "status" not in fields:
        return existing  # planning again must not undo a verdict or a dismissal
    payload = {"status": "candidate", **((existing or {}).get("payload") or {})}
    payload.update(terminalOracle=terminal_oracle, steps=steps, **fields)
    node = store.upsert_node(
        (existing or {}).get("id") or f"CHAIN-{fingerprint[:16]}",
        "chain",
        fingerprint=(existing or {}).get("fingerprint") or fingerprint,
        payload=payload,
    )
    for step in steps:
        if step.get("primitiveId"):
            store.link(node["id"], step["primitiveId"], "chain_step")
            store.link(node["id"], step["primitiveId"], "depends_on")
    return node


def record_chain_receipt(
    store: CampaignStore, receipt: dict[str, Any], steps: list[dict[str, Any]], *, chain_id: str = "", hypothesis: str = ""
) -> dict[str, Any]:
    """Store a chain verdict and connect it to its links, its plan and the hypothesis it settles."""
    if hypothesis:
        target = get_node(store.conn, hypothesis)
        if target is None or target["kind"] != "hypothesis":
            raise ValueError(f"unknown hypothesis: {hypothesis}")
        if receipt.get("oracleId") not in _HYPOTHESIS_ORACLES:
            raise ValueError(f"{hypothesis} ends in privileged execution, which {receipt.get('oracleId')} does not show")
    for step in steps:
        primitive = get_node(store.conn, step["primitiveId"]) if step.get("primitiveId") else None
        if step.get("primitiveId") and (primitive is None or primitive["kind"] not in {"primitive", "lead"}):
            raise ValueError(f"unknown primitive: {step['primitiveId']}")
        if primitive and primitive["payload"].get("specId") not in {None, "", step["specId"]}:
            raise ValueError(f"{primitive['id']} is a bug in {primitive['payload']['specId']}, not in {step['specId']}")
    if chain_id:
        planned = (get_node(store.conn, chain_id) or {}).get("payload", {}).get("steps") or []
        if [s.get("primitiveId") for s in planned] != [s.get("primitiveId") for s in steps]:
            raise ValueError(f"the steps are not the links of {chain_id}: remove chainId to record a different chain")
    summary = receipt["differentialMatrix"]["chain"]
    by_id = {link["stepId"]: link for link in summary["steps"]}
    merged = []
    for step in steps:
        link = by_id[step["stepId"]]
        merged.append({**step, "witnessSha256": link["witnessSha256"], "evidence": link["evidence"]})
    status = str(receipt["status"])
    last = merged[-1]
    verdict = store.record_receipt(receipt, file_path=str(last.get("filePath") or ""), start_line=last.get("startLine"))
    node = save_chain(
        store,
        terminal_oracle=str(receipt["oracleId"]),
        steps=merged,
        chain_id=chain_id,
        status=status,
        verdictId=verdict["id"],
        derivationSha256=receipt["derivationSha256"],
        reason=receipt.get("reason"),
    )
    run_id = store_node_id(verdict["id"])
    store.link(node["id"], run_id, "depends_on")
    link_dependencies(store, run_id, [step["primitiveId"] for step in merged if step.get("primitiveId")])
    if status == "confirmed":
        if hypothesis:
            store.link(node["id"], hypothesis, "confirms")
        states = lifecycle_index(store)
        for item in (verdict["id"], node["id"]):
            # A fresh run of the whole chain is new evidence. It does not undo a refutation or withdrawal.
            if states.get(item) == "STALE":
                transition_lifecycle(store, item, "DYNAMIC_EXISTS", actor="verifier", reason="the whole chain was verified again")
    return {"chain": node, "verdict": verdict}


def standing_chains(store: CampaignStore) -> list[dict[str, Any]]:
    """Chains whose links were not refuted, withdrawn or made stale."""
    states = lifecycle_index(store)
    return [node for node in list_nodes(store.conn, kind="chain") if states.get(node["id"]) not in INVALIDATING_STATES]


def confirmed_hypotheses(store: CampaignStore) -> set[str]:
    """Hypotheses settled by a chain that still stands."""
    valid = standing_verdicts(store)
    chains = [c for c in standing_chains(store) if c["payload"].get("verdictId") in valid]
    return {edge["dstId"] for c in chains for edge in list_edges(store.conn, src_id=c["id"], relation="confirms")}


def undecided_chains(store: CampaignStore) -> list[str]:
    """Chains of proven links that are neither confirmed nor dismissed. A failed attempt decides nothing."""
    valid = standing_verdicts(store)
    proven = {n["id"] for n in list_nodes(store.conn, kind="primitive") if n["payload"].get("verdictId") in valid}
    return [
        chain["id"]
        for chain in standing_chains(store)
        if chain["payload"]["status"] not in {"confirmed", "dismissed"}
        and all(s.get("primitiveId") in proven for s in chain["payload"]["steps"])
    ]


def dismiss_chain(store: CampaignStore, chain_id: str, *, actor: str, reason: str) -> dict[str, Any]:
    chain = get_node(store.conn, chain_id)
    if chain is None or chain["kind"] != "chain":
        raise ValueError(f"unknown chain: {chain_id}")
    if chain["payload"]["status"] == "confirmed":
        raise ValueError(f"{chain_id} is confirmed: use `retract` to withdraw its verdict")
    if not actor.strip() or not reason.strip():
        raise ValueError("dismissing a chain needs an actor and a reason")
    payload = {**chain["payload"], "status": "dismissed", "dismissedBy": actor.strip(), "reason": reason.strip()}
    return store.upsert_node(chain_id, "chain", fingerprint=chain["fingerprint"], payload=payload)
