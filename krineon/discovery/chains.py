"""Chain planner: which recorded bugs could feed each other, and what is missing (`krineon chain plan`).

The planner matches what one primitive produces with what another requires, any number of hops
deep. Its output is a list of ideas. ``krineon chain verify`` decides whether one works.
"""

from __future__ import annotations

import base64
import itertools
import json
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from krineon.kernel.spec import CapabilityId, OracleId
from krineon.store import CampaignStore, list_nodes
from krineon.store.chains import ORACLE_PRODUCES, Capability, record_primitive, save_chain
from krineon.store.coverage import standing_verdicts
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index

DEFAULT_GOALS = ("code-exec", "data-read", "state-write", "file-write", "script-exec")
_SEARCH_BUDGET = 20_000  # per chain length
_TOKEN_CLASSES = frozenset({"secret", "session", "memory-leak", "data-read", "file-read"})


def _observed(node: dict[str, Any]) -> dict[str, Any] | None:
    """Read a `compose` observation as a primitive. It is a pattern match, not a tested bug."""
    data = node["payload"]
    file_path, category = str(data.get("filePath") or "")[-190:], data.get("category")
    requires, produces = [f"input:{file_path}"], []
    if category == "ingress":
        requires = ["session"] if data.get("authObserved") else []
        produces = [f"input:{file_path}"]
    elif category == "subprocess_argv":
        if data.get("shell") or data.get("optionSensitivePositions") or data.get("flagValuePositions"):
            produces = ["code-exec"] if data.get("shell") else []
            if {"restart-or-reload-service", "trigger-systemd-lifecycle", "reload-service"} & set(data.get("toolCapabilities") or []):
                produces.append("service-restart")
    elif category == "file_writer":
        target = str(data.get("targetExpr") or "").strip("\"' ")
        produces = [f"file-write:{target}" if target.startswith("/") else "file-write"]
    elif category == "lifecycle_trigger":
        produces = ["service-restart"]
    elif category == "service_authority" and data.get("privileged") and data.get("consumedPaths"):
        # One entry per consumed path: any of them is enough.
        return {
            "id": node["id"],
            "alternatives": [["service-restart", f"file-write:{path[:190]}"] for path in data["consumedPaths"][:5]],
            "produces": ["code-exec"],
            "evidence": "observed",
            "payload": data,
        }
    if not produces:
        return None
    return {"id": node["id"], "alternatives": [requires], "produces": produces, "evidence": "observed", "payload": data}


def _primitive(node: dict[str, Any], evidence: str) -> dict[str, Any]:
    payload = node["payload"]
    requires = payload.get("requires") or []
    return {"id": node["id"], "alternatives": [requires], "produces": payload["produces"], "evidence": evidence, "payload": payload}


def load_primitives(store: CampaignStore, *, observations: bool = False) -> list[dict[str, Any]]:
    """Everything a chain may be built from: standing verdicts, typed leads and, on request, observations."""
    states, valid = lifecycle_index(store), standing_verdicts(store)
    described = {node["payload"].get("verdictId") for node in list_nodes(store.conn, kind="primitive")}
    for verdict_id, receipt in valid.items():
        chain = (receipt.get("differentialMatrix") or {}).get("chain")
        if verdict_id not in described and not chain and receipt.get("oracleId") in ORACLE_PRODUCES:
            record_primitive(store, verdict_id)
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="primitive"):
        payload = node["payload"]
        if states.get(node["id"]) not in INVALIDATING_STATES and payload.get("verdictId") in valid:
            out.append(_primitive(node, "confirmed"))
    for node in list_nodes(store.conn, kind="lead"):
        payload = node["payload"]
        if payload.get("produces") and states.get(node["id"]) not in INVALIDATING_STATES:
            out.append(_primitive(node, "lead"))
    if observations:
        out += [item for node in list_nodes(store.conn, kind="observation") if (item := _observed(node))]
    return out


Plan = tuple[tuple[str, ...], frozenset[str]]  # primitive ids in order, capabilities nobody produces


class _Search:
    """Backward search from a goal. The budget bounds the work, since the number of orders explodes."""

    def __init__(self, primitives: dict[str, dict[str, Any]], assumed: list[Capability]) -> None:
        self.primitives = primitives
        self.assumed = assumed
        self.produced = {i: [Capability.parse(c) for c in p["produces"]] for i, p in primitives.items()}
        self.known: dict[Capability, list[str]] = {}
        self.max_hops = self.budget = 0
        self.truncated = False

    def spend(self) -> bool:
        self.budget -= 1
        self.truncated |= self.budget < 0
        return self.budget >= 0

    def providers(self, need: Capability) -> list[str]:
        if need not in self.known:
            self.known[need] = [i for i, caps in self.produced.items() if any(c.satisfies(need) for c in caps)]
        return self.known[need]

    def plans(self, target: str, waiting: tuple[str, ...] = ()) -> Iterator[Plan]:
        """Orders in which every step comes after the steps it needs, with at most one gap."""
        for requires in self.primitives[target]["alternatives"]:
            options: list[Plan] = [((), frozenset())]
            for text in requires:
                need = Capability.parse(text)
                if any(have.satisfies(need) for have in self.assumed):
                    continue
                usable = [i for i in self.providers(need) if i != target and i not in waiting]
                choices: list[Plan] = [] if usable else [((), frozenset({text}))]
                for provider in usable:
                    if len(waiting) + 2 <= self.max_hops and self.spend():
                        choices += self.plans(provider, (*waiting, target))
                grown: dict[Plan, None] = {}
                for (order, missing), (more, lacking) in itertools.product(options, choices):
                    if not self.spend():
                        break
                    joined = tuple(dict.fromkeys(order + more))
                    if target not in joined and len(joined) < self.max_hops and len(missing | lacking) <= 1:
                        grown[joined, missing | lacking] = None
                options = list(grown)
            for order, missing in options:
                yield (*order, target), missing


def _template(steps: list[dict[str, Any]], terminal: str) -> dict[str, Any]:
    """A document for ``chain verify``. ``todo`` names what the planner cannot know."""
    out, todo = [], []
    for index, step in enumerate(steps):
        payload = step["payload"]
        item: dict[str, Any] = {"stepId": f"s{index + 1}", "specId": payload.get("specId") or "", "captures": {}}
        if payload.get("witnessSha256"):
            item["witness"] = {"blob": payload["witnessSha256"]}
        else:
            todo.append(f"s{index + 1}: write a witness for {step['id']}")
        if step["evidence"] != "observed":
            item["primitiveId"] = step["id"]
        if not item["specId"]:
            todo.append(f"s{index + 1}: register a target for {step['id']}")
        for need in {text for option in step["alternatives"] for text in option}:
            for earlier, provider in enumerate(steps[:index]):
                if any(Capability.parse(c).satisfies(Capability.parse(need)) for c in provider["produces"]):
                    if Capability.parse(need).name in _TOKEN_CLASSES:
                        todo.append(f"s{earlier + 1}: capture {need}, then use {{s{earlier + 1}.NAME}} in the witness of s{index + 1}")
                    else:
                        todo.append(f"s{index + 1}: check that its witness uses the {need} from s{earlier + 1}")
        out.append(item)
    if not terminal:
        todo.append("choose the terminalOracle that shows the final effect")
    return {"terminalOracle": terminal, "sharedTopology": "workspace", "steps": out, "todo": sorted(todo)}


def plan_chains(
    store: CampaignStore,
    *,
    goals: Iterable[str] = (),
    assume: Iterable[str] = (),
    observations: bool = False,
    max_hops: int = 6,
    max_chains: int = 25,
) -> dict[str, Any]:
    """Match produced with required capabilities. Saves chains of recorded bugs as candidates."""
    if not 2 <= max_hops <= 8:
        raise ValueError("max hops must be between 2 and 8")
    wanted = [Capability.parse(goal) for goal in goals or DEFAULT_GOALS]
    primitives = {item["id"]: item for item in load_primitives(store, observations=observations)}
    search = _Search(primitives, [Capability.parse(text) for text in assume])
    ends = [i for i, caps in search.produced.items() if any(c.satisfies(goal) for c in caps for goal in wanted)]
    found: dict[tuple[str, ...], frozenset[str]] = {}
    for search.max_hops in range(2, max_hops + 1):  # short chains first, so a full budget still finds them
        search.budget = _SEARCH_BUDGET
        for end in ends:
            for order, missing in search.plans(end):
                found[order] = min(found.get(order, missing), missing, key=len)
    rank = {"confirmed": 0, "lead": 1, "observed": 2}
    ordered = sorted(found, key=lambda order: (sum(rank[primitives[i]["evidence"]] for i in order), len(order), order))
    chains, gaps = [], {}
    for order in ordered:
        steps = [primitives[i] for i in order]
        for need in found[order]:
            gaps.setdefault(need, {"missing": need, "unlocks": []})["unlocks"].append(list(order))
        if found[order] or len(order) < 2 or len(chains) >= max_chains:
            continue
        oracle = str(steps[-1]["payload"].get("oracleId") or "")
        terminal = oracle if oracle in {o.value for o in OracleId} else ""
        chain: dict[str, Any] = {
            "steps": [{"id": s["id"], "evidence": s["evidence"], "requires": s["alternatives"], "produces": s["produces"]} for s in steps],
            "template": _template(steps, terminal),
        }
        if all(s["evidence"] != "observed" for s in steps):
            links = [
                {
                    "stepId": f"s{n + 1}",
                    "primitiveId": s["id"],
                    **{key: s["payload"].get(key) for key in ("specId", "witnessSha256", "filePath", "startLine")},
                }
                for n, s in enumerate(steps)
            ]
            chain["chainId"] = chain["template"]["chainId"] = save_chain(store, terminal_oracle=terminal, steps=links)["id"]
        chains.append(chain)
    return {
        "stage": "chain-plan",
        "primitives": len(primitives),
        "goals": [str(goal) for goal in wanted],
        "chains": chains,
        "gaps": sorted(gaps.values(), key=lambda gap: -len(gap["unlocks"]))[:max_chains],
        "searchTruncated": search.truncated,
        "postconditions": [item.value for item in CapabilityId],
        "note": "These are ideas. Only `krineon chain verify` confirms a chain.",
    }


def _content(value: Any, base: Path, read_blob: Callable[[str], bytes], label: str) -> str:
    """Encode text, JSON, or a reference to a file, a stored blob or base64."""
    if isinstance(value, dict) and len(value) == 1 and next(iter(value)) in {"file", "blob", "base64"}:
        kind, ref = next(iter(value.items()))
        if kind == "base64":
            return str(ref)
        raw = (base / str(ref)).read_bytes() if kind == "file" else read_blob(str(ref))
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    elif isinstance(value, (dict, list)):
        raw = json.dumps(value).encode("utf-8")
    else:
        raise ValueError(f"{label} must be text, JSON, or one of {{file}}, {{blob}}, {{base64}}")
    return base64.b64encode(raw).decode("ascii")


def load_chain_file(path: Path, read_blob: Callable[[str], bytes]) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    """Return the Verifier's document, the step descriptions for the store, and the planned chain."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        raise ValueError(f"{path} must be a JSON object with steps")
    document = {key: data[key] for key in ("terminalOracle", "sharedTopology", "repetitions") if key in data}
    for group, fields in (("steps", ("witness", "control", "patch")), ("services", ("patch",))):
        document[group] = []
        for item in data.get(group) or []:
            known = {k: item[k] for k in ("stepId", "serviceId", "specId", "expectedSpecSha256", "captures", "postcondition") if k in item}
            for name in fields:
                if item.get(name) is not None:
                    key = "patchDiffBase64" if name == "patch" else f"{name}Base64"
                    known[key] = _content(item[name], path.parent, read_blob, f"{name} of {item.get('stepId') or item.get('serviceId')}")
            document[group].append(known)
    steps = [{k: item.get(k) for k in ("stepId", "specId", "primitiveId", "filePath", "startLine")} for item in data["steps"]]
    return document, steps, str(data.get("chainId") or "")
