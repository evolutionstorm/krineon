"""Flow exploration: which rules of a multi-step HTTP flow does the server really enforce?

``explore_flow`` replays one normal use of a server with steps dropped, swapped, repeated, sent by
another user and sent together, and then lets a second visitor use the same running server:

  - a step that is refused after N uses is sent more than N times at once (a limit that a race beats)
  - two different steps are sent at once. Their joint result must be the result of one order or the
    other, whatever the server does: anything else means that they interfered
  - the second visitor must not receive what only the first one sent

Every finding is a lead, never a verdict. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import secrets
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from krineon.discovery.semantic import _record_lead
from krineon.kernel import ExecutionRequest, KernelError, ProofKernel, TargetKind
from krineon.kernel.captures import capture_from_replies, plan_captures, plan_tokens
from krineon.kernel.drivers.http_lab import HttpReply, build_request, exchange, send_group
from krineon.kernel.drivers.server import running_server
from krineon.store import CampaignStore

_WORKERS = 4
_VARIABLE_RE = re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b|\b[0-9a-fA-F]{8,}\b|\d+")
_LIMIT_PROBE = 24  # requests in sequence before a step counts as unlimited
_EXTRA_RACERS = 8  # requests beyond the limit in a race
_PAIR_RACES = 5
_MIN_MARKER = 6  # a shorter value turns up by chance

Order = tuple[Any, ...]  # step numbers; a nested tuple is sent at the same moment


@dataclass(frozen=True)
class _Reply:
    """What two answers are compared by. Numbers are kept apart: an ID may differ, a balance may matter."""

    status: int
    digest: str
    values: dict[str, str]
    text: str = field(default="", repr=False)  # headers and body, to look for another visitor's data

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def like(self, other: _Reply) -> bool:
        return (self.status, self.digest) == (other.status, other.digest)

    def changes(self, other: _Reply, volatile: set[str]) -> list[str]:
        common = sorted(k for k in self.values.keys() & other.values.keys() if k not in volatile)
        return [f"{key}: {self.values[key]} -> {other.values[key]}" for key in common if self.values[key] != other.values[key]]


def _leaves(value: Any, path: str = "") -> dict[str, str]:
    if isinstance(value, dict):
        return {k: v for key, item in value.items() for k, v in _leaves(item, f"{path}/{key}").items()}
    if isinstance(value, list):
        return {k: v for index, item in enumerate(value) for k, v in _leaves(item, f"{path}/{index}").items()}
    text = json.dumps(value) if not isinstance(value, str) else value
    return {path or "/": text[:80]} if _VARIABLE_RE.search(text) else {}


def _signature(reply: HttpReply) -> _Reply:
    text = _VARIABLE_RE.sub("0", reply.body)
    try:
        values = _leaves(json.loads(reply.body))
    except ValueError:
        values = {f"number {i + 1}": v for i, v in enumerate(_VARIABLE_RE.findall(reply.body)[:200])}
    seen = "\n".join([*(f"{name}: {value}" for name, value in reply.headers), reply.body])
    return _Reply(reply.status, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16], values, seen)


def _flat(order: Order) -> list[int]:
    return [i for item in order for i in (item if isinstance(item, tuple) else (item,))]


def _differences(a: list[_Reply], b: list[_Reply], volatile: set[tuple[int, str]]) -> list[str]:
    """How two answers to the same requests differ, ignoring values that differ between equal runs."""
    out: list[str] = []
    for position, (one, two) in enumerate(zip(a, b)):
        if one.status != two.status:
            out.append(f"HTTP {one.status} -> {two.status}")
        out += one.changes(two, {key for at, key in volatile if at == position})
        if not out and not one.like(two):
            out.append("a different answer")
    return out


@dataclass
class _Visit:
    """The replies of one visitor, and the values that belong to them."""

    replies: list[_Reply]
    captured: set[str]
    phase: str


def explore_flow(
    store: CampaignStore, kernel: ProofKernel, spec_id: str, flow: dict[str, Any], *, max_variants: int = 96
) -> dict[str, Any]:
    """Learn which steps of an HTTP flow are enforced by replaying altered flows on fresh servers.

    ``flow`` is ``{"steps": [{"name", "method", "path", "json" | "body", "as", "capture": {"token": rule}}], "rivals": [...]}``
    with the capture rules of ``krineon/kernel/captures.py``, so a flow can become a witness unchanged.
    The last step is the goal. Captured values are available to later steps as ``{token}``. Steps with
    ``"as": "bob"`` have their own cookies and captures, and every step is then also sent by the other users.
    ``rivals`` are requests outside the normal use, such as a cancellation, that are sent together with its steps.
    ``{phase}`` is a fresh random name for every visitor. With it and a later GET step that captures a number,
    a step that races comes with a ``limitCheck`` witness for ``web-limit-bypass``.
    """
    spec = kernel.registry.get(spec_id)
    if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind != "http-server":
        raise KernelError("flow exploration needs a git-build target with http-server ingress")
    listed, rivals = flow.get("steps"), flow.get("rivals") or []
    if not isinstance(listed, list) or not 2 <= len(listed) <= 10 or any(not isinstance(s, dict) for s in listed):
        raise KernelError("flow.steps must list 2 to 10 requests, ending with the goal")
    if not isinstance(rivals, list) or len(rivals) > 6 or any(not isinstance(s, dict) for s in rivals):
        raise KernelError("flow.rivals must list at most 6 requests")
    steps: list[dict[str, Any]] = [*listed, *rivals]
    if any("parallel" in s for s in steps):
        raise KernelError("flow steps are single requests: explore-flow overlaps them itself")
    names = [str(s.get("name") or (f"step{i}" if i < len(listed) else f"rival{i - len(listed)}")) for i, s in enumerate(steps)]
    actors = [str(s.get("as") or "") for s in steps]
    rules = [plan_captures(s) for s in steps]
    full = tuple(range(len(listed)))
    goal = len(listed) - 1
    health = str((spec.metadata.get("http") or {}).get("readyPath") or "/")
    is_write = [str(s.get("method") or "GET").upper() not in {"GET", "HEAD"} for s in steps]
    writes = {i for i in full if is_write[i]}
    replayed: list[Order] = []

    with tempfile.TemporaryDirectory(prefix="krineon-flow-") as tmp, ThreadPoolExecutor(_WORKERS) as pool:
        src, out = Path(tmp) / "src", Path(tmp) / "out"
        kernel._materialize_source(spec, src)
        binary = kernel._run_build(spec, src, out)

        def _visits(orders: list[Order], swap: tuple[int, str] | None = None) -> list[_Visit]:
            """Let one visitor after another send ``orders`` to one server. ``swap`` sends a step as another user."""
            replayed.extend(orders)
            nonce = hashlib.sha256(repr((orders, swap)).encode()).hexdigest()[:32]
            request = ExecutionRequest(spec, src, binary, b"{}", nonce)
            with running_server(request) as server:

                def _send(step: dict[str, Any], tokens: dict[str, str], cookies: dict[str, str]) -> HttpReply:
                    extra = {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())} if cookies else {}
                    method, _, raw = build_request(step, tokens, host="127.0.0.1", extra_headers=extra)
                    return exchange(server.connect, raw, method=method, timeout=5)

                deadline = time.monotonic() + 30
                while not _send({"path": health}, {}, {}).status:
                    if not server.alive() or time.monotonic() > deadline:
                        raise KernelError(f"server did not start: {server.log().decode('utf-8', 'replace')[-300:]}")
                    time.sleep(0.05)

                def _visit(order: Order) -> _Visit:
                    phase = secrets.token_hex(6)
                    shared: dict[str, str] = {"{phase}": phase}
                    own: dict[str, dict[str, str]] = defaultdict(dict)
                    cookies: dict[str, dict[str, str]] = defaultdict(dict)
                    seen: list[_Reply] = []
                    for item in order:
                        group = item if isinstance(item, tuple) else (item,)
                        who = [swap[1] if swap and swap[0] == i else actors[i] for i in group]
                        ready = [
                            {"step": steps[i], "tokens": {**shared, **own[actor]}, "cookies": dict(cookies[actor])}
                            for i, actor in zip(group, who)
                        ]
                        replies = send_group(ready, lambda one: _send(one["step"], one["tokens"], one["cookies"]))
                        for i, actor, reply in zip(group, who, replies):
                            seen.append(_signature(reply))
                            for name, value in reply.headers:
                                if name.lower() == "set-cookie" and "=" in value:
                                    key, _, rest = value.partition("=")
                                    cookies[actor][key.strip()] = rest.split(";", 1)[0]
                            captured = plan_tokens(capture_from_replies(rules[i], [reply]))
                            shared.update(captured)
                            own[actor].update(captured)
                    return _Visit(seen, {v for k, v in shared.items() if k != "{phase}"}, phase)

                return [_visit(order) for order in orders]

        def _play(order: Order, swap: tuple[int, str] | None = None) -> list[_Reply]:
            return _visits([order], swap)[0].replies

        happy, again = pool.map(_play, (full, full))
        if not all(a.like(b) for a, b in zip(happy, again)):
            raise KernelError("the unmodified flow gives different answers on two fresh servers")
        if not happy[goal].ok:
            raise KernelError(f"the unmodified flow does not reach its goal (HTTP {happy[goal].status})")
        volatile = [{k for k, v in a.values.items() if b.values.get(k) != v} for a, b in zip(happy, again)]

        before = full[:-1]
        subsets = [c + (goal,) for size in range(len(before) - 1, -1, -1) for c in itertools.combinations(before, size)]
        swaps = [full[:i] + (full[i + 1], full[i]) + full[i + 2 :] for i in range(goal - 1)]
        repeats = [full[: i + 1] + (i,) + full[i + 1 :] for i in range(len(full))]
        users = [actors[i] for i in full]
        first = {actor: users.index(actor) for actor in dict.fromkeys(users)}
        # Another user may only stand in once they have logged in, and nobody's own login is tried as someone else.
        others = [(i, other) for i in full for other in first if other != actors[i] and first[other] < i and i != first[actors[i]]]
        # The larger half of the budget stays with the flow itself, however many users there are.
        others, skipped_others = others[: max_variants // 3], max(0, len(others) - max_variants // 3)
        plans = [*repeats, *swaps, *subsets]
        skipped = max(0, len(plans) - max_variants) + skipped_others
        plans = plans[:max_variants]
        results = dict(zip(plans, pool.map(_play, plans)))
        as_other = dict(zip(others, pool.map(lambda item: _play(full, item), others)))

        def _repeats(i: int) -> bool:
            order = repeats[i]
            return order not in results or results[order][i + 1].like(results[order][i])

        # A step that is refused after N uses in sequence may be accepted more often at the same moment.
        limits: dict[int, int] = {}
        accepted: dict[int, int] = {}
        usable = [i for i in sorted(writes) if happy[i].ok]
        for i, replies in zip(usable, pool.map(lambda i: _play((*full[:i], *[i] * (_LIMIT_PROBE + 1))), usable)):
            uses = next((n for n, reply in enumerate(replies[i:]) if not reply.like(happy[i])), _LIMIT_PROBE + 1)
            if 0 < uses <= _LIMIT_PROBE:
                limits[i] = uses
        for i, limit in limits.items():  # one at a time: a race needs an otherwise quiet machine
            for _ in range(3):
                group = _play((*full[:i], (i,) * min(32, limit + _EXTRA_RACERS)))[i:]
                accepted[i] = max(accepted.get(i, 0), sum(reply.like(happy[i]) for reply in group))
                if accepted[i] > limit:
                    break

        # Steps that overlap must leave the state that some order of them leaves.
        def _interference(prefix: Order, group: tuple[int, ...], rest: Order) -> tuple[Order, list[str]] | None:
            """The overlapped plan and what is wrong with its result, or None when an order explains it."""
            orders = [(*prefix, *order, *rest) for order in dict.fromkeys(itertools.permutations(group) if len(group) == 2 else [group])]
            overlap = (*prefix, group, *rest)
            start, end = len(_flat(prefix)), len(_flat(prefix)) + len(group)

            def _serial() -> list[tuple[dict[int, bool], list[_Reply]]]:
                played = list(pool.map(_play, orders))
                return [({i: r.ok for i, r in zip(_flat(order)[start:end], p[start:end])}, p[end:]) for order, p in zip(orders, played)]

            runs = [_serial(), _serial()]
            for _ in range(_PAIR_RACES):
                replies = _play(overlap)
                raced, after = replies[start:end], replies[end:]
                took = {i: r.ok for i, r in zip(group, raced)}
                if any(not r.status for r in replies):
                    continue  # a lost connection says nothing
                if any(not took[i] and all(oks[i] for oks, _ in runs[0]) for i in group):
                    continue  # the server noticed the overlap and refused: that is what it should do
                if any(oks == took and not _differences(state, after, set()) for run in runs for oks, state in run):
                    continue
                runs.append(_serial())  # much later than the first: clocks and counters have moved on
                unstable = {
                    (at, key)
                    for column in zip(*runs)
                    for (_, one), (_, two) in itertools.combinations(column, 2)
                    for at, (a, b) in enumerate(zip(one, two))
                    for key in a.values.keys() | b.values.keys()
                    if a.values.get(key) != b.values.get(key)
                }
                steady = all(a.like(b) for column in zip(*runs) for (_, one), (_, two) in itertools.combinations(column, 2) for a, b in zip(one, two))
                wrong = [("accepted together", state) if oks != took else ("", state) for oks, state in runs[0]]
                found = [_differences(state, after, unstable) or ([note] if note else []) for note, state in wrong]
                if steady and all(found):
                    return overlap, min(found, key=len)
            return None

        reads = [i for i in full if not is_write[i]]
        interfering: list[tuple[tuple[int, ...], Order, list[str]]] = []
        extra = range(len(listed), len(steps))
        active = [i for i in full if (i in writes or i == goal) and not steps[i].get("optional")]
        pairs = [(i, rival, full[:i]) for rival in extra for i in active]
        pairs += [(i, j, (*full[:i], *full[i + 1 : j])) for i, j in itertools.combinations([i for i in active if i in writes], 2)]
        # Many copies of one step, where no limit stops them: a counter that loses updates shows it.
        copies = [i for i in active if i in writes and i not in limits and happy[i].ok]
        wanted = max(1, max_variants // 12)
        skipped += max(0, len(pairs) + len(copies) - wanted)
        checks = [((i, j), prefix, max(k for k in (i, j) if k <= goal)) for i, j, prefix in pairs] + [((i,) * _EXTRA_RACERS, full[:i], i) for i in copies]
        for group, prefix, last in checks[:wanted]:
            rest = full[last + 1 :] or tuple(k for k in reads if k not in group)
            if rest and (hit := _interference(prefix, group, rest)):
                interfering.append((group, *hit))

        # A second visitor on the same running server must not receive what only the first one sent.
        sends_phase = [i for i in full if "{phase}" in json.dumps({k: v for k, v in steps[i].items() if k != "capture"})]
        separate = bool(sends_phase) and set(first.values()) <= set(sends_phase)
        leaks: list[tuple[int, str, str]] = []
        leak_check = "a stranger and a second visitor" if separate else "a stranger only: use {phase} in each user's first step"
        if not sends_phase:
            leak_check = "not possible: no step sends {phase}, so nothing marks a visitor's data"
        else:
            stranger = len(steps)  # the same reads again, sent without a login
            captured = {f"{{{rule.name}}}" for group in rules for rule in group}
            open_reads = [i for i in reads if not any(token in json.dumps(steps[i]) for token in captured)]
            for i in open_reads:
                hidden = {k: v for k, v in steps[i].items() if k not in {"as", "capture"}}
                hidden["headers"] = {k: v for k, v in (steps[i].get("headers") or {}).items() if k.lower() not in {"cookie", "authorization"}}
                steps.append(hidden)
                actors.append("\0stranger")
                rules.append(())
            strangers = tuple(range(stranger, stranger + len(open_reads)))
            tests: list[tuple[str, Order, list[int]]] = [("a visitor without a login", strangers, open_reads)] if strangers else []
            if separate:
                tests.append(("the next visitor", full, list(full)))
            for (who, order, numbers), (one, two) in zip(tests, pool.map(lambda test: _visits([full, test[1]]), tests)):
                marks = {one.phase} | {v for v in one.captured - two.captured if len(v) >= _MIN_MARKER}
                for i, reply in zip(numbers, two.replies):
                    if mark := next((m for m in sorted(marks) if m in reply.text), None):
                        leaks.append((i, who, mark))

    findings: list[dict[str, Any]] = []

    def _limit_witness(i: int) -> dict[str, Any] | None:
        states = [k for k in full[i + 1 :] if len(rules[k]) == 1 and not is_write[k] and "json" not in steps[k] and "body" not in steps[k]]
        used = [*full[:i], i]
        if not states or "{phase}" not in json.dumps([steps[k] for k in used]):
            return None
        owners: dict[str, set[str]] = defaultdict(set)
        for k in used:
            for rule in rules[k]:
                owners[rule.name].add(actors[k])
        if any(len(who) > 1 for who in owners.values()):
            return None  # two users capture a value under one name, and a witness has one value per name
        sent = [{k: v for k, v in steps[n].items() if k not in {"name", "optional"}} for n in (*used, states[0])]
        requests = max(4, min(32, limits[i] + _EXTRA_RACERS))
        return {"limitCheck": {"setupSteps": sent[:i], "step": sent[i], "stateStep": sent[i + 1], "requests": requests}}

    def _finding(
        rule: str, key: str, summary: str, plan: list[Any], sequence: list[str], priority: int, changes: list[str] | None = None
    ) -> None:
        item: dict[str, Any] = {"ruleId": rule, "summary": summary, "sequence": sequence}
        if changes:
            item["changedValues"] = changes[:10]
            item["summary"] += f", but other values change ({changes[0]})"
            priority -= 10
        payload = {**item, "specId": spec_id, "priority": priority}
        blob = json.dumps({"steps": plan}, sort_keys=True).encode("utf-8")
        findings.append({**item, "nodeId": _record_lead(store, rule, f"{spec_id}:{key}", payload, blob)})

    def _ordered(rule: str, key: str, summary: str, order: tuple[int, ...], priority: int) -> None:
        changes = happy[goal].changes(results[order][-1], volatile[goal])
        _finding(rule, key, summary, [steps[i] for i in order], [names[i] for i in order], priority, changes)

    def _reaches(order: tuple[int, ...]) -> bool:
        return order in results and results[order][-1].like(happy[goal])

    # Steps the goal works without. Only maximal omissions are reported, smaller ones follow from them.
    open_sets = [set(before) - set(order) for order in subsets if _reaches(order)]
    maximal = [s for s in open_sets if not any(s < other for other in open_sets)]
    for omitted in maximal:
        if any(steps[i].get("optional") for i in omitted) and all(steps[i].get("optional") for i in omitted):
            continue
        order = tuple(i for i in before if i not in omitted) + (goal,)
        label = ", ".join(names[i] for i in sorted(omitted))
        summary = f"{names[goal]} succeeds without: {label}"
        _ordered("step-not-enforced", f"omit:{label}", summary, order, 85 if omitted & writes else 50)
    for i, order in enumerate(swaps):
        if _reaches(order) and i not in set().union(*open_sets, set()) and i + 1 not in set().union(*open_sets, set()):
            summary = f"{names[goal]} succeeds with {names[i + 1]} before {names[i]}"
            _ordered("order-not-enforced", f"swap:{names[i]}", summary, order, 60)
    for i, order in enumerate(repeats):
        if i in writes and order in results and _repeats(i) and not steps[i].get("optional"):
            _ordered("step-repeatable", f"repeat:{names[i]}", f"{names[i]} succeeds twice in one flow", order, 65)
    for i, count in accepted.items():
        if count > limits[i]:
            once = "only once" if limits[i] == 1 else f"only {limits[i]} times"
            size = min(32, limits[i] + _EXTRA_RACERS)
            summary = f"{names[i]} is accepted {count} times when sent together, but {once} in sequence"
            plan = [*steps[:i], {"parallel": [steps[i]] * size}]
            _finding("step-races", f"race:{names[i]}", summary, plan, [*names[:i], f"{names[i]} x{size} together"], 85)
            witness = _limit_witness(i)
            if witness is not None:
                findings[-1].update(oracleId="web-limit-bypass", witness=witness)
    for group, overlap, wrong in interfering:
        what = f"{len(group)} times {names[group[0]]}" if len(set(group)) == 1 else " and ".join(names[i] for i in group)
        summary = f"{what} at the same moment give a result that no order of them gives ({wrong[0]})"
        plan = [{"parallel": [steps[i] for i in item]} if isinstance(item, tuple) else steps[item] for item in overlap]
        sequence = [" + ".join(names[i] for i in item) if isinstance(item, tuple) else names[item] for item in overlap]
        _finding("steps-interfere", f"overlap:{what}", summary, plan, sequence, 80)
        findings[-1]["differences"] = wrong[:10]
    for i, who, mark in leaks:
        summary = f"{who} receives data of the visitor before them from {names[i]}"
        sequence = [*names[: len(listed)], f"{names[i]} by {who}"]
        _finding("visitor-data-leak", f"leak:{names[i]}:{who}", summary, [*steps[: len(listed)], steps[i]], sequence, 85)
        findings[-1]["leakedValue"] = mark
    for (i, other), replies in as_other.items():
        if replies[i].like(happy[i]) and happy[i].ok and not steps[i].get("optional"):
            summary = f"{other or 'an anonymous user'} can do {names[i]}, a step of {actors[i] or 'an anonymous user'}"
            sequence = [f"{names[k]} as {other if k == i else actors[k]}" for k in full]
            plan = [{**step, "as": other} if k == i else step for k, step in enumerate(steps[: len(listed)])]
            _finding(
                "actor-not-enforced", f"actor:{names[i]}:{other}", summary, plan, sequence, 85 if i in writes else 75,
                happy[i].changes(replies[i], volatile[i]),
            )
    return {
        "stage": "explore-flow",
        "specId": spec_id,
        "flowsReplayed": len(replayed),
        "flowsSkipped": skipped,
        "enforcedSteps": [names[i] for i in before if not any(i in s for s in open_sets)],
        "limits": {names[i]: limit for i, limit in limits.items()},
        "raced": {names[i]: count for i, count in accepted.items()},
        "overlapsChecked": min(wanted, len(checks)),
        "leakCheck": leak_check,
        "findings": findings,
    }
