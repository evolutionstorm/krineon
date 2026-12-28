"""Semantic discovery: find behavior that is inconsistent rather than behavior that crashes.

  - ``mine_invariants``: "bugs as deviant behavior". Learns rules most of a code base
    follows (guard ``A`` runs before ``B``; the result of ``C`` is checked) and reports
    the few functions that break them.
  - ``run_differential``: feeds the same inputs to two or more targets that should agree
    and keeps every input that shows a new kind of disagreement.
  - ``explore_flow``: replays a multi-step HTTP flow with steps dropped, swapped, repeated, sent
    together or sent by another user, and learns which steps the server really enforces.

All three produce leads, never verdicts: a deviation is a question for the analyst, and
only the Proof Kernel confirms a finding. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import os
import random
import re
import secrets
import signal
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.discovery.budgeted_hunt import _load_corpus, extract_seed_tokens
from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.source_graph import BRACE_SUFFIXES, Function, source_functions
from krineon.kernel import ExecutionRequest, KernelError, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.captures import capture_from_replies, plan_captures, plan_tokens
from krineon.kernel.drivers.http_lab import HttpReply, build_request, exchange, send_group
from krineon.kernel.drivers.server import running_server
from krineon.store import CampaignStore

_WORKERS = 4


def _record_lead(store: CampaignStore, rule: str, key: str, payload: dict[str, Any], blob: bytes | None = None) -> str:
    digest = hashlib.sha256(f"{rule}:{key}".encode("utf-8")).hexdigest()
    node_id = f"LEAD-{digest[:16]}"
    store.upsert_node(
        node_id,
        "lead",
        fingerprint=digest,
        payload={"stage": "semantic", "ruleId": rule, "oracleId": "semantic-review", **payload},
        blob_sha256=store.put_blob(blob) if blob is not None else None,
    )
    return node_id


# ---------------------------------------------------------------------------
# Invariant mining
# ---------------------------------------------------------------------------

_TEST_RE = re.compile(r"(?:^|/)(?:tests?|specs?|__tests__|benchmarks?|examples?)/|(?:^|/)test_|[._](?:test|spec)\.", re.IGNORECASE)
_GUARD_RE = re.compile(
    r"auth|check|verif|valid|perm|access|allow|lock|escape|saniti|owner|require|csrf|login|admin|bound|role|session",
    re.IGNORECASE,
)


def mine_invariants(
    store: CampaignStore, source_root: Path, *, min_support: int = 4, min_confidence: float = 0.75, max_leads: int = 50
) -> dict[str, Any]:
    """Learn majority rules from a code base and record every deviation as a lead."""
    root = source_root.expanduser().resolve()
    functions: list[Function] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if not path.is_file() or path.is_symlink() or is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        if _TEST_RE.search(rel.as_posix()):
            continue
        if path.suffix == ".py" or path.suffix.lower() in BRACE_SUFFIXES:
            functions += source_functions(rel.as_posix(), path.read_text(encoding="utf-8", errors="replace"))

    callers: dict[str, list[tuple[Function, frozenset[str], int]]] = defaultdict(list)  # callee -> (fn, calls before, line)
    presence: Counter[str] = Counter()
    sites: dict[str, list[tuple[Function, int, bool]]] = defaultdict(list)
    for fn in functions:
        for callee, line, ignored in fn.calls:
            sites[callee].append((fn, line, ignored))
        first = fn.least_guarded()  # a guard on one branch does not cover the others
        for callee, (before, line) in first.items():
            callers[callee].append((fn, before, line))
        presence.update(first.keys())

    leads: list[dict[str, Any]] = []

    def _add(rule: str, statement: str, support: int, total: int, fn: Function, line: int, guard: str) -> None:
        confidence = support / total
        # z-statistic against a 90% rule: many followers and one deviant rank above a 3-of-4 habit
        score = (confidence - 0.5) / math.sqrt(0.25 / total)
        leads.append(
            {
                "ruleId": rule,
                "filePath": fn.file,
                "startLine": line,
                "function": fn.name,
                "rule": guard,
                "summary": f"{statement} in {support} of {total} places, but not in {fn.name}",
                "priority": (80 if _GUARD_RE.search(guard) else 45) + min(15, int(score)),
            }
        )

    for callee, uses in callers.items():
        total = len(uses)
        if total < min_support:
            continue
        for guard, support in Counter(g for _, prior, _ in uses for g in prior).items():
            if support == total or support / total < min_confidence:
                continue
            others = len(functions) - total
            if others and (presence[guard] - support) / others > 0.5 * support / total:
                continue  # called everywhere: not specific to this callee
            for fn, prior, line in uses:
                if guard not in prior and fn.name not in (guard, callee):
                    _add("missing-guard", f"{guard}() runs before {callee}()", support, total, fn, line, guard)
    defined = Counter(fn.name for fn in functions)
    methods = {name for fn in functions for name in fn.methods}
    for callee, uses_at in sites.items():
        if callee in methods and defined[callee] != 1:
            continue  # x.get() and y.get() share a name, not a contract
        total, ignored = len(uses_at), [u for u in uses_at if u[2]]
        if total >= min_support and ignored and (total - len(ignored)) / total >= min_confidence:
            for fn, line, _ in ignored:
                _add("ignored-result", f"the result of {callee}() is used", total - len(ignored), total, fn, line, callee)

    # A function that lacks one guard breaks that rule for everything it calls: keep the strongest instance.
    strongest: dict[tuple[str, ...], dict[str, Any]] = {}
    for lead in sorted(leads, key=lambda item: (item["priority"], item["startLine"], item["summary"])):
        strongest[(lead["ruleId"], lead["filePath"], lead["function"], lead["rule"])] = lead
    leads = sorted(strongest.values(), key=lambda item: (-item["priority"], item["filePath"], item["startLine"]))
    kept = leads[:max_leads]
    for lead in kept:
        key = f"{lead['filePath']}:{lead['function']}:{lead['summary']}"
        lead["nodeId"] = _record_lead(store, lead["ruleId"], key, lead)
    return {
        "stage": "mine-invariants",
        "functionsAnalyzed": len(functions),
        "leadsWritten": len(kept),
        "leadsDropped": len(leads) - len(kept),
        "leads": kept,
    }


# ---------------------------------------------------------------------------
# Differential testing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Outcome:
    status: str  # "accept" | "reject" | "crash" | "timeout"
    output: str


def _observe(binary: Path, spec: TargetSpec, data: bytes, scratch: Path) -> _Outcome:
    argv = [str(binary), *spec.ingress.argv]
    with tempfile.TemporaryDirectory(dir=scratch) as cwd:
        if spec.ingress.kind == "file":
            witness = Path(cwd) / "witness.bin"
            witness.write_bytes(data)
            argv.append(str(witness))
        env = {"PATH": os.defpath, "LANG": "C", "HOME": cwd, "TMPDIR": cwd, "ASAN_OPTIONS": "detect_leaks=0"}
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True
        )
        try:
            out, _ = proc.communicate(data if spec.ingress.kind == "stdin" else b"", timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            return _Outcome("timeout", "")
    status = "accept" if proc.returncode == 0 else "crash" if proc.returncode < 0 else "reject"
    return _Outcome(status, " ".join(out[:65536].decode("utf-8", "replace").split()) if status == "accept" else "")


def _shape(text: str) -> str:
    return re.sub(r"[A-Za-z]+", "a", re.sub(r"\d+", "0", text))[:80]


def _mutate(rng: random.Random, pool: list[bytes], tokens: list[bytes]) -> bytes:
    data = bytearray(rng.choice(pool))
    for _ in range(rng.choice((1, 1, 2, 4))):
        pos = rng.randint(0, len(data))
        action = rng.randrange(6)
        if action == 0 and data:
            data[min(pos, len(data) - 1)] ^= 1 << rng.randrange(8)
        elif action == 1:
            data[pos:pos] = rng.choice(tokens)
        elif action == 2:
            del data[pos : pos + rng.randint(1, 8)]
        elif action == 3:
            data[pos:pos] = data[pos : pos + rng.randint(1, 16)]
        elif action == 4:
            other = rng.choice(pool)
            data[pos:] = other[rng.randint(0, len(other)) :]
        else:
            data[pos:pos] = bytes([rng.choice(b"\0\t\n\r \"'%+,-./0:;=?@[\\]_{}~\x7f\xff")])
    return bytes(data[:65536])


def run_differential(
    store: CampaignStore,
    kernel: ProofKernel,
    spec_ids: list[str],
    *,
    seconds: float = 30.0,
    compare: str = "output",
    seeds: list[bytes] | None = None,
    seed: int = 0,
) -> dict[str, Any]:
    """Search for inputs on which targets that should agree do not.

    The pool grows with every input that produces a new combination of outcomes, so the
    search is guided by differences in behavior and works for any language.
    """
    if len(set(spec_ids)) < 2:
        raise KernelError("differential testing needs at least two different targets")
    if compare not in {"output", "status"}:
        raise KernelError("compare must be output or status")
    specs = [kernel.registry.get(spec_id) for spec_id in dict.fromkeys(spec_ids)]
    if any(s.kind != TargetKind.GIT_BUILD or s.ingress.kind not in {"stdin", "file"} for s in specs):
        raise KernelError("differential testing supports git-build stdin/file targets")
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory(prefix="krineon-diff-") as tmp, ThreadPoolExecutor(_WORKERS) as pool:
        root = Path(tmp)
        binaries: list[Path] = []
        tokens: list[bytes] = [b"0", b"-1", b"00", b"\0", b" ", b"4294967296", b"\r\n"]
        for idx, spec in enumerate(specs):
            kernel._materialize_source(spec, root / f"src{idx}")
            binaries.append(kernel._run_build(spec, root / f"src{idx}", root / f"out{idx}"))
            tokens += extract_seed_tokens(Path(spec.source_uri), max_tokens=64)

        def _outcomes(data: bytes) -> tuple[_Outcome, ...]:
            return tuple(_observe(b, s, data, root) for b, s in zip(binaries, specs))

        def _label(outcomes: tuple[_Outcome, ...]) -> str:
            """Name of the disagreement, or '' when all targets agree."""
            statuses = [o.status for o in outcomes]
            if len(set(statuses)) > 1:
                return "status:" + "/".join(statuses)
            if compare == "output" and len({o.output for o in outcomes}) > 1:
                return "output:" + " | ".join(_shape(o.output) for o in outcomes)
            return ""

        def _minimize(data: bytes, label: str) -> bytes:
            size, budget = max(1, len(data) // 2), 200
            while size and budget > 0:
                pos = 0
                while pos < len(data) and budget > 0:
                    shorter, budget = data[:pos] + data[pos + size :], budget - 1
                    if _label(_outcomes(shorter)) == label:
                        data = shorter
                    else:
                        pos += size
                size //= 2
            return data

        corpus = [s.benign_baseline or b"0" for s in specs] + list(seeds or [])
        for spec in specs:
            corpus += _load_corpus(store, spec.spec_id)[:500]
        queue = list(dict.fromkeys(corpus))
        inputs = list(queue)
        behaviors: set[tuple[tuple[str, str], ...]] = set()
        found: dict[str, bytes] = {}
        executions = 0
        deadline = time.monotonic() + max(1.0, seconds)
        while time.monotonic() < deadline:
            batch = [queue.pop() for _ in range(min(32, len(queue)))] or [_mutate(rng, inputs, tokens) for _ in range(32)]
            for data, outcomes in zip(batch, pool.map(_outcomes, batch)):
                executions += 1
                behavior = tuple((o.status, _shape(o.output)) for o in outcomes)
                if behavior not in behaviors and len(behaviors) < 5000:
                    behaviors.add(behavior)
                    inputs.append(data)
                label = _label(outcomes)
                if label and (label not in found or len(data) < len(found[label])) and len(found) < 200:
                    found[label] = data

        disagreements: list[dict[str, Any]] = []
        for label, data in sorted(found.items(), key=lambda kv: (kv[0].startswith("output"), len(kv[1]), kv[0]))[:20]:
            if any(_label(_outcomes(data)) != label for _ in range(2)):
                continue  # nondeterministic output is not a disagreement
            data = _minimize(data, label)
            shown = {s.spec_id: {"status": o.status, "output": o.output[:200]} for s, o in zip(specs, _outcomes(data))}
            item: dict[str, Any] = {"class": label, "witnessHex": data[:512].hex(), "bytes": len(data), "outcomes": shown}
            payload = {**item, "priority": 70, "summary": f"{' and '.join(shown)} disagree ({label[:120]})"}
            item["nodeId"] = _record_lead(store, "parser-differential", f"{sorted(shown)}:{label}", payload, data)
            disagreements.append(item)
    return {
        "stage": "differential",
        "targets": [s.spec_id for s in specs],
        "executions": executions,
        "behaviors": len(behaviors),
        "disagreements": disagreements,
    }


# ---------------------------------------------------------------------------
# Flow exploration
# ---------------------------------------------------------------------------


_VARIABLE_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b|\d+")
_RACERS = 8


@dataclass(frozen=True)
class _Reply:
    """What two answers are compared by. Numbers are kept apart: an ID may differ, a balance may matter."""

    status: int
    digest: str
    values: dict[str, str]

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
    return _Reply(reply.status, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16], values)


def explore_flow(
    store: CampaignStore, kernel: ProofKernel, spec_id: str, flow: dict[str, Any], *, max_variants: int = 96
) -> dict[str, Any]:
    """Learn which steps of an HTTP flow are enforced by replaying altered flows on fresh servers.

    ``flow`` is ``{"steps": [{"name", "method", "path", "json" | "body", "as", "capture": {"token": rule}}]}``
    with the capture rules of ``krineon/kernel/captures.py``, so a flow can become a witness unchanged.
    The last step is the goal. Captured values are available to later steps as ``{token}``. Steps with
    ``"as": "bob"`` have their own cookies and captures, and every step is then also sent by the other users.
    ``{phase}`` is a fresh random name in every replay. With it and a later GET step that captures a number,
    a step that races comes with a ``limitCheck`` witness for ``web-limit-bypass``.
    """
    spec = kernel.registry.get(spec_id)
    if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind != "http-server":
        raise KernelError("flow exploration needs a git-build target with http-server ingress")
    steps = flow.get("steps")
    if not isinstance(steps, list) or not 2 <= len(steps) <= 10 or any(not isinstance(s, dict) for s in steps):
        raise KernelError("flow.steps must list 2 to 10 requests, ending with the goal")
    names = [str(s.get("name") or f"step{idx}") for idx, s in enumerate(steps)]
    actors = [str(s.get("as") or "") for s in steps]
    rules = [plan_captures(s) for s in steps]
    goal = len(steps) - 1
    health = str((spec.metadata.get("http") or {}).get("readyPath") or "/")

    with tempfile.TemporaryDirectory(prefix="krineon-flow-") as tmp, ThreadPoolExecutor(_WORKERS) as pool:
        src, out = Path(tmp) / "src", Path(tmp) / "out"
        kernel._materialize_source(spec, src)
        binary = kernel._run_build(spec, src, out)

        def _play(order: tuple[int, ...], swap: tuple[int, str] | None = None, together: int = 1) -> list[_Reply]:
            """Send the steps in ``order``: ``swap`` sends one as another user, ``together`` repeats the last one at once."""
            nonce = hashlib.sha256(repr((order, swap)).encode()).hexdigest()[:32]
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
                shared: dict[str, str] = {"{phase}": secrets.token_hex(6)}
                own: dict[str, dict[str, str]] = defaultdict(dict)
                cookies: dict[str, dict[str, str]] = defaultdict(dict)
                seen: list[_Reply] = []
                for position, idx in enumerate(order):
                    actor = swap[1] if swap and swap[0] == idx else actors[idx]
                    tokens = {**shared, **own[actor]}
                    if together > 1 and position == len(order) - 1:
                        group = send_group([steps[idx]] * together, lambda step: _send(step, tokens, cookies[actor]))
                        return seen + [_signature(reply) for reply in group]
                    reply = _send(steps[idx], tokens, cookies[actor])
                    seen.append(_signature(reply))
                    for name, value in reply.headers:
                        if name.lower() == "set-cookie" and "=" in value:
                            key, _, rest = value.partition("=")
                            cookies[actor][key.strip()] = rest.split(";", 1)[0]
                    captured = plan_tokens(capture_from_replies(rules[idx], [reply]))
                    shared.update(captured)
                    own[actor].update(captured)
                return seen

        full = tuple(range(len(steps)))
        happy, again = pool.map(_play, (full, full))
        if not all(a.like(b) for a, b in zip(happy, again)):
            raise KernelError("the unmodified flow gives different answers on two fresh servers")
        if not 200 <= happy[goal].status < 400:
            raise KernelError(f"the unmodified flow does not reach its goal (HTTP {happy[goal].status})")
        volatile = [{k for k, v in a.values.items() if b.values.get(k) != v} for a, b in zip(happy, again)]

        before = full[:-1]
        subsets = [c + (goal,) for size in range(len(before) - 1, -1, -1) for c in itertools.combinations(before, size)]
        swaps = [full[:i] + (full[i + 1], full[i]) + full[i + 2 :] for i in range(goal - 1)]
        repeats = [full[: i + 1] + (i,) + full[i + 1 :] for i in range(len(full))]
        first = {actor: actors.index(actor) for actor in dict.fromkeys(actors)}
        # Another user may only stand in once they have logged in, and nobody's own login is tried as someone else.
        others = [(i, other) for i in full for other in first if other != actors[i] and first[other] < i and i != first[actors[i]]]
        # The larger half of the budget stays with the flow itself, however many users there are.
        others, skipped_others = others[: max_variants // 3], max(0, len(others) - max_variants // 3)
        plans = [*repeats, *swaps, *subsets]
        skipped = max(0, len(plans) - max_variants) + skipped_others
        plans = plans[:max_variants]
        results = dict(zip(plans, pool.map(_play, plans)))
        as_other = dict(zip(others, pool.map(lambda item: _play(full, item), others)))

        writes = {i for i in full if str(steps[i].get("method") or "GET").upper() != "GET"}

        def _repeats(i: int) -> bool:
            order = repeats[i]
            return order not in results or results[order][i + 1].like(results[order][i])

        # A step that is refused the second time in sequence may still be accepted twice at the same moment.
        once = [i for i in sorted(writes) if not _repeats(i) and 200 <= happy[i].status < 400]
        accepted: dict[int, int] = {}
        for i in once:  # one at a time: a race needs an otherwise quiet machine
            for _ in range(3):
                group = _play(full[: i + 1], together=_RACERS)[i:]
                accepted[i] = max(accepted.get(i, 0), sum(reply.like(happy[i]) for reply in group))
                if accepted[i] > 1:
                    break

    findings: list[dict[str, Any]] = []

    def _limit_witness(i: int) -> dict[str, Any] | None:
        state = next((s for s, r in zip(steps[i + 1 :], rules[i + 1 :]) if len(r) == 1 and "json" not in s and "body" not in s), None)
        if state is None or len(set(actors)) > 1 or "{phase}" not in json.dumps(steps[: i + 1]):
            return None
        sent = [{k: v for k, v in s.items() if k not in {"name", "as", "optional"}} for s in (*steps[: i + 1], state)]
        return {"limitCheck": {"setupSteps": sent[:i], "step": sent[i], "stateStep": sent[i + 1]}}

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
        if count > 1:
            summary = f"{names[i]} is accepted {count} times when sent together, but only once in sequence"
            plan = [*steps[:i], {"parallel": [steps[i]] * _RACERS}]
            _finding("step-races", f"race:{names[i]}", summary, plan, [*names[:i], f"{names[i]} x{_RACERS} together"], 85)
            witness = _limit_witness(i)
            if witness is not None:
                findings[-1].update(oracleId="web-limit-bypass", witness=witness)
    for (i, other), replies in as_other.items():
        if replies[i].like(happy[i]) and 200 <= happy[i].status < 400 and not steps[i].get("optional"):
            summary = f"{other or 'an anonymous user'} can do {names[i]}, a step of {actors[i] or 'an anonymous user'}"
            sequence = [f"{names[k]} as {other if k == i else actors[k]}" for k in full]
            plan = [{**step, "as": other} if k == i else step for k, step in enumerate(steps)]
            _finding(
                "actor-not-enforced", f"actor:{names[i]}:{other}", summary, plan, sequence, 85 if i in writes else 75,
                happy[i].changes(replies[i], volatile[i]),
            )
    return {
        "stage": "explore-flow",
        "specId": spec_id,
        "flowsReplayed": len(results) + len(as_other) + 2,
        "flowsSkipped": skipped,
        "enforcedSteps": [names[i] for i in before if not any(i in s for s in open_sets)],
        "raced": {names[i]: count for i, count in accepted.items()},
        "findings": findings,
    }
