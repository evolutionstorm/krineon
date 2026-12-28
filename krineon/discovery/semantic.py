"""Semantic discovery: find behavior that is inconsistent rather than behavior that crashes.

  - ``mine_invariants``: "bugs as deviant behavior". Learns rules most of a code base
    follows (guard ``A`` runs before ``B``; the result of ``C`` is checked) and reports
    the few functions that break them.
  - ``run_differential``: feeds the same inputs to two or more targets that should agree
    and keeps every input that shows a new kind of disagreement.

Both produce leads, never verdicts: a deviation is a question for the analyst, and
only the Proof Kernel confirms a finding. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import re
import signal
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.discovery.budgeted_hunt import extract_seed_tokens
from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.corpus import load_corpus
from krineon.discovery.disagreement import differing_parts
from krineon.discovery.odd_inputs import OddForms
from krineon.discovery.source_graph import BRACE_SUFFIXES, Function, source_functions
from krineon.kernel import KernelError, ProofKernel, TargetKind, TargetSpec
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


_WORD_RE = re.compile(r"[^\W\d]\w*")
_MAX_FORMS = 5
_MAX_REPORTED = 20
# Fields that decide who may do what: a disagreement about one of them is read first.
_DECIDES_RE = re.compile(r"(?i)role|admin|user|owner|perm|scope|allow|den(?:y|ied)|grant|auth|tenant|group|access|sub\b|aud\b|:yes-no")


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
    search is guided by differences in behavior and works for any language. Each input in the
    pool is first tried in its odd forms (``odd_inputs``): two equal JSON keys, unusual numbers,
    look-alike letters, path and line-ending variants.

    A disagreement is named after the fields that differ (``disagreement``). One that only combines
    fields which were already reported on their own is a repeat. Inputs of another form that end in the
    same disagreement are kept in ``alsoSeen``, since they may have another cause.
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

        def _parts(outcomes: tuple[_Outcome, ...], data: bytes) -> frozenset[str]:
            """What the targets disagree about, empty when they all agree."""
            statuses = [o.status for o in outcomes]
            if len(set(statuses)) > 1:
                return frozenset({"status:" + "/".join(statuses)})
            if compare == "status" or len({o.output for o in outcomes}) == 1:
                return frozenset()
            sent = set(_WORD_RE.findall(data.decode("utf-8", "replace")))
            return frozenset().union(*(differing_parts(outcomes[0].output, o.output, lambda word: word in known or word not in sent) for o in outcomes[1:]))

        def _minimize(data: bytes, parts: frozenset[str], budget: int) -> bytes:
            size = max(1, len(data) // 2)
            while size and budget > 0 and time.monotonic() < stop:
                pos = 0
                while pos < len(data) and budget > 0 and time.monotonic() < stop:
                    shorter, budget = data[:pos] + data[pos + size :], budget - 1
                    if _parts(_outcomes(shorter), shorter) == parts:
                        data = shorter
                    else:
                        pos += size
                size //= 2
            return data

        corpus = [s.benign_baseline or b"0" for s in specs] + list(seeds or [])
        for spec in specs:
            corpus += load_corpus(store, spec.spec_id)[:500]
        queue = list(dict.fromkeys(corpus))
        inputs = list(queue)
        odd = OddForms(inputs)
        known = {word for data in [*queue, *tokens] for word in _WORD_RE.findall(data.decode("utf-8", "replace"))}
        behaviors: set[tuple[Any, ...]] = set()
        found: dict[frozenset[str], dict[str, bytes]] = {}  # what differs -> form of the input -> shortest input
        executions = 0
        deadline = time.monotonic() + max(1.0, seconds)
        while time.monotonic() < deadline:
            batch = [queue.pop() for _ in range(min(32, len(queue)))] or odd.take(16)
            batch += [_mutate(rng, inputs, tokens) for _ in range(32 - len(batch))]
            for data, outcomes in zip(batch, pool.map(_outcomes, batch)):
                executions += 1
                parts = _parts(outcomes, data)
                behavior = (parts, *((o.status, _shape(o.output)) for o in outcomes))
                if behavior not in behaviors and len(behaviors) < 5000:
                    behaviors.add(behavior)
                    inputs.append(data)
                if parts and (parts in found or len(found) < 400):
                    forms, form = found.setdefault(parts, {}), _shape(data.decode("utf-8", "replace"))
                    if len(data) < len(forms.get(form, data + b" ")):
                        forms[form] = data
                    if len(forms) > _MAX_FORMS:
                        del forms[max(forms, key=lambda f: (len(forms[f]), f))]

        def _confirm(item: tuple[frozenset[str], bytes, int]) -> bytes | None:
            parts, data, budget = item
            if any(_parts(_outcomes(data), data) != parts for _ in range(2)):
                return None  # nondeterministic output is not a disagreement
            return _minimize(data, parts, budget)

        disagreements: list[dict[str, Any]] = []
        stop = time.monotonic() + max(15.0, seconds)  # shortening the inputs takes no longer than finding them
        reported: set[str] = set()
        for wanted in sorted({len(parts) for parts in found}):  # single fields first: they explain the combinations
            left = [(p, sorted(f.values(), key=len)) for p, f in found.items() if len(p) == wanted and not p <= reported]
            left = sorted(left, key=lambda item: (len(item[1][0]), sorted(item[0])))[: _MAX_REPORTED - len(disagreements)]
            tasks = [(parts, data, 200 if n == 0 else 60) for parts, inputs_ in left for n, data in enumerate(inputs_)]
            results: dict[frozenset[str], list[bytes]] = defaultdict(list)
            for (parts, _, _), short in zip(tasks, pool.map(_confirm, tasks)):
                if short is not None:
                    results[parts].append(short)
            for parts, inputs_ in results.items():
                by_form = {_shape(data.decode("utf-8", "replace")): data for data in sorted(inputs_, key=len, reverse=True)}
                data, *others = sorted(by_form.values(), key=len)
                reported |= parts
                label = next(iter(parts)) if parts and next(iter(parts)).startswith("status:") else "output:" + ", ".join(sorted(parts))
                shown = {s.spec_id: {"status": o.status, "output": o.output[:200]} for s, o in zip(specs, _outcomes(data))}
                item: dict[str, Any] = {"class": label, "witnessHex": data[:512].hex(), "bytes": len(data), "outcomes": shown}
                item["alsoSeen"] = [other[:512].hex() for other in others]
                priority = 85 if _DECIDES_RE.search(label) else 70
                payload = {**item, "priority": priority, "summary": f"{' and '.join(shown)} disagree ({label[:120]})"}
                item["nodeId"] = _record_lead(store, "parser-differential", f"{sorted(shown)}:{label}", payload, data)
                disagreements.append(item)
        disagreements.sort(key=lambda item: (not item["class"].startswith("status:"), not _DECIDES_RE.search(item["class"]), item["bytes"]))
    return {
        "stage": "differential",
        "targets": [s.spec_id for s in specs],
        "executions": executions,
        "behaviors": len(behaviors),
        "disagreements": disagreements,
    }
