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

import contextlib
import dataclasses
import hashlib
import json
import math
import os
import random
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from krineon.discovery.budgeted_hunt import extract_seed_tokens
from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.corpus import load_corpus
from krineon.discovery.disagreement import differing_parts
from krineon.discovery.odd_inputs import OddForms
from krineon.discovery.source_graph import BRACE_SUFFIXES, Function, source_functions
from krineon.kernel import ExecutionRequest, KernelError, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.drivers.http_lab import build_request, exchange, lab_sender, wait_ready
from krineon.kernel.drivers.server import RunningServer, running_server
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


_HTTP_METHOD_RE = re.compile(rb"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+")
_OPT_FLAG_RE = re.compile(r"^-O(?:[0-3sSzg]|fast)?$")
_CC_BASENAMES = frozenset({"cc", "c++", "gcc", "g++", "clang", "clang++"})


def _to_http_wire(data: bytes) -> tuple[str, bytes]:
    """Turn raw differential bytes into ``(method, wire_bytes)`` for live http-server targets."""
    stripped = data.lstrip()
    if stripped.startswith(b"{"):
        try:
            doc = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            doc = None
        if isinstance(doc, dict) and ("path" in doc or "method" in doc):
            try:
                method, _, raw = build_request(doc, {}, host="127.0.0.1")
                return method, raw
            except (KernelError, UnicodeEncodeError):
                pass
    if m := _HTTP_METHOD_RE.match(data):
        method = m.group(1).decode("ascii")
        wire = data if b"\r\n" in data else data.replace(b"\n", b"\r\n")
        if b"\r\n\r\n" not in wire:
            wire += b"\r\n\r\n"
        return method, wire
    if data.startswith(b"/") and b"\n" not in data and b"\r" not in data:
        path = data.decode("utf-8", "surrogateescape")
        return "GET", f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("utf-8", "surrogateescape")
    ctype = "application/json" if stripped.startswith((b"{", b"[")) else "application/octet-stream"
    head = (
        f"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        f"Content-Type: {ctype}\r\nContent-Length: {len(data)}\r\n\r\n"
    ).encode("ascii")
    return "POST", head + data


class _LiveHttpTarget:
    """Thread-safe wrapper around one disposable http-server for differential runs."""

    def __init__(self, spec: TargetSpec, src: Path, binary: Path, *, extra_env: dict[str, str] | None = None) -> None:
        self.spec, self.src, self.binary = spec, src, binary
        self.extra_env = dict(extra_env or {})
        self._lock = threading.Lock()
        self._stack = contextlib.ExitStack()
        self._server: RunningServer | None = None

    def _ensure(self) -> RunningServer:
        if self._server is not None and self._server.alive():
            return self._server
        last_exc: Exception | None = None
        for attempt in range(4):
            self._stack.close()
            self._stack = contextlib.ExitStack()
            req = ExecutionRequest(
                self.spec,
                self.src,
                self.binary,
                b"{}",
                hashlib.sha256(f"{self.spec.spec_id}:{attempt}:{time.monotonic_ns()}".encode()).hexdigest()[:32],
            )
            try:
                srv = self._stack.enter_context(running_server(req, extra_env=self.extra_env or None))
                wait_ready(lab_sender(srv.connect, {}, 2.0), srv.alive, self.spec.metadata, lambda: srv.log().decode("utf-8", "replace"))
                self._server = srv
                return srv
            except Exception as exc:
                last_exc = exc
                self._stack.close()
                self._stack = contextlib.ExitStack()
                if attempt < 3 and "Address already in use" in str(exc):
                    time.sleep(0.05)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def observe(self, data: bytes, *, fresh: bool = False) -> _Outcome:
        method, wire = _to_http_wire(data)
        with self._lock:
            if fresh:
                self._server = None
            srv = self._ensure()
            reply = exchange(srv.connect, wire, method=method, timeout=2.0)
            if reply.status == 0:
                if not srv.alive():
                    self._server = None
                    return _Outcome("crash", "")
                return _Outcome("timeout", "")
        status = "accept" if 200 <= reply.status < 400 else "reject"
        body = " ".join(reply.body[:65536].split())
        return _Outcome(status, body if status == "accept" else "")

    def observe_keepalive_pair(self, first_wire: bytes, second_wire: bytes) -> tuple[str, str]:
        """Send two HTTP/1.1 requests over one persistent socket and a follow-up on a fresh socket."""
        with self._lock:
            srv = self._ensure()
            same_conn_tail = b""
            try:
                sock = srv.connect(2.0)
            except OSError:
                return "", ""
            try:
                sock.settimeout(0.8)
                sock.sendall(first_wire)
                chunks: list[bytes] = []
                deadline = time.monotonic() + 0.6
                while time.monotonic() < deadline:
                    try:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        if b"\r\n\r\n" in b"".join(chunks):
                            break
                    except OSError:
                        break
                try:
                    sock.sendall(second_wire)
                    sock.settimeout(0.8)
                    tail_chunks: list[bytes] = []
                    t_end = time.monotonic() + 0.6
                    while time.monotonic() < t_end:
                        try:
                            chunk = sock.recv(65536)
                            if not chunk:
                                break
                            tail_chunks.append(chunk)
                        except OSError:
                            break
                    same_conn_tail = b"".join(tail_chunks)
                except OSError:
                    pass
            finally:
                sock.close()
            # Also send the benign follow-up on a fresh client socket to catch shared backend pool drift
            fresh_reply = exchange(srv.connect, second_wire, method="GET", timeout=2.0)
        same_text = " ".join(same_conn_tail.decode("utf-8", "replace")[:65536].split())
        fresh_text = " ".join(fresh_reply.body[:65536].split())
        return same_text, fresh_text

    def restart(self) -> None:
        with self._lock:
            self._server = None
            self._stack.close()
            self._stack = contextlib.ExitStack()

    def close(self) -> None:
        with self._lock:
            self._server = None
            self._stack.close()


def _with_opt_level(spec: TargetSpec, opt_flag: str) -> TargetSpec:
    """Return an in-memory copy of ``spec`` configured to compile with ``opt_flag`` (e.g. ``-O0`` or ``-O2``)."""
    cmd = [tok for tok in spec.build_command if not _OPT_FLAG_RE.fullmatch(tok)]
    if cmd and Path(cmd[0]).name in _CC_BASENAMES:
        cmd.insert(1, opt_flag)
    meta = dict(spec.metadata)
    build_env = dict(meta.get("buildEnv") or {})
    for key in ("CFLAGS", "CXXFLAGS"):
        existing = [tok for tok in str(build_env.get(key) or "").split() if not _OPT_FLAG_RE.fullmatch(tok)]
        existing.append(opt_flag)
        build_env[key] = " ".join(existing)
    meta["buildEnv"] = build_env
    return dataclasses.replace(
        spec,
        spec_id=f"{spec.spec_id}.{opt_flag.lstrip('-')}",
        build_command=tuple(cmd),
        metadata=meta,
    )


def _run_differential_specs(
    store: CampaignStore,
    kernel: ProofKernel,
    specs: list[TargetSpec],
    *,
    seconds: float = 30.0,
    compare: str = "output",
    seeds: list[bytes] | None = None,
    seed: int = 0,
    rule: str = "parser-differential",
    corpus_spec_ids: list[str] | None = None,
) -> dict[str, Any]:
    if compare not in {"output", "status"}:
        raise KernelError("compare must be output or status")
    if any(s.kind != TargetKind.GIT_BUILD for s in specs):
        raise KernelError("differential testing supports git-build targets")
    ingress_kinds = {s.ingress.kind for s in specs}
    is_http = ingress_kinds == {"http-server"}
    if not is_http and not ingress_kinds <= {"stdin", "file"}:
        raise KernelError("differential testing supports git-build stdin/file targets or matching http-server targets")
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory(prefix="krineon-diff-") as tmp, ThreadPoolExecutor(_WORKERS) as pool:
        root = Path(tmp)
        binaries: list[Path] = []
        srcs: list[Path] = []
        tokens: list[bytes] = [b"0", b"-1", b"00", b"\0", b" ", b"4294967296", b"\r\n"]
        for idx, spec in enumerate(specs):
            src = root / f"src{idx}"
            kernel._materialize_source(spec, src)
            srcs.append(src)
            binaries.append(kernel._run_build(spec, src, root / f"out{idx}"))
            tokens += extract_seed_tokens(Path(spec.source_uri), max_tokens=64)

        live_servers: list[_LiveHttpTarget] = []
        try:
            if is_http:
                live_servers = [_LiveHttpTarget(s, src, b) for s, src, b in zip(specs, srcs, binaries)]
                for srv in live_servers:
                    srv._ensure()

            def _outcomes(data: bytes, *, fresh: bool = False) -> tuple[_Outcome, ...]:
                if is_http:
                    return tuple(srv.observe(data, fresh=fresh) for srv in live_servers)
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

            default_seed = b'{"method":"GET","path":"/"}' if is_http else b"0"
            corpus = [s.benign_baseline or default_seed for s in specs] + list(seeds or [])
            for cid in corpus_spec_ids or [s.spec_id for s in specs]:
                corpus += load_corpus(store, cid)[:500]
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
                # On live HTTP targets, confirm on freshly restarted servers so stateful endpoints do not
                # drop real disagreements due to cross-request mutation accumulated during fuzzing.
                if is_http:
                    if any(_parts(_outcomes(data, fresh=True), data) != parts for _ in range(2)):
                        return None
                    return _minimize(data, parts, min(budget, 40))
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
                    item["nodeId"] = _record_lead(store, rule, f"{sorted(shown)}:{label}", payload, data)
                    disagreements.append(item)
            disagreements.sort(key=lambda item: (not item["class"].startswith("status:"), not _DECIDES_RE.search(item["class"]), item["bytes"]))
        finally:
            for srv in live_servers:
                srv.close()
    obs_fp = hashlib.sha256(f"diff|{[s.spec_id for s in specs]}|{executions}|{len(behaviors)}|{time.time_ns()}".encode("utf-8")).hexdigest()
    obs_id = f"OBS-DIFF-{obs_fp[:14]}"
    store.upsert_node(
        obs_id,
        "observation",
        fingerprint=obs_fp,
        payload={
            "category": "differential_run",
            "origin": "ai-bespoke",
            "targets": [s.spec_id for s in specs],
            "executions": executions,
            "behaviors": len(behaviors),
            "disagreementCount": len(disagreements),
        },
    )
    state_collapse = len(behaviors) <= 2
    diff_stalled = (not disagreements) or state_collapse
    required_follow_ups = {
        "stalled": diff_stalled,
        "behaviorsExplored": len(behaviors),
        "stateCollapse": state_collapse,
        "nearMissSignals": {
            "executions": executions,
            "disagreements": len(disagreements),
        },
        "socraticChallenge": (
            f"Differential run produced {len(disagreements)} disagreements across {len(behaviors)} unique behaviors ({executions} executions). "
            + (
                "State collapse (`behaviors <= 2`) means both targets likely rejected inputs at an early outer parser gate — "
                "supply valid structured seeds or probe the outer framing with `krineon probe`."
                if state_collapse
                else "Zero disagreements on current seed pool is not proof of equivalence — add grammar-valid edge seeds (nested encodings, boundary ints, ambiguous headers)."
            )
            if diff_stalled
            else "Differential exploration surfaced confirmed target disagreements."
        ),
    }
    return {
        "stage": "differential",
        "observationId": obs_id,
        "targets": [s.spec_id for s in specs],
        "executions": executions,
        "behaviors": len(behaviors),
        "requiredFollowUps": required_follow_ups,
        "disagreements": disagreements,
    }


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
    """Search for inputs on which targets that should agree do not (stdin/file binaries or live http-server pairs).

    The pool grows with every input that produces a new combination of outcomes, so the
    search is guided by differences in behavior and works for any language. Each input in the
    pool is first tried in its odd forms (``odd_inputs``): two equal JSON keys, unusual numbers,
    look-alike letters, nested JWT/base64/gzip/URL/multipart encodings, path and line-ending variants.
    """
    if len(set(spec_ids)) < 2:
        raise KernelError("differential testing needs at least two different targets")
    specs = [kernel.registry.get(spec_id) for spec_id in dict.fromkeys(spec_ids)]
    return _run_differential_specs(store, kernel, specs, seconds=seconds, compare=compare, seeds=seeds, seed=seed)


def run_opt_differential(
    store: CampaignStore,
    kernel: ProofKernel,
    spec_id: str,
    *,
    seconds: float = 30.0,
    compare: str = "output",
    seeds: list[bytes] | None = None,
    seed: int = 0,
) -> dict[str, Any]:
    """Compare one C/C++ target compiled at ``-O0`` vs ``-O2`` to surface compiler-induced UB divergence."""
    base = kernel.registry.get(spec_id)
    if base.kind != TargetKind.GIT_BUILD or base.ingress.kind not in {"stdin", "file"}:
        raise KernelError("opt-level differential testing requires a git-build stdin/file target")
    specs = [_with_opt_level(base, "-O0"), _with_opt_level(base, "-O2")]
    result = _run_differential_specs(
        store,
        kernel,
        specs,
        seconds=seconds,
        compare=compare,
        seeds=seeds,
        seed=seed,
        rule="opt-level-differential",
        corpus_spec_ids=[spec_id],
    )
    result["mode"] = "opt-diff"
    return result


_PIPELINE_PATHS = ("/admin", "/internal", "/debug", "/api/admin", "/metrics", "/secret")


def _pipeline_desync_variants(protected_path: str) -> list[tuple[str, bytes]]:
    """Generate path-canonicalization, encoding, and header-desync requests targeting ``protected_path``."""
    trimmed = protected_path.lstrip("/")
    if not trimmed:
        return []
    first_hex = f"%{ord(trimmed[0]):02x}{trimmed[1:]}"
    double_hex = f"%25{ord(trimmed[0]):02x}{trimmed[1:]}"
    variants: list[tuple[str, bytes]] = [
        ("dotdot-traversal", f"GET /public/../{trimmed} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("encoded-dotdot", f"GET /public/%2e%2e/{trimmed} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("double-slash", f"GET //{trimmed} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("semicolon-param", f"GET /{trimmed};.js HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("dot-semicolon", f"GET /public/..;/{trimmed} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("pct-first-char", f"GET /{first_hex} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("double-pct-char", f"GET /{double_hex} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("trailing-slash", f"GET /{trimmed}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        ("uppercase-path", f"GET /{trimmed.upper()} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")),
        (
            "x-original-url-override",
            f"GET /public HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URL: /{trimmed}\r\nX-Rewrite-URL: /{trimmed}\r\nConnection: close\r\n\r\n".encode("ascii"),
        ),
        (
            "x-forwarded-prefix",
            f"GET /{trimmed} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 127.0.0.1\r\nX-Forwarded-Prefix: /public\r\nConnection: close\r\n\r\n".encode("ascii"),
        ),
        (
            "method-override-header",
            f"POST /public HTTP/1.1\r\nHost: 127.0.0.1\r\nX-HTTP-Method-Override: GET\r\nX-Original-URL: /{trimmed}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii"),
        ),
    ]
    return variants


def run_pipeline_differential(
    store: CampaignStore,
    kernel: ProofKernel,
    proxy_spec_id: str,
    upstream_spec_id: str,
    *,
    paths: list[str] | None = None,
    seconds: float = 20.0,
    seeds: list[bytes] | None = None,
    keepalive_pairs: list[tuple[bytes, bytes]] | None = None,
    seed: int = 0,
) -> dict[str, Any]:
    """Compositional serial pipeline differential testing: ``Proxy (f) -> Upstream (g)`` vs direct ``Upstream (g)``.

    Starts the upstream server first, wires its base URL into the proxy via ``UPSTREAM_URL`` and ``{upstream}``,
    identifies routes the proxy blocks canonically (401/403), and probes path-normalization, double-encoding,
    semicolon-param, header-override, and odd-input mutations to catch ``g(f(x))`` authz/parser desyncs.
    """
    proxy_spec = kernel.registry.get(proxy_spec_id)
    upstream_spec = kernel.registry.get(upstream_spec_id)
    for sp in (proxy_spec, upstream_spec):
        if sp.kind != TargetKind.GIT_BUILD or sp.ingress.kind != "http-server":
            raise KernelError(f"{sp.spec_id}: pipeline differential requires git-build http-server targets")

    # Discover candidate protected paths from caller-supplied paths OR source routes + standard defaults
    cand_paths: list[str] = list(paths or [])
    if not cand_paths:
        route_re = re.compile(r"""['"](/[A-Za-z0-9_./-]{2,64})['"]""")
        for sp in (proxy_spec, upstream_spec):
            sroot = Path(sp.source_uri)
            if sroot.is_dir():
                for p in sorted(sroot.rglob("*"))[:60]:
                    if p.is_file() and not p.is_symlink() and p.suffix.lower() in {".py", ".js", ".ts", ".go", ".rs", ".c", ".cpp"}:
                        try:
                            txt = p.read_text(encoding="utf-8", errors="replace")[:65536]
                        except OSError:
                            continue
                        for m in route_re.findall(txt):
                            if m not in cand_paths and not m.endswith((".js", ".css", ".png", ".html")):
                                cand_paths.append(m)
        for default_p in _PIPELINE_PATHS:
            if default_p not in cand_paths:
                cand_paths.append(default_p)

    disagreements: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    executions = 0
    deadline = time.monotonic() + max(2.0, float(seconds))
    rng = random.Random(seed)

    with tempfile.TemporaryDirectory(prefix="krineon-pipe-diff-") as tmp:
        root = Path(tmp)
        up_src, up_out = root / "up_src", root / "up_out"
        px_src, px_out = root / "px_src", root / "px_out"
        kernel._materialize_source(upstream_spec, up_src)
        up_bin = kernel._run_build(upstream_spec, up_src, up_out)
        kernel._materialize_source(proxy_spec, px_src)
        px_bin = kernel._run_build(proxy_spec, px_src, px_out)

        up_srv = _LiveHttpTarget(upstream_spec, up_src, up_bin)
        px_srv: _LiveHttpTarget | None = None
        try:
            up_running = up_srv._ensure()
            px_srv = _LiveHttpTarget(proxy_spec, px_src, px_bin, extra_env={"UPSTREAM_URL": up_running.base_url})
            px_srv._ensure()

            # 0. Capture Upstream's generic public/fallback baseline so SPA/catch-all 200 responses don't cause FPs
            pub_wire = b"GET /__krineon_public_baseline__ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            up_public = up_srv.observe(pub_wire)
            executions += 1

            # 1. Identify canonical paths blocked by Proxy (g(f(p)) rejected) while returning distinct content directly on Upstream
            protected: list[tuple[str, _Outcome]] = []
            for p in cand_paths[:24]:
                if time.monotonic() >= deadline:
                    break
                wire = f"GET {p} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
                up_outc = up_srv.observe(wire)
                px_outc = px_srv.observe(wire)
                executions += 2
                if up_outc.status == "accept" and px_outc.status == "reject" and up_outc.output != up_public.output:
                    protected.append((p, up_outc))

            # 2. Attack each proxy-blocked route with path-normalization / header-desync mutations
            for p, up_canonical in protected:
                for vname, wire in _pipeline_desync_variants(p):
                    if time.monotonic() >= deadline:
                        break
                    px_res = px_srv.observe(wire)
                    executions += 1
                    if px_res.status == "accept" and (px_res.output == up_canonical.output or (up_canonical.output and up_canonical.output[:64] in px_res.output)):
                        # Confirm on a fresh restart to avoid stateful artifacts
                        px_confirm = px_srv.observe(wire, fresh=True)
                        executions += 1
                        if px_confirm.status == "accept":
                            key = (p, vname)
                            if key in seen_keys:
                                continue
                            seen_keys.add(key)
                            summary = (
                                f"serial pipeline desync ({proxy_spec_id} -> {upstream_spec_id}): "
                                f"proxy blocks {p} canonically, but forwards {vname} reaching upstream 200 OK"
                            )
                            node_id = _record_lead(
                                store,
                                "pipeline-auth-desync",
                                f"{proxy_spec_id}->{upstream_spec_id}:{p}:{vname}",
                                {
                                    "ruleId": "pipeline-auth-desync",
                                    "proxySpecId": proxy_spec_id,
                                    "upstreamSpecId": upstream_spec_id,
                                    "protectedPath": p,
                                    "variant": vname,
                                    "upstreamSample": up_canonical.output[:200],
                                    "pipelineSample": px_confirm.output[:200],
                                    "summary": summary,
                                    "priority": 92,
                                },
                                wire,
                            )
                            disagreements.append(
                                {
                                    "nodeId": node_id,
                                    "ruleId": "pipeline-auth-desync",
                                    "protectedPath": p,
                                    "variant": vname,
                                    "summary": summary,
                                    "pipelineOutput": px_confirm.output[:200],
                                }
                            )
                            break

            # 3. Persistent keep-alive connection-reuse framing differential checks (shared socket / backend pool isolation)
            ka_followup = b"GET /__krineon_public_baseline__ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            ka_cases: list[tuple[str, bytes, bytes]] = []
            for p_idx, (first_w, second_w) in enumerate(keepalive_pairs or ()):
                ka_cases.append((f"keepalive-custom-{p_idx}", first_w, second_w))
            for p, up_canonical in protected[:2]:
                # Benign RFC-9112 pipelined keep-alive probe checking whether request boundaries leak across reused sockets
                tail_req = f"GET {p} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
                chunked_hdr = (
                    b"POST /__krineon_ka_probe__ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n"
                    + f"Content-Length: {len(tail_req) + 5}\r\n".encode("ascii")
                    + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                    + tail_req
                )
                ka_cases.append((f"keepalive-dual-framing:{p}", chunked_hdr, ka_followup))
                dup_cl_hdr = (
                    b"POST /__krineon_ka_probe__ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n"
                    + b"Content-Length: 0\r\n"
                    + f"Content-Length: {len(tail_req)}\r\n\r\n".encode("ascii")
                    + tail_req
                )
                ka_cases.append((f"keepalive-dup-length:{p}", dup_cl_hdr, ka_followup))
            expected_targets = {p: up_can.output for p, up_can in protected if up_can.output}
            for kname, first_w, second_w in ka_cases:
                if time.monotonic() >= deadline:
                    break
                same_txt, fresh_txt = px_srv.observe_keepalive_pair(first_w, second_w)
                executions += 2
                hit_body = ""
                for target_out in expected_targets.values():
                    needle = target_out[:64]
                    if needle and needle != up_public.output[:64] and (needle in same_txt or needle in fresh_txt):
                        hit_body = fresh_txt if needle in fresh_txt else same_txt
                        break
                if not hit_body and keepalive_pairs and fresh_txt and up_public.output and fresh_txt != up_public.output:
                    hit_body = fresh_txt
                if hit_body:
                    key = ("keepalive", kname)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        summary = (
                            f"serial pipeline keep-alive framing desync ({proxy_spec_id} -> {upstream_spec_id}): "
                            f"{kname} leaked cross-request state onto follow-up request"
                        )
                        node_id = _record_lead(
                            store,
                            "pipeline-keepalive-desync",
                            f"{proxy_spec_id}->{upstream_spec_id}:{kname}",
                            {
                                "ruleId": "pipeline-keepalive-desync",
                                "proxySpecId": proxy_spec_id,
                                "upstreamSpecId": upstream_spec_id,
                                "variant": kname,
                                "followupObserved": hit_body[:240],
                                "summary": summary,
                                "priority": 95,
                            },
                            first_w + second_w,
                        )
                        disagreements.append(
                            {
                                "nodeId": node_id,
                                "ruleId": "pipeline-keepalive-desync",
                                "variant": kname,
                                "summary": summary,
                                "followupObserved": hit_body[:240],
                            }
                        )

            # 4. Also test custom/odd seeds for pipeline body/header transformation desyncs
            probe_seeds = list(seeds or [])
            for raw in probe_seeds[:16]:
                for cand in (raw, *list(odd_variants(raw))[:4]):
                    if time.monotonic() >= deadline:
                        break
                    up_r = up_srv.observe(cand)
                    px_r = px_srv.observe(cand)
                    executions += 2
                    if up_r.status != px_r.status or (up_r.status == "accept" and up_r.output != px_r.output):
                        sig = hashlib.sha256(cand).hexdigest()[:12]
                        key = ("seed", sig)
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        summary = f"serial pipeline parser desync ({proxy_spec_id} -> {upstream_spec_id}): direct={up_r.status} vs pipeline={px_r.status}"
                        node_id = _record_lead(
                            store,
                            "pipeline-parser-desync",
                            f"{proxy_spec_id}->{upstream_spec_id}:seed:{sig}",
                            {
                                "ruleId": "pipeline-parser-desync",
                                "proxySpecId": proxy_spec_id,
                                "upstreamSpecId": upstream_spec_id,
                                "direct": {"status": up_r.status, "output": up_r.output[:200]},
                                "pipeline": {"status": px_r.status, "output": px_r.output[:200]},
                                "summary": summary,
                                "priority": 82,
                            },
                            cand,
                        )
                        disagreements.append(
                            {
                                "nodeId": node_id,
                                "ruleId": "pipeline-parser-desync",
                                "summary": summary,
                                "directStatus": up_r.status,
                                "pipelineStatus": px_r.status,
                            }
                        )
            _ = rng  # reserved for future stochastic scheduling
        finally:
            if px_srv is not None:
                px_srv.close()
            up_srv.close()

    return {
        "stage": "pipeline-differential",
        "proxySpecId": proxy_spec_id,
        "upstreamSpecId": upstream_spec_id,
        "protectedPathsFound": [p for p, _ in protected],
        "executions": executions,
        "disagreements": disagreements,
    }
