"""Turn inputs that were slow or memory-hungry while fuzzing into leads for denial of service.

A busy machine makes many inputs look slow. Each one is therefore run again on its own, and dropped
when it is quick then or when the target is as slow for its ordinary input. Zero imports from legacy
``scripts/``.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from krineon.discovery.fuzz_build import _DRIVER_FRAME_RE, _RUNTIME_FRAME_RE, run_group
from krineon.store import CampaignStore

SLOW_SECONDS = 1
TIMED_OUT = "ERROR: libFuzzer: timeout"
_NO_MEMORY = "ERROR: libFuzzer: out-of-memory"
_LIMIT_SECONDS = 5
_MAX_REPLAYS = 4  # of each kind in one round, the smallest inputs first
_STACK_RE = re.compile(r"^\s*#(\d+) 0x[0-9a-f]+ (?:in (.+?)(?: ([^\s(]\S*?)(?::(\d+))?(?::\d+)?)?(?: \([^()]*\).*)?$|\()", re.MULTILINE)
_KINDS = {"timeout": "time", "slow": "time", "oom": "memory"}

Replay = Callable[[Path, int], str]
"""Run one input with a time limit in seconds and return the log."""


@dataclass(frozen=True)
class Cost:
    kind: str  # "time" or "memory"
    amount: str
    function: str = ""
    file_path: str = ""
    line: int = 0


@dataclass
class CostlyInputs:
    store: CampaignStore
    spec_id: str
    known: set[str] = field(default_factory=set)
    ordinary: dict[str, bool] = field(default_factory=dict)  # target -> whether its ordinary input is quick

    def leads(self, artifacts: list[Path], replay: Replay, *, what: str, ordinary: bytes, root: Path, work_dir: Path) -> list[dict[str, Any]]:
        """Replay new ``timeout-*``, ``slow-unit-*`` and ``oom-*`` files, one after another."""
        found = []
        for kind in ("time", "memory"):
            wanted = [p for p in artifacts if _KINDS.get(p.name.partition("-")[0]) == kind]
            for path in sorted(wanted, key=lambda p: (p.stat().st_size, p.name))[:_MAX_REPLAYS]:
                if (what not in self.ordinary) and not self._is_quick(replay, what, ordinary, work_dir):
                    break
                if self.ordinary[what] and (cost := measure(replay, path, kind, root, lambda function: self._node_id(kind, what, function) in self.known)):
                    if lead := self._lead(cost, path, replay, what, ordinary, work_dir):
                        found.append(lead)
        return found

    def _is_quick(self, replay: Replay, what: str, data: bytes, work_dir: Path) -> bool:
        path = work_dir / "ordinary-input"
        path.write_bytes(data)
        log = replay(path, SLOW_SECONDS)
        self.ordinary[what] = TIMED_OUT not in log and _NO_MEMORY not in log
        return self.ordinary[what]

    def _node_id(self, kind: str, what: str, function: str) -> str:
        return f"LEAD-COST-{hashlib.sha256(f'{self.spec_id}:{kind}:{what}:{function}'.encode()).hexdigest()[:16]}"

    def _lead(self, cost: Cost, path: Path, replay: Replay, what: str, ordinary: bytes, work_dir: Path) -> dict[str, Any] | None:
        node_id = self._node_id(cost.kind, what, cost.function)
        if node_id in self.known:
            return None
        self.known.add(node_id)
        raw = path.read_bytes()
        plain = work_dir / "ordinary-input-long"
        plain.write_bytes(_scale_ordinary(ordinary or b"0", len(raw)))
        log = replay(plain, _LIMIT_SECONDS * 2 if cost.kind == "memory" else SLOW_SECONDS)
        only_size = TIMED_OUT in log or _NO_MEMORY in log
        summary = f"{what}: an input of {len(raw)} bytes takes {cost.amount}" + (f" in {cost.function}" if cost.function else "")
        payload = {
            "stage": "hunt",
            "ruleId": "fuzz-slow-input" if cost.kind == "time" else "fuzz-memory-heavy-input",
            "oracleId": "semantic-review",
            "specId": self.spec_id,
            "title": f"{what} may be open to denial of service",
            "summary": summary + (". An ordinary input of that size is costly as well" if only_size else ""),
            "filePath": cost.file_path or None,
            "startLine": cost.line or None,
            "function": cost.function or what,
            "priority": 45 if only_size else 65,
            "nextStep": "check that the size limit in front of it lets this input through, then prove the effect on a server with web-dos",
        }
        blob = self.store.put_blob(raw)
        self.store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload, blob_sha256=blob)
        return {"leadId": node_id, "summary": payload["summary"], "filePath": cost.file_path, "startLine": cost.line, "inputSha256": blob}


def _scale_ordinary(ordinary: bytes, target_len: int) -> bytes:
    """Scale a valid ordinary input to ~target_len bytes while preserving JSON/XML syntax when possible."""
    if len(ordinary) >= target_len:
        return ordinary
    need = target_len - len(ordinary)
    try:
        text = ordinary.decode("utf-8")
    except UnicodeDecodeError:
        return ordinary * (target_len // max(1, len(ordinary)) + 1)
    stripped = text.strip()
    if stripped.startswith(("{", "[")) and stripped.endswith(("}", "]")):
        import json as _json

        try:
            doc = _json.loads(stripped)
            if isinstance(doc, dict):
                doc["_pad"] = "a" * need
                return _json.dumps(doc, separators=(",", ":")).encode("utf-8")
            if isinstance(doc, list):
                item = doc[0] if doc else "a"
                item_len = max(2, len(_json.dumps(item, separators=(",", ":"))) + 1)
                doc = [*doc, *([item] * max(1, need // item_len))]
                return _json.dumps(doc, separators=(",", ":")).encode("utf-8")
        except ValueError:
            pass
    if stripped.startswith("<") and stripped.endswith(">"):
        close = stripped.rfind("</")
        if close > 0:
            comment = f"<!--{'a' * need}-->"
            return (stripped[:close] + comment + stripped[close:]).encode("utf-8")
    return ordinary * (target_len // max(1, len(ordinary)) + 1)


def _stack(log: str, root: Path) -> list[tuple[str, str, int]]:
    """``(function, file, line)`` of the target's own frames in the first stack of a report, outermost first."""
    start = log.find("ERROR: libFuzzer:")
    frames: list[tuple[str, str, int]] = []
    last = -1
    for match in _STACK_RE.finditer(log, max(0, start)):
        number, name = int(match[1]), (match[2] or "").split("(")[0].strip()
        if number <= last:
            break  # the next stack
        last = number
        if _DRIVER_FRAME_RE.match(name) or name.startswith(("LLVMFuzzer", "libfuzzer_sys", "rust_fuzzer")):
            if any(frames):
                break  # below the target
            frames.clear()  # above it: how the report was made
            continue
        path = Path(os.path.normpath(root / match[3])) if match[3] else None
        inside = path is not None and path.is_relative_to(root) and path.is_file()
        name = re.sub(r"::h[0-9a-f]{16}$|\[[0-9a-f]+\]", "", name)  # what the Rust compiler adds
        if name and path is not None and not _RUNTIME_FRAME_RE.match(name):
            frames.append((name, path.relative_to(root).as_posix() if inside else "", int(match[4] or 0) if inside else 0))
    own = [frame for frame in frames if frame[1]]
    return list(reversed(own or frames))


def measure(replay: Replay, path: Path, kind: str, root: Path, is_known: Callable[[str], bool]) -> Cost | None:
    """What one input costs when it runs alone, or None when it is cheap or stops where a known one does."""
    if kind == "memory":
        log = replay(path, _LIMIT_SECONDS * 2)
        if _NO_MEMORY not in log:
            return None
        once = re.search(r"out-of-memory \(malloc\((\d+)\)\)", log)
        amount = f"{int(once[1]) >> 20} MB of memory at once" if once else "over 2 GB of memory"
        return Cost("memory", amount, *(_stack(log, root) or [("", "", 0)])[-1])
    log = replay(path, SLOW_SECONDS)
    if TIMED_OUT not in log:
        return None
    first, begun = _stack(log, root), time.monotonic()
    if is_known(first[-1][0] if first else ""):
        return None
    log = replay(path, _LIMIT_SECONDS)
    seconds = time.monotonic() - begun
    stopped = TIMED_OUT in log
    # Two samples of a running loop end in different helpers. What they share is the function with the loop.
    second = _stack(log, root) if stopped else first
    shared = [a for a, b in zip(first, second) if a[0] == b[0]]
    amount = f"over {_LIMIT_SECONDS} seconds" if stopped else f"about {seconds:.1f} seconds"
    return Cost("time", amount, *(shared or first or [("", "", 0)])[-1])


def memory_pass(binary: Path, corpus: Path, crashes: Path, *, seconds: int, max_len: int | None, work_dir: Path, env: dict[str, str]) -> None:
    """Look for huge allocations beside the last third of a round, and leave their inputs in ``crashes``.

    libFuzzer only watches the size of allocations when its leak check is on. The main search cannot do
    that: every such input ends its process, and an easy one leaves no time for anything else.
    """
    share = max(2, seconds // 3)
    time.sleep(max(0, seconds - share))
    own = work_dir / "memory-pass"
    for name in ("corpus", "cwd"):
        (own / name).mkdir(parents=True, exist_ok=True)
    command = [str(binary), str(own / "corpus"), str(corpus), f"-artifact_prefix={crashes}/", f"-max_total_time={share}", "-fork=1"]
    command += ["-ignore_crashes=1", "-ignore_timeouts=1", "-ignore_ooms=1", "-timeout=2", "-close_fd_mask=3"]
    command += [f"-max_len={max_len}"] if max_len else []
    run_group(command, cwd=own / "cwd", env=env, timeout=share + 15, log_path=own / "log")


def libfuzzer_replay(binary: Path, *, cwd: Path, env: dict[str, str], log_path: Path) -> Replay:
    def _replay(path: Path, seconds: int) -> str:
        command = [str(binary), "-close_fd_mask=1", f"-timeout={seconds}", str(path)]
        return run_group(command, cwd=cwd, env=env, timeout=seconds + 20, log_path=log_path)[1]

    return _replay
