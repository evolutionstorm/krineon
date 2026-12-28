"""AFL++ beside libFuzzer in ``hunt``: the pinned target, unchanged, in a fresh process per input.

libFuzzer runs the target's ``main`` thousands of times in one process. That is fast, but a
target that keeps state in globals, or that is left half finished by ``exit()``, soon behaves
differently than it would for a real user. AFL++ forks a clean copy for every input. Both
share one corpus: AFL++ imports libFuzzer's finds while it runs, and its own are added after
each round. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from krineon.discovery.costly import TIMED_OUT, Replay
from krineon.discovery.fuzz_build import (
    _SHIM_NAMES,
    CrashSignature,
    _sanitizer_flags,
    _target_build,
    _write_shim_dir,
    classify_crash,
    fuzz_env,
    run_group,
)
from krineon.kernel import KernelError, OracleId, ProofKernel, TargetKind, TargetSpec

MIN_SECONDS = 3  # a shorter round ends before AFL++ has tried its seeds
CRASH_PREFIX = "crash-afl-"
_STAT_RE = re.compile(r"^(execs_done|edges_found|corpus_count|saved_crashes|saved_hangs)\s*:\s*(\d+)", re.MULTILINE)
# Optimize the main AFL++ binary (-O2) for throughput and realistic compiler UB behavior; CMPLOG logs comparisons separately.
_COMMON_FLAGS = ["-O2", "-g", "-fno-omit-frame-pointer", "-Wno-error", "-Wno-unused-command-line-argument"]


@dataclass
class AflBuild:
    binary: Path | None = None
    cmplog: Path | None = None
    reason: str = ""
    seen: set[str] = field(default_factory=set)


def build_afl(spec: TargetSpec, kernel: ProofKernel, oracle_id: OracleId, work_dir: Path) -> AflBuild:
    """Build the pinned target with AFL++'s compiler, and once more to log the values it compares."""
    if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind not in {"stdin", "file"}:
        return AflBuild(reason=f"AFL++ needs a git-build stdin/file target, not {spec.kind.value}/{spec.ingress.kind}")
    tools = [shutil.which(name) for name in ("afl-fuzz", "afl-clang-fast", "afl-clang-fast++")]
    if not all(tools) or not sys.platform.startswith("linux"):
        return AflBuild(reason="AFL++ (afl-fuzz, afl-clang-fast) is not installed")

    def _build(name: str, flags: list[str]) -> Path:
        root = work_dir / name
        src, out = root / "src", root / "out"
        out.mkdir(parents=True)
        kernel._materialize_source(spec, src)
        config = {"cc": tools[1], "cxx": tools[2], "driver": "", "compile": [*flags, *_COMMON_FLAGS], "link": []}
        extra = {"AFL_QUIET": "1", **({"AFL_LLVM_CMPLOG": "1"} if name == "cmplog" else {})}
        _target_build(spec, kernel, src, out, _write_shim_dir(root, config), extra)
        target = out / "target"
        if not target.is_file() or b"__AFL_SHM_ID" not in target.read_bytes():
            raise KernelError(f"the build did not use the AFL++ compiler (shimmed names: {', '.join(_SHIM_NAMES)})")
        return target

    result = AflBuild()
    try:
        result.binary = _build("afl", _sanitizer_flags(spec, oracle_id))
    except (KernelError, OSError, subprocess.SubprocessError) as exc:
        result.reason = f"AFL++ build: {exc}"
        return result
    try:
        result.cmplog = _build("cmplog", [])
    except (KernelError, OSError, subprocess.SubprocessError):
        pass  # it only helps with magic values
    return result


def _afl_env(work_dir: Path) -> dict[str, str]:
    env = {
        **fuzz_env(work_dir),
        "KRINEON_FUZZ": "",
        "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:symbolize=0",
        "UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1:symbolize=0",
        "MSAN_OPTIONS": "exit_code=86:symbolize=0",
        "TSAN_OPTIONS": "halt_on_error=1:exitcode=86:symbolize=0",
        "AFL_NO_UI": "1",
        "AFL_NO_AFFINITY": "1",
        "AFL_SKIP_CPUFREQ": "1",
        "AFL_AUTORESUME": "1",
        "AFL_FORKSRV_INIT_TMOUT": "10000",
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",  # a piped core_pattern only delays crash reports
    }
    return env


def _target_command(spec: TargetSpec, binary: Path, file_token: str) -> list[str]:
    return [str(binary), *spec.ingress.argv, *([file_token] if spec.ingress.kind == "file" else [])]


def afl_round(
    build: AflBuild,
    spec: TargetSpec,
    *,
    work_dir: Path,
    corpus_dir: Path,
    crash_dir: Path,
    seconds: int,
    max_len: int | None,
    dictionary: Path | None,
) -> dict[str, Any]:
    """Run one afl-fuzz process and add what it found to the shared corpus and crash directory."""
    assert build.binary is not None
    root = work_dir / "afl-run"
    seeds, output, scratch = root / "seeds", root / "out", root / "cwd"
    if not seeds.is_dir():
        for path in (seeds, scratch):
            path.mkdir(parents=True)
        for item in sorted(corpus_dir.iterdir(), key=lambda p: p.stat().st_size)[:256]:
            shutil.copyfile(item, seeds / item.name)
    cmd = [str(shutil.which("afl-fuzz")), "-M", "main", "-F", str(corpus_dir), "-i", str(seeds), "-o", str(output)]
    cmd += ["-V", str(seconds), "-t", "2000+", "-m", "none"]
    if max_len:
        cmd += ["-G", str(max_len)]
    if dictionary is not None:
        cmd += ["-x", str(dictionary)]
    if build.cmplog is not None:
        cmd += ["-c", str(build.cmplog)]
    _, log = run_group(
        [*cmd, "--", *_target_command(spec, build.binary, "@@")],
        cwd=scratch,
        env=_afl_env(work_dir),
        timeout=seconds + 25,
        log_path=work_dir / "afl.log",
    )
    main = output / "main"
    stats_file = main / "fuzzer_stats"
    stats = dict(_STAT_RE.findall(stats_file.read_text(encoding="utf-8", errors="replace"))) if stats_file.is_file() else {}
    added = 0
    for folder, prefix in (("queue", ""), ("crashes", CRASH_PREFIX), ("hangs", "timeout-afl-")):
        for path in sorted((main / folder).glob("id*")):
            if f"{folder}/{path.name}" in build.seen:
                continue
            build.seen.add(f"{folder}/{path.name}")
            raw = path.read_bytes()
            target = (crash_dir if prefix else corpus_dir) / f"{prefix}{hashlib.sha1(raw, usedforsecurity=False).hexdigest()}"
            if raw and not target.exists():
                target.write_bytes(raw)
                added += not prefix
    return {
        "executions": int(stats.get("execs_done", 0)),
        "edges": int(stats.get("edges_found", 0)),
        "crashes": int(stats.get("saved_crashes", 0)),
        "corpusAdded": added,
        **({} if stats else {"error": " ".join(re.sub(r"\x1b\[[0-9;?]*\w", "", log).split())[-300:]}),
    }


def afl_replay(build: AflBuild, spec: TargetSpec, work_dir: Path) -> Replay:
    """Run one input in the AFL++ build with a time limit."""

    def _replay(path: Path, seconds: int) -> str:
        assert build.binary is not None
        code, log = run_group(
            _target_command(spec, build.binary, str(path)),
            cwd=work_dir,
            env=_afl_env(work_dir),
            timeout=seconds,
            log_path=work_dir / "costly.log",
            stdin=path if spec.ingress.kind == "stdin" else None,
        )
        return TIMED_OUT if code is None else log

    return _replay


def triage_afl_crash(build: AflBuild, spec: TargetSpec, artifact: Path, work_dir: Path) -> CrashSignature:
    """Run the crash once more in the same build, this time with a readable report."""
    assert build.binary is not None
    env = {**_afl_env(work_dir), **fuzz_env(work_dir, symbolize=True), "KRINEON_FUZZ": ""}
    _, log = run_group(
        _target_command(spec, build.binary, str(artifact)),
        cwd=work_dir,
        env=env,
        timeout=20,
        log_path=work_dir / f"triage-{artifact.name}.log",
        stdin=artifact if spec.ingress.kind == "stdin" else None,
    )
    return classify_crash(log)
