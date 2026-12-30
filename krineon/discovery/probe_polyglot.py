"""Polyglot Execution-Reach Odometer & Binary-Protocol / Compose Probe Backends (Krineon v2.6).

Pluggable pure-instrumentation backends that all emit real ``executedLines`` / ``lineHitCounts`` /
``branchHits`` so ``krineon probe`` and ``krineon run-experiment`` deliver ``reached: true/false``
across:
  1. JS / TS / Node / Next.js via ``NODE_V8_COVERAGE`` (+ optional source-map resolution)
  2. Prebuilt C/C++ binaries (``d8``, ``workerd``, ``mongod``, Bazel/SCons builds) via
     ``LLVM_PROFILE_FILE`` + ``llvm-cov``
  3. Rust (standalone ``rustc -C instrument-coverage`` and Cargo crates) & Go
     (``go test -race -covermode=atomic -coverprofile``)
  4. Linux Kernel MicroVM ``kcov`` PC collection symbolized via ``addr2line`` on ``vmlinux``
  5. Interactive TCP binary-protocol servers (MongoDB OP_MSG/BSON, Redis, gRPC/H2) and
     multi-service ``docker-compose`` stacks with server-side coverage capture.

Zero bug-finding heuristics. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import bisect
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

_GO_COVER_LINE_RE = re.compile(r"^(.+):(\d+)\.\d+,(\d+)\.\d+\s+\d+\s+(\d+)$")
_KCOV_PC_RE = re.compile(r"\[KRINEON_KCOV\]\s+(0x[0-9a-fA-F]+)")
_KASAN_SPLAT_RE = re.compile(r"BUG:\s*(?:KASAN|KCSAN|KMSAN|UBSAN|kernel NULL pointer dereference)|Kernel panic - not syncing:")
_SAN_HIT_RE = re.compile(
    r"(?:ERROR:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer|MemorySanitizer)|"
    r"runtime error:|WARNING:\s*DATA RACE|V8 sandbox violation detected|panicked at)",
    re.IGNORECASE,
)


def _line_offsets(text: str) -> list[int]:
    """Return 0-based character start offset of every 1-based line in ``text``."""
    starts = [0]
    pos = 0
    for ln in text.splitlines(keepends=True):
        pos += len(ln)
        starts.append(pos)
    return starts


def _offset_to_line(starts: list[int], offset: int, total_lines: int) -> int:
    idx = bisect.bisect_right(starts, max(0, offset))
    return max(1, min(total_lines, idx))


def parse_v8_coverage_dir(cov_dir: Path, source_root: Path | None = None) -> dict[str, Any]:
    """Parse ``NODE_V8_COVERAGE`` JSON files natively into exact ``executedLines`` & ``branchHits``."""
    executed: dict[str, set[int]] = {}
    line_hits: dict[str, dict[int, int]] = {}
    branch_hits: list[dict[str, Any]] = []
    file_cov_pct: dict[str, float] = {}
    root = source_root.expanduser().resolve() if (source_root is not None and source_root.is_dir()) else None

    if not cov_dir.is_dir():
        return {
            "executedLines": {},
            "lineHitCounts": {},
            "branchHits": [],
            "fileCoveragePct": {},
            "moduleLineCoveragePct": 0.0,
        }

    file_totals: dict[str, int] = {}
    for jf in sorted(cov_dir.glob("*.json")):
        try:
            doc = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for script in doc.get("result") or ():
            raw_url = str(script.get("url") or "")
            if not raw_url or raw_url.startswith(("node:", "internal/")):
                continue
            if raw_url.startswith("file://"):
                spath = Path(urllib.parse.unquote(urllib.parse.urlparse(raw_url).path))
            else:
                spath = Path(raw_url)
            if not spath.is_file():
                continue
            if "node_modules" in spath.parts:
                continue
            if root is not None:
                try:
                    rel = spath.resolve().relative_to(root).as_posix()
                except ValueError:
                    # Keep driver file outside root only if no root files exist; skip unrelated system files
                    if str(spath).startswith(("/usr/", "/lib/", "/opt/")):
                        continue
                    rel = spath.name
            else:
                rel = spath.name

            try:
                text = spath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines_list = text.splitlines()
            total_lines = len(lines_list)
            if total_lines == 0:
                continue
            starts = _line_offsets(text)
            file_totals[rel] = total_lines

            # V8 coverage is a single nested range tree across the whole script (top-level wrapper
            # has count=1 covering EOF, while unexecuted inner functions/branches have count=0).
            # Sort ALL ranges across all functions broadest-first so inner zero-count ranges
            # accurately override enclosing positive-count wrapper/function ranges!
            all_ranges: list[tuple[int, int, int, bool]] = []
            for fn in script.get("functions") or ():
                fn_ranges = list(fn.get("ranges") or ())
                if not fn_ranges:
                    continue
                is_top = not str(fn.get("functionName") or "").strip()
                outer_cnt = int(fn_ranges[0].get("count", 0))
                for idx_r, rg in enumerate(fn_ranges):
                    s_off = int(rg.get("startOffset", 0))
                    e_off = int(rg.get("endOffset", s_off))
                    cnt = int(rg.get("count", 0))
                    all_ranges.append((s_off, e_off, cnt, (not is_top) and idx_r > 0 and outer_cnt > 0 and cnt == 0))

            all_ranges.sort(key=lambda r: (-(r[1] - r[0]), r[0]))
            script_line_counts: dict[int, int] = {}
            for s_off, e_off, cnt, is_unreached_branch in all_ranges:
                if e_off <= s_off:
                    continue
                l_lo = _offset_to_line(starts, s_off, total_lines)
                l_hi = _offset_to_line(starts, e_off - 1, total_lines)
                for ln_no in range(l_lo, l_hi + 1):
                    if lines_list[ln_no - 1].strip():
                        script_line_counts[ln_no] = cnt
                if is_unreached_branch:
                    pred_ln = max(1, l_lo - 1)
                    pred_txt = lines_list[pred_ln - 1].strip()[:160]
                    branch_hits.append(
                        {
                            "filePath": rel,
                            "line": pred_ln,
                            "predicate": pred_txt,
                            "enteringHits": 1,
                            "passedHits": 0,
                            "unreachedBody": True,
                            "stateFields": [],
                        }
                    )

            l_counts = line_hits.setdefault(rel, {})
            for ln_no, cnt in script_line_counts.items():
                if cnt > 0:
                    executed.setdefault(rel, set()).add(ln_no)
                    l_counts[ln_no] = max(l_counts.get(ln_no, 0), cnt)

    exec_out = {k: sorted(v) for k, v in executed.items() if v}
    tot_cov = 0
    tot_lines = 0
    for rel, nlines in file_totals.items():
        hit_n = len(exec_out.get(rel, ()))
        file_cov_pct[rel] = round(100.0 * hit_n / nlines, 1) if nlines else 0.0
        tot_cov += hit_n
        tot_lines += nlines
    mod_pct = round(100.0 * tot_cov / tot_lines, 1) if tot_lines else 0.0
    return {
        "executedLines": exec_out,
        "lineHitCounts": line_hits,
        "branchHits": branch_hits[:40],
        "fileCoveragePct": file_cov_pct,
        "moduleLineCoveragePct": mod_pct,
    }


def run_js_v8_probe(
    driver_file: Path,
    source_root: Path | None,
    raw_in: bytes,
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run a JS/TS/Node/Next.js micro-driver with ``NODE_V8_COVERAGE`` line-reach telemetry."""
    node_bin = shutil.which("node")
    if not node_bin:
        raise ValueError("`node` binary is required to run JS/TS probes")
    drv = driver_file.expanduser().resolve()
    is_ts = drv.suffix.lower() in {".ts", ".mts", ".cts"}

    with tempfile.TemporaryDirectory(prefix="krineon-v8cov-") as tmp:
        cov_dir = Path(tmp) / "v8cov"
        cov_dir.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "NODE_V8_COVERAGE": str(cov_dir)}
        if is_ts and shutil.which("tsx"):
            argv = [shutil.which("tsx") or "tsx", str(drv)]
        elif is_ts:
            argv = [node_bin, "--experimental-strip-types", str(drv)]
        else:
            argv = [node_bin, str(drv)]
        cwd = str(source_root.expanduser().resolve()) if (source_root and source_root.is_dir()) else str(drv.parent)
        t0 = time.monotonic()
        proc = subprocess.run(
            argv,
            input=raw_in,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=max(1.0, timeout),
            check=False,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        out_txt = proc.stdout.decode("utf-8", "replace")
        err_txt = proc.stderr.decode("utf-8", "replace")
        cov = parse_v8_coverage_dir(cov_dir, source_root)
        san_hit = bool(_SAN_HIT_RE.search(err_txt)) or proc.returncode < 0
        return {
            "exitCode": proc.returncode,
            "elapsedMs": elapsed_ms,
            "stdoutTail": out_txt[-1000:],
            "stderrTail": err_txt[-2000:],
            "sanitizerDetected": san_hit,
            "sanitizerReport": err_txt[-600:] if san_hit else "",
            "calledFunctions": [],
            "errorHotSpots": [],
            **cov,
        }


def run_prebuilt_llvm_cov_probe(
    exec_bin: Path,
    exec_args: tuple[str, ...],
    source_root: Path | None,
    raw_in: bytes,
    *,
    parse_llvm_cov_fn: Callable[[dict[str, Any], Path], dict[str, Any]],
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Run a prebuilt instrumented binary (``d8``, ``workerd``, ``mongod``, Bazel/SCons) with ``llvm-cov``."""
    bin_path = exec_bin.expanduser().resolve()
    if not bin_path.is_file():
        raise ValueError(f"--exec-bin binary not found: {bin_path}")
    with tempfile.TemporaryDirectory(prefix="krineon-prebuilt-cov-") as tmp:
        tpath = Path(tmp)
        profraw = tpath / "probe.profraw"
        profdata = tpath / "probe.profdata"
        in_path = tpath / "input.bin"
        in_path.write_bytes(raw_in)
        argv = [str(bin_path)]
        used_input_file = False
        for a in exec_args:
            if "{input}" in a:
                argv.append(a.replace("{input}", str(in_path)))
                used_input_file = True
            else:
                argv.append(a)
        env = {
            **os.environ,
            "LLVM_PROFILE_FILE": str(profraw),
            "ASAN_OPTIONS": "detect_leaks=0:symbolize=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        }
        cwd = str(source_root.expanduser().resolve()) if (source_root and source_root.is_dir()) else str(tpath)
        t0 = time.monotonic()
        proc = subprocess.run(
            argv,
            input=None if used_input_file else raw_in,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=max(1.0, timeout),
            check=False,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        out_txt = proc.stdout.decode("utf-8", "replace")
        err_txt = proc.stderr.decode("utf-8", "replace")
        san_m = _SAN_HIT_RE.search(err_txt) or _SAN_HIT_RE.search(out_txt)
        res: dict[str, Any] = {
            "exitCode": proc.returncode,
            "elapsedMs": elapsed_ms,
            "stdoutTail": out_txt[-1000:],
            "stderrTail": err_txt[-2000:],
            "sanitizerDetected": bool(san_m) or proc.returncode < 0,
            "sanitizerReport": (err_txt[-600:] or out_txt[-600:]) if (san_m or proc.returncode < 0) else "",
            "executedLines": {},
            "lineHitCounts": {},
            "branchHits": [],
            "calledFunctions": [],
            "errorHotSpots": [],
            "moduleLineCoveragePct": 0.0,
            "fileCoveragePct": {},
        }
        llvm_profdata = shutil.which("llvm-profdata")
        llvm_cov = shutil.which("llvm-cov")
        if llvm_profdata and llvm_cov and profraw.is_file() and profraw.stat().st_size > 0:
            mp = subprocess.run([llvm_profdata, "merge", "-sparse", str(profraw), "-o", str(profdata)], capture_output=True, check=False, timeout=15)
            if mp.returncode == 0 and profdata.is_file():
                ep = subprocess.run([llvm_cov, "export", str(bin_path), f"-instr-profile={profdata}"], capture_output=True, text=True, check=False, timeout=20)
                if ep.returncode == 0 and ep.stdout.strip():
                    cov_root = source_root.expanduser().resolve() if (source_root and source_root.is_dir()) else bin_path.parent
                    res.update(parse_llvm_cov_fn(json.loads(ep.stdout), cov_root))
        return res


def parse_go_coverprofile(profile_text: str, source_root: Path | None = None) -> dict[str, Any]:
    """Parse ``go test -coverprofile`` output natively into ``executedLines`` & ``branchHits``."""
    executed: dict[str, set[int]] = {}
    all_seen: dict[str, set[int]] = {}
    line_hits: dict[str, dict[int, int]] = {}
    branch_hits: list[dict[str, Any]] = []
    root = source_root.expanduser().resolve() if (source_root is not None and source_root.is_dir()) else None

    for raw in profile_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("mode:"):
            continue
        m = _GO_COVER_LINE_RE.match(line)
        if not m:
            continue
        pkg_file, s_ln, e_ln, cnt = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))
        # Resolve module-prefixed Go path (e.g. github.com/org/mod/pkg/foo.go -> pkg/foo.go)
        rel = pkg_file
        if root is not None:
            parts = Path(pkg_file).parts
            for i in range(len(parts)):
                cand = Path(*parts[i:])
                if (root / cand).is_file():
                    rel = cand.as_posix()
                    break
        for ln_no in range(s_ln, e_ln + 1):
            all_seen.setdefault(rel, set()).add(ln_no)
            if cnt > 0:
                executed.setdefault(rel, set()).add(ln_no)
                line_hits.setdefault(rel, {})[ln_no] = max(line_hits.setdefault(rel, {}).get(ln_no, 0), cnt)
        if cnt == 0:
            code = ""
            if root is not None and (root / rel).is_file():
                try:
                    lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
                    if 1 <= s_ln <= len(lines):
                        code = lines[s_ln - 1].strip()[:160]
                except OSError:
                    pass
            branch_hits.append(
                {
                    "filePath": rel,
                    "line": s_ln,
                    "predicate": code,
                    "enteringHits": 1,
                    "passedHits": 0,
                    "unreachedBody": True,
                    "stateFields": [],
                }
            )

    exec_out = {k: sorted(v) for k, v in executed.items() if v}
    file_cov_pct: dict[str, float] = {}
    tot_cov, tot_all = 0, 0
    for rel, seen in all_seen.items():
        h = len(exec_out.get(rel, ()))
        file_cov_pct[rel] = round(100.0 * h / len(seen), 1) if seen else 0.0
        tot_cov += h
        tot_all += len(seen)
    return {
        "executedLines": exec_out,
        "lineHitCounts": line_hits,
        "branchHits": branch_hits[:40],
        "fileCoveragePct": file_cov_pct,
        "moduleLineCoveragePct": round(100.0 * tot_cov / tot_all, 1) if tot_all else 0.0,
    }


def run_go_cov_probe(
    driver_file: Path | None,
    source_root: Path,
    raw_in: bytes,
    *,
    go_test: str = "",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run Go test/driver with ``go test -race -covermode=atomic -coverprofile``."""
    go_bin = shutil.which("go")
    if not go_bin:
        raise ValueError("`go` binary is required to run Go coverage probes")
    root = source_root.expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="krineon-gocov-") as tmp:
        tpath = Path(tmp)
        work = tpath / "repo"
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "vendor", "node_modules"))
        if not (work / "go.mod").is_file():
            (work / "go.mod").write_text("module krineon_probe_mod\n\ngo 1.21\n", encoding="utf-8")
        if driver_file is not None and driver_file.is_file():
            drv = driver_file.expanduser().resolve()
            dest_name = drv.name if drv.name.endswith("_test.go") else f"{drv.stem}_test.go"
            shutil.copyfile(drv, work / dest_name)
        cov_file = tpath / "cover.out"
        in_file = tpath / "input.bin"
        in_file.write_bytes(raw_in)
        argv = [go_bin, "test", "-race", "-covermode=atomic", f"-coverprofile={cov_file}", "-coverpkg=./..."]
        if go_test.strip():
            argv.extend(["-run", go_test.strip()])
        argv.append("./...")
        env = {**os.environ, "KRINEON_INPUT_FILE": str(in_file)}
        t0 = time.monotonic()
        proc = subprocess.run(argv, cwd=work, env=env, capture_output=True, timeout=max(2.0, timeout), check=False)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        out_txt = proc.stdout.decode("utf-8", "replace")
        err_txt = proc.stderr.decode("utf-8", "replace")
        combined = out_txt + "\n" + err_txt
        cov = parse_go_coverprofile(cov_file.read_text(encoding="utf-8", errors="replace"), work) if cov_file.is_file() else {
            "executedLines": {}, "lineHitCounts": {}, "branchHits": [], "fileCoveragePct": {}, "moduleLineCoveragePct": 0.0
        }
        race_hit = "WARNING: DATA RACE" in combined or "panic:" in combined
        return {
            "exitCode": proc.returncode,
            "elapsedMs": elapsed_ms,
            "stdoutTail": out_txt[-1000:],
            "stderrTail": err_txt[-2000:],
            "sanitizerDetected": race_hit,
            "sanitizerReport": combined[-600:] if race_hit else "",
            "calledFunctions": [],
            "errorHotSpots": [],
            **cov,
        }


def run_rust_cov_probe(
    driver_file: Path | None,
    source_root: Path | None,
    raw_in: bytes,
    *,
    cargo_test: str = "",
    parse_llvm_cov_fn: Callable[[dict[str, Any], Path], dict[str, Any]],
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run Rust standalone ``rustc -C instrument-coverage`` or ``cargo test --no-fail-fast`` with ``llvm-cov``."""
    llvm_profdata = shutil.which("llvm-profdata")
    llvm_cov = shutil.which("llvm-cov")

    # Mode 1: Cargo crate (`Cargo.toml` in source_root and `--cargo-test` or no standalone driver)
    if source_root is not None and (source_root / "Cargo.toml").is_file() and (cargo_test.strip() or driver_file is None):
        cargo = shutil.which("cargo")
        if not cargo:
            raise ValueError("`cargo` is required for Cargo crate Rust coverage probes")
        root = source_root.expanduser().resolve()
        with tempfile.TemporaryDirectory(prefix="krineon-rscov-") as tmp:
            tpath = Path(tmp)
            prof_pat = str(tpath / "probe-%p-%m.profraw")
            profdata = tpath / "probe.profdata"
            in_file = tpath / "input.bin"
            in_file.write_bytes(raw_in)
            env = {
                **os.environ,
                "RUSTFLAGS": (os.environ.get("RUSTFLAGS", "") + " -C instrument-coverage").strip(),
                "LLVM_PROFILE_FILE": prof_pat,
                "CARGO_TARGET_DIR": str(tpath / "target"),
                "KRINEON_INPUT_FILE": str(in_file),
            }
            argv = [cargo, "test", "--no-fail-fast"]
            if cargo_test.strip():
                argv.append(cargo_test.strip())
            t0 = time.monotonic()
            proc = subprocess.run(argv, cwd=root, env=env, capture_output=True, timeout=max(5.0, timeout), check=False)
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            out_txt = proc.stdout.decode("utf-8", "replace")
            err_txt = proc.stderr.decode("utf-8", "replace")
            res: dict[str, Any] = {
                "exitCode": proc.returncode,
                "elapsedMs": elapsed_ms,
                "stdoutTail": out_txt[-1000:],
                "stderrTail": err_txt[-2000:],
                "sanitizerDetected": ("panicked at" in err_txt or "panicked at" in out_txt or proc.returncode < 0),
                "sanitizerReport": (err_txt[-600:] or out_txt[-600:]) if ("panicked at" in err_txt or proc.returncode < 0) else "",
                "executedLines": {}, "lineHitCounts": {}, "branchHits": [], "calledFunctions": [], "errorHotSpots": [],
                "moduleLineCoveragePct": 0.0, "fileCoveragePct": {},
            }
            profraws = sorted(tpath.glob("*.profraw"))
            # Locate compiled test binaries in target/debug/deps
            test_bins = [p for p in (tpath / "target" / "debug" / "deps").glob("*") if p.is_file() and os.access(p, os.X_OK) and not p.suffix]
            if llvm_profdata and llvm_cov and profraws and test_bins:
                mp = subprocess.run([llvm_profdata, "merge", "-sparse", *[str(p) for p in profraws], "-o", str(profdata)], capture_output=True, check=False, timeout=15)
                if mp.returncode == 0 and profdata.is_file():
                    cmd = [llvm_cov, "export", str(test_bins[0]), *[f"--object={b}" for b in test_bins[1:8]], f"-instr-profile={profdata}"]
                    ep = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
                    if ep.returncode == 0 and ep.stdout.strip():
                        res.update(parse_llvm_cov_fn(json.loads(ep.stdout), root))
            return res

    # Mode 2: Standalone `.rs` micro-driver compiled with `rustc -C instrument-coverage`
    rustc = shutil.which("rustc")
    if not rustc or driver_file is None:
        raise ValueError("`rustc` and a `.rs` driver (or Cargo.toml + --cargo-test) are required for Rust probes")
    drv = driver_file.expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="krineon-rs-probe-") as tmp:
        tpath = Path(tmp)
        rs_bin = tpath / "probe_rs"
        profraw = tpath / "probe.profraw"
        profdata = tpath / "probe.profdata"
        cproc = subprocess.run(
            [rustc, "-g", "-C", "instrument-coverage", str(drv), "-o", str(rs_bin)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if cproc.returncode != 0 or not rs_bin.is_file():
            # Fallback to plain `-g` if host rustc lacks profiler runtime
            cproc = subprocess.run([rustc, "-g", str(drv), "-o", str(rs_bin)], capture_output=True, text=True, timeout=30, check=False)
            if cproc.returncode != 0 or not rs_bin.is_file():
                raise ValueError(f"rust probe compile failed: {cproc.stderr[-300:]}")
        t0 = time.monotonic()
        rproc = subprocess.run(
            [str(rs_bin)],
            input=raw_in,
            env={**os.environ, "LLVM_PROFILE_FILE": str(profraw)},
            capture_output=True,
            timeout=max(1.0, timeout),
            check=False,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        out_txt = rproc.stdout.decode("utf-8", "replace")
        err_txt = rproc.stderr.decode("utf-8", "replace")
        res = {
            "exitCode": rproc.returncode,
            "elapsedMs": elapsed_ms,
            "stdoutTail": out_txt[-1000:],
            "stderrTail": err_txt[-2000:],
            "sanitizerDetected": ("panicked at" in err_txt or rproc.returncode < 0),
            "sanitizerReport": err_txt[-600:] if ("panicked at" in err_txt or rproc.returncode < 0) else "",
            "executedLines": {}, "lineHitCounts": {}, "branchHits": [], "calledFunctions": [], "errorHotSpots": [],
            "moduleLineCoveragePct": 0.0, "fileCoveragePct": {},
        }
        if llvm_profdata and llvm_cov and profraw.is_file() and profraw.stat().st_size > 0:
            mp = subprocess.run([llvm_profdata, "merge", "-sparse", str(profraw), "-o", str(profdata)], capture_output=True, check=False, timeout=15)
            if mp.returncode == 0 and profdata.is_file():
                ep = subprocess.run([llvm_cov, "export", str(rs_bin), f"-instr-profile={profdata}"], capture_output=True, text=True, check=False, timeout=20)
                if ep.returncode == 0 and ep.stdout.strip():
                    cov_root = source_root.expanduser().resolve() if (source_root and source_root.is_dir()) else drv.parent
                    res.update(parse_llvm_cov_fn(json.loads(ep.stdout), cov_root))
        return res


def parse_kcov_serial_and_symbolize(
    serial_text: str,
    *,
    vmlinux: Path | None = None,
    source_root: Path | None = None,
    addr2line_fn: Callable[[Path, list[str]], list[tuple[str, str, int]]] | None = None,
) -> dict[str, Any]:
    """Extract ``[KRINEON_KCOV] 0x...`` kernel PCs from MicroVM serial output and symbolize via ``addr2line``."""
    pcs = list(dict.fromkeys(_KCOV_PC_RE.findall(serial_text)))
    executed: dict[str, set[int]] = {}
    line_hits: dict[str, dict[int, int]] = {}
    called_fns: dict[tuple[str, str], int] = {}
    root = source_root.expanduser().resolve() if (source_root is not None and source_root.is_dir()) else None

    resolved: list[tuple[str, str, int]] = []
    if pcs and vmlinux is not None and vmlinux.expanduser().resolve().is_file():
        vm_path = vmlinux.expanduser().resolve()
        if addr2line_fn is not None:
            resolved = addr2line_fn(vm_path, pcs)
        else:
            a2l = shutil.which("addr2line") or shutil.which("llvm-symbolizer")
            if a2l:
                proc = subprocess.run(
                    [a2l, "-e", str(vm_path), "-f", "-i", *pcs[:2000]],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                for i in range(0, len(lines) - 1, 2):
                    fn_name, loc = lines[i], lines[i + 1]
                    if ":" in loc and not loc.startswith("?"):
                        fp_raw, _, ln_raw = loc.rpartition(":")
                        ln_digits = re.match(r"(\d+)", ln_raw)
                        if ln_digits:
                            resolved.append((fn_name, fp_raw, int(ln_digits.group(1))))

    for fn_name, fp_raw, ln_no in resolved:
        rel = fp_raw
        if root is not None:
            try:
                rel = Path(fp_raw).resolve().relative_to(root).as_posix()
            except ValueError:
                rel = fp_raw.lstrip("/")
        executed.setdefault(rel, set()).add(ln_no)
        line_hits.setdefault(rel, {})[ln_no] = line_hits.setdefault(rel, {}).get(ln_no, 0) + 1
        called_fns[(fn_name, rel)] = called_fns.get((fn_name, rel), 0) + 1

    splat = _KASAN_SPLAT_RE.search(serial_text)
    return {
        "kcovPcCount": len(pcs),
        "executedLines": {k: sorted(v) for k, v in executed.items() if v},
        "lineHitCounts": line_hits,
        "branchHits": [],
        "calledFunctions": [{"name": fn, "filePath": fp, "count": cnt} for (fn, fp), cnt in sorted(called_fns.items())[:40]],
        "errorHotSpots": [],
        "sanitizerDetected": bool(splat),
        "sanitizerReport": serial_text[splat.start() : splat.start() + 600] if splat else "",
        "moduleLineCoveragePct": 0.0,
        "fileCoveragePct": {},
    }


def _send_tcp_turns(host: str, port: int, raw_in: bytes, *, timeout: float = 5.0) -> tuple[bytes, int]:
    """Send either raw bytes or a JSON array of binary protocol turns (`sendHex`/`sendBase64`/`sendText`)."""
    turns: list[dict[str, Any]] | None = None
    try:
        parsed = json.loads(raw_in.decode("utf-8"))
        if isinstance(parsed, list) and parsed and all(isinstance(x, dict) for x in parsed):
            turns = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("turns"), list):
            turns = parsed["turns"]
    except (UnicodeDecodeError, ValueError):
        pass

    received = bytearray()
    sent_count = 0
    with socket.create_connection((host, port), timeout=max(0.5, timeout)) as sock:
        sock.settimeout(max(0.5, timeout))
        if turns is not None:
            for turn in turns:
                if "sendHex" in turn:
                    payload = bytes.fromhex(str(turn["sendHex"]))
                elif "sendBase64" in turn:
                    payload = base64.b64decode(str(turn["sendBase64"]))
                elif "sendText" in turn:
                    payload = str(turn["sendText"]).encode("utf-8")
                else:
                    payload = b""
                if payload:
                    sock.sendall(payload)
                    sent_count += 1
                want = int(turn.get("recvBytes", 4096))
                if want > 0:
                    try:
                        chunk = sock.recv(want)
                        if chunk:
                            received.extend(chunk)
                    except (socket.timeout, TimeoutError):
                        pass
        else:
            if raw_in:
                sock.sendall(raw_in)
                sent_count = 1
            try:
                chunk = sock.recv(8192)
                if chunk:
                    received.extend(chunk)
            except (socket.timeout, TimeoutError):
                pass
    return bytes(received), sent_count


def run_tcp_server_probe(
    *,
    tcp_addr: str = "",
    server_cmd: tuple[str, ...] = (),
    source_root: Path | None = None,
    raw_in: bytes = b"",
    parse_llvm_cov_fn: Callable[[dict[str, Any], Path], dict[str, Any]] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Probe a binary-protocol TCP server (MongoDB/Redis/H2/gRPC) while harvesting server-side coverage."""
    if tcp_addr and not server_cmd:
        host, _, port_s = tcp_addr.rpartition(":")
        t0 = time.monotonic()
        reply, turns = _send_tcp_turns(host or "127.0.0.1", int(port_s), raw_in, timeout=timeout)
        return {
            "exitCode": 0,
            "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
            "stdoutTail": reply.decode("utf-8", "replace")[:1000],
            "stderrTail": f"tcp_turns={turns} reply_bytes={len(reply)}",
            "sanitizerDetected": False,
            "sanitizerReport": "",
            "executedLines": {}, "lineHitCounts": {}, "branchHits": [], "calledFunctions": [], "errorHotSpots": [],
            "moduleLineCoveragePct": 0.0, "fileCoveragePct": {},
        }

    if not server_cmd:
        raise ValueError("tcp probe requires --tcp-addr HOST:PORT or a tcp-server TargetSpec")

    with tempfile.TemporaryDirectory(prefix="krineon-tcp-probe-") as tmp:
        tpath = Path(tmp)
        v8_dir = tpath / "v8cov"
        v8_dir.mkdir(parents=True, exist_ok=True)
        profraw = tpath / "server.profraw"
        profdata = tpath / "server.profdata"

        # Pick an ephemeral free localhost port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])

        argv = [a.replace("{port}", str(port)) for a in server_cmd]
        env = {
            **os.environ,
            "PORT": str(port),
            "NODE_V8_COVERAGE": str(v8_dir),
            "LLVM_PROFILE_FILE": str(profraw),
        }
        cwd = str(source_root.expanduser().resolve()) if (source_root and source_root.is_dir()) else str(tpath)
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        reply = b""
        turns = 0
        t0 = time.monotonic()
        try:
            # Wait for port to accept connections
            deadline = time.monotonic() + min(10.0, max(2.0, timeout))
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.05)
            if ready:
                reply, turns = _send_tcp_turns("127.0.0.1", port, raw_in, timeout=min(timeout, 5.0))
        finally:
            # Graceful SIGTERM so Node V8 & LLVM atexit handlers flush coverage profiles!
            if proc.poll() is None:
                proc.terminate()
                try:
                    out_b, err_b = proc.communicate(timeout=4.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out_b, err_b = proc.communicate()
            else:
                out_b, err_b = proc.communicate()

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        err_txt = err_b.decode("utf-8", "replace")
        san_hit = bool(_SAN_HIT_RE.search(err_txt))
        cov = parse_v8_coverage_dir(v8_dir, source_root)
        if not cov["executedLines"] and parse_llvm_cov_fn and profraw.is_file() and profraw.stat().st_size > 0:
            llvm_profdata = shutil.which("llvm-profdata")
            llvm_cov = shutil.which("llvm-cov")
            if llvm_profdata and llvm_cov and Path(argv[0]).is_file():
                mp = subprocess.run([llvm_profdata, "merge", "-sparse", str(profraw), "-o", str(profdata)], capture_output=True, check=False, timeout=15)
                if mp.returncode == 0 and profdata.is_file():
                    ep = subprocess.run([llvm_cov, "export", argv[0], f"-instr-profile={profdata}"], capture_output=True, text=True, check=False, timeout=20)
                    if ep.returncode == 0 and ep.stdout.strip():
                        cov_root = source_root.expanduser().resolve() if (source_root and source_root.is_dir()) else tpath
                        cov = parse_llvm_cov_fn(json.loads(ep.stdout), cov_root)
        return {
            "exitCode": 0 if (not san_hit and turns > 0) else (proc.returncode if proc.returncode is not None else 1),
            "elapsedMs": elapsed_ms,
            "stdoutTail": reply.decode("utf-8", "replace")[:1000] or out_b.decode("utf-8", "replace")[-1000:],
            "stderrTail": err_txt[-2000:],
            "sanitizerDetected": san_hit,
            "sanitizerReport": err_txt[-600:] if san_hit else "",
            "calledFunctions": [],
            "errorHotSpots": [],
            **cov,
        }


def run_compose_probe(
    *,
    compose_file: Path,
    source_root: Path | None,
    raw_in: bytes,
    target_url: str = "",
    tcp_addr: str = "",
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Boot a disposable multi-service ``docker-compose`` stack, run the probe, and harvest server coverage."""
    docker = shutil.which("docker")
    if not docker:
        raise ValueError("`docker` with `docker compose` is required for --compose-file multi-service probes")
    cfile = compose_file.expanduser().resolve()
    if not cfile.is_file():
        raise ValueError(f"--compose-file not found: {cfile}")

    with tempfile.TemporaryDirectory(prefix="krineon-compose-") as tmp:
        cov_dir = Path(tmp) / "cov"
        cov_dir.mkdir(parents=True, exist_ok=True)
        proj = f"krineon_{int(time.time())}_{os.getpid()}"
        env = {
            **os.environ,
            "KRINEON_COVERAGE_DIR": str(cov_dir),
            "NODE_V8_COVERAGE": "/krineon-cov",
            "LLVM_PROFILE_FILE": "/krineon-cov/probe.profraw",
        }
        up = subprocess.run(
            [docker, "compose", "-p", proj, "-f", str(cfile), "up", "-d"],
            cwd=cfile.parent,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(10.0, timeout),
        )
        if up.returncode != 0:
            raise ValueError(f"docker compose up failed: {up.stderr[-400:]}")
        t0 = time.monotonic()
        stdout_tail = ""
        stderr_tail = ""
        try:
            if tcp_addr:
                host, _, port_s = tcp_addr.rpartition(":")
                rep, _ = _send_tcp_turns(host or "127.0.0.1", int(port_s), raw_in, timeout=min(timeout, 10.0))
                stdout_tail = rep.decode("utf-8", "replace")[:1000]
            elif target_url:
                import urllib.request

                req = urllib.request.Request(target_url, data=raw_in or None, method="POST" if raw_in else "GET")
                with urllib.request.urlopen(req, timeout=min(timeout, 10.0)) as resp:
                    stdout_tail = resp.read(2048).decode("utf-8", "replace")
        except Exception as exc:
            stderr_tail = str(exc)
        finally:
            subprocess.run(
                [docker, "compose", "-p", proj, "-f", str(cfile), "down", "-v", "--remove-orphans"],
                cwd=cfile.parent,
                env=env,
                capture_output=True,
                check=False,
                timeout=30,
            )
        cov = parse_v8_coverage_dir(cov_dir, source_root)
        return {
            "exitCode": 0 if not stderr_tail else 1,
            "elapsedMs": round((time.monotonic() - t0) * 1000.0, 2),
            "stdoutTail": stdout_tail,
            "stderrTail": stderr_tail,
            "sanitizerDetected": False,
            "sanitizerReport": "",
            "calledFunctions": [],
            "errorHotSpots": [],
            **cov,
        }
