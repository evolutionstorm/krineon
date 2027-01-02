"""Fast Target-State Microscope (`krineon probe`) for sub-2-second hypothesis testing (P1-2).

Compiles (with content-addressed caching) an AI-authored micro-driver or pinned target with
``-fprofile-instr-generate -fcoverage-mapping`` (plus optional sanitizer telemetry), executes
an AI-crafted input in <2s, and returns exact line hits, branch hits (entered vs. unreached),
called functions, watched line hit counts, and sanitizer output persisted into ``store/krineon.db``.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.fuzz_build import _target_build, _write_shim_dir, run_group
from krineon.discovery.probe_polyglot import (
    build_kcov_wrapped_reproducer,
    parse_kcov_serial_and_symbolize,
    parse_v8_coverage_dir,
    run_compose_probe,
    run_go_cov_probe,
    run_js_v8_probe,
    run_prebuilt_llvm_cov_probe,
    run_rust_cov_probe,
    run_tcp_server_probe,
)
from krineon.kernel import ExecutionRequest, IngressSpec, KernelError, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.drivers.http_lab import build_request, exchange, lab_sender, wait_ready
from krineon.kernel.drivers.server import running_server
from krineon.runtime.trace import record_trace
from krineon.sdk import RUNTIME_SRC_PATH, SDK_DIR, sdk_compile_flags
from krineon.store import CampaignStore

_FUZZ_ENTRY_RE = re.compile(r"\bLLVMFuzzerTestOneInput\s*\(")
_CUSTOM_MUTATOR_RE = re.compile(r"\bLLVMFuzzerCustom(?:Mutator|CrossOver)\s*\(")
_STANDALONE_FUZZ_MAIN = r"""
#ifndef KRINEON_LIBFUZZER_NATIVE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int main(void) {
    size_t cap = 65536, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return 0;
    for (;;) {
        if (len == cap) {
            cap *= 2;
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); return 0; }
            buf = nb;
        }
        size_t got = fread(buf + len, 1, cap - len, stdin);
        len += got;
        if (got == 0) break;
    }
    int rc = LLVMFuzzerTestOneInput(buf, len);
    free(buf);
    return rc;
}
#endif
"""

_BRANCH_PRED_RE = re.compile(r"^(?:if|else\s+if|while|for|switch)\s*\((.+)\)")
_FIELD_REF_RE = re.compile(r"\b([A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*)\b")
_SAN_HIT_RE = re.compile(r"(?:ERROR:\s*(?:AddressSanitizer|MemorySanitizer|ThreadSanitizer|UndefinedBehaviorSanitizer)|runtime error:|WARNING:\s*ThreadSanitizer)")
_MAIN_RE = re.compile(r"\bint\s+main\s*\(")
_WATCH_RE = re.compile(r"^(.+):(\d+)$")
_FRAMING_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "x-forwarded-host",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-original-url",
        "x-rewrite-url",
        "forwarded",
    }
)
_HTTP_HEADER_LINE_RE = re.compile(r"^([A-Za-z0-9-]+)\s*:", re.MULTILINE)
_HEADER_DIFF_TEXT_RE = re.compile(
    r"(?:duplicate[\s_-]+header|framing[\s_-]+permissive|header[\s_-]+precedence|"
    r"multiple\s+(?:content-length|transfer-encoding|host)\b|\b(?:cl\.te|te\.cl|te\.te)\b)",
    re.IGNORECASE,
)


def detect_http_header_differential(
    raw_input: bytes,
    stdout_tail: str,
    stderr_tail: str,
    *,
    mode: str,
) -> tuple[bool, list[str]]:
    """Detect duplicate-header / framing permissiveness on standalone probes so Krineon nudges `--compose-file`."""
    if mode == "compose-multi-tier":
        return False, []
    reasons: list[str] = []
    text = raw_input.decode("utf-8", "replace")
    # 1. Raw HTTP request block inspection (duplicate framing/routing headers or CL + TE)
    head = text.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
    counts: dict[str, int] = {}
    for m in _HTTP_HEADER_LINE_RE.finditer(head):
        hk = m.group(1).strip().lower()
        if hk in _FRAMING_HEADERS:
            counts[hk] = counts.get(hk, 0) + 1
    for hk, cnt in sorted(counts.items()):
        if cnt >= 2:
            reasons.append(f"duplicate HTTP header `{hk}` ({cnt}x) in standalone probe input")
    if counts.get("content-length", 0) >= 1 and counts.get("transfer-encoding", 0) >= 1:
        reasons.append("simultaneous `Content-Length` and `Transfer-Encoding` headers in standalone probe input")
    # 2. JSON plan inspection (steps/turns with duplicate header keys or CL+TE)
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            candidates: list[Any] = [doc]
            for k in ("steps", "turns"):
                if isinstance(doc.get(k), list):
                    candidates.extend(doc[k])
            for item in candidates:
                if not isinstance(item, dict):
                    continue
                hdrs = item.get("headers")
                if isinstance(hdrs, dict):
                    low_keys = [str(k).strip().lower() for k in hdrs.keys()]
                    if "content-length" in low_keys and "transfer-encoding" in low_keys:
                        reasons.append("simultaneous `Content-Length` and `Transfer-Encoding` in JSON probe step")
                    for hk in _FRAMING_HEADERS:
                        if low_keys.count(hk) >= 2:
                            reasons.append(f"duplicate `{hk}` header in JSON probe step")
                elif isinstance(hdrs, list):
                    low_keys = [str(pair[0]).strip().lower() for pair in hdrs if isinstance(pair, (list, tuple)) and pair]
                    for hk in _FRAMING_HEADERS:
                        if low_keys.count(hk) >= 2:
                            reasons.append(f"duplicate `{hk}` header ({low_keys.count(hk)}x) in JSON header list")
                    if "content-length" in low_keys and "transfer-encoding" in low_keys:
                        reasons.append("simultaneous `Content-Length` and `Transfer-Encoding` in JSON header list")
    # 3. Output signal inspection (driver/server logged duplicate-header / framing permissiveness)
    out_match = _HEADER_DIFF_TEXT_RE.search(f"{stdout_tail}\n{stderr_tail}")
    if out_match:
        reasons.append(f"probe output indicated HTTP framing/header differential (`{out_match.group(0)}`)")
    dedup = list(dict.fromkeys(reasons))
    return bool(dedup), dedup
_FF_COUNTER_RE = re.compile(
    r"\b(uint16_t|uint32_t|int32_t|unsigned\s+short|unsigned\s+int)\s+"
    r"([A-Za-z_]\w*(?:id|seq|gen|epoch|refcount|ref_count|refs|counter|cnt|idx|next_id|stream_id)\w*)\s*=\s*0\s*;"
)
_IO_FAULT_WRAPPER_SRC = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
extern ssize_t __real_read(int, void *, size_t);
extern ssize_t __real_write(int, const void *, size_t);
extern ssize_t __real_recv(int, void *, size_t, int);
extern ssize_t __real_send(int, const void *, size_t, int);
extern int __real_open(const char *, int, ...);
extern int __real_openat(int, const char *, int, ...);
extern int __real_accept(int, struct sockaddr *, socklen_t *);
extern int __real_clock_gettime(clockid_t, struct timespec *);
static int kr_p_seq = 0;
static int kr_p_fail_at(void) { const char *e = getenv("KRINEON_IO_FAULT_SEQ"); return (e && e[0]) ? atoi(e) : 1; }
static int kr_p_mode(void) { const char *e = getenv("KRINEON_IO_FAULT_MODE"); return (e && e[0]) ? atoi(e) : 0; }
static int kr_p_hit(void) { int target = kr_p_fail_at(); return target > 0 && (++kr_p_seq == target); }
ssize_t __wrap_read(int fd, void *buf, size_t n) {
    if (fd > 2 && kr_p_hit()) {
        int m = kr_p_mode();
        if (m == 0 && n > 1) return __real_read(fd, buf, 1);
        if (m == 1) { errno = EINTR; return -1; }
        if (m == 2) { errno = EAGAIN; return -1; }
    }
    return __real_read(fd, buf, n);
}
ssize_t __wrap_write(int fd, const void *buf, size_t n) {
    if (fd > 2 && kr_p_hit()) {
        int m = kr_p_mode();
        if (m == 0 && n > 1) return __real_write(fd, buf, 1);
        if (m == 1) { errno = EINTR; return -1; }
        if (m == 2) { errno = EAGAIN; return -1; }
    }
    return __real_write(fd, buf, n);
}
ssize_t __wrap_recv(int fd, void *buf, size_t n, int flags) {
    if (kr_p_hit()) {
        int m = kr_p_mode();
        if (m == 0 && n > 1) return __real_recv(fd, buf, 1, flags);
        if (m == 1) { errno = EINTR; return -1; }
        if (m == 2) { errno = EAGAIN; return -1; }
    }
    return __real_recv(fd, buf, n, flags);
}
ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    if (kr_p_hit()) {
        int m = kr_p_mode();
        if (m == 0 && n > 1) return __real_send(fd, buf, 1, flags);
        if (m == 1) { errno = EINTR; return -1; }
        if (m == 2) { errno = EAGAIN; return -1; }
    }
    return __real_send(fd, buf, n, flags);
}
int __wrap_open(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap); }
    if (kr_p_hit() && kr_p_mode() == 3) { errno = EMFILE; return -1; }
    return (flags & O_CREAT) ? __real_open(p, flags, mode) : __real_open(p, flags);
}
int __wrap_openat(int dirfd, const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap); }
    if (kr_p_hit() && kr_p_mode() == 3) { errno = EMFILE; return -1; }
    return (flags & O_CREAT) ? __real_openat(dirfd, p, flags, mode) : __real_openat(dirfd, p, flags);
}
int __wrap_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    if (kr_p_hit()) { errno = (kr_p_mode() == 3) ? EMFILE : EINTR; return -1; }
    return __real_accept(fd, addr, len);
}
int __wrap_clock_gettime(clockid_t clk, struct timespec *tp) {
    int rc = __real_clock_gettime(clk, tp);
    if (rc == 0 && tp && kr_p_hit()) {
        int m = kr_p_mode();
        if (m == 4 && clk == CLOCK_REALTIME) tp->tv_sec -= 3600;
        else if (m == 5 && clk == CLOCK_REALTIME) tp->tv_sec += 86400;
    }
    return rc;
}
"""
_IO_FAULT_WRAP_FLAGS = [
    "-DKRINEON_IO_FAULT_INJECT=1",
    "-Wl,--wrap=read",
    "-Wl,--wrap=write",
    "-Wl,--wrap=recv",
    "-Wl,--wrap=send",
    "-Wl,--wrap=open",
    "-Wl,--wrap=openat",
    "-Wl,--wrap=accept",
    "-Wl,--wrap=clock_gettime",
]


def _apply_fast_forward_transform(cov_src: Path) -> list[str]:
    """White-box counter fast-forwarding: seed counter/id/epoch/refcount initializers at MAX-16 in a shadow copy."""
    patched: list[str] = []
    for p in sorted(cov_src.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            continue
        if p.name.startswith("krineon_"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        def _repl(m: re.Match[str]) -> str:
            ty, name = m.group(1), m.group(2)
            val = "0xfff0u" if ("16" in ty or "short" in ty) else ("0x7ffffff0" if ty == "int32_t" else "0xfffffff0u")
            patched.append(f"{p.relative_to(cov_src).as_posix()}:{name}={val}")
            return f"{ty} {name} = {val};"

        new_text = _FF_COUNTER_RE.sub(_repl, text)
        if new_text != text:
            p.write_text(new_text, encoding="utf-8")
    return patched


def _host_supports_m32(clang: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="krineon-m32-") as tmp:
        c = Path(tmp) / "t.c"
        out = Path(tmp) / "t"
        c.write_text("#include <stdint.h>\nint main(void){return (int)sizeof(void*)==4?0:1;}\n", encoding="utf-8")
        proc = subprocess.run([clang, "-m32", str(c), "-o", str(out)], capture_output=True, check=False)
        return proc.returncode == 0 and out.is_file()


def _extract_state_fields(predicate: str) -> list[str]:
    return sorted(set(_FIELD_REF_RE.findall(predicate)))[:8]


def _library_c_sources(root: Path, *, exclude: Path | None = None) -> list[Path]:
    out: list[Path] = []
    ex_res = exclude.resolve() if exclude is not None else None
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if ex_res is not None and path.resolve() == ex_res:
            continue
        if path.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx"}:
            continue
        rel = path.relative_to(root)
        low = {p.lower() for p in rel.parts}
        if is_cleanroom_excluded(rel, exclude_markdown=True) or low & {"test", "tests", "example", "examples", "fuzz", "bench", "benches"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:131072]
        except OSError:
            continue
        if not _MAIN_RE.search(text):
            out.append(path)
    return out


def _parse_llvm_cov_export(
    doc: dict[str, Any],
    src_root: Path,
) -> dict[str, Any]:
    """Extract executed lines, branch hits, called functions, and module line coverage % from ``llvm-cov export``."""
    executed_lines: dict[str, list[int]] = {}
    line_hits: dict[str, dict[int, int]] = {}
    branch_hits: list[dict[str, Any]] = []
    file_cov_pct: dict[str, float] = {}
    called_functions: list[dict[str, Any]] = []
    error_hot_spots: list[dict[str, Any]] = []
    total_inst_lines = 0
    total_exec_lines = 0

    root_res = src_root.resolve()
    err_ret_re = re.compile(r"\b(?:return\s+(?:-1|NULL|nullptr|false|0\s*;)|goto\s+(?:err|fail|cleanup|out)\w*)")

    for datum in doc.get("data") or ():
        for fn in datum.get("functions") or ():
            cnt = int(fn.get("count") or 0)
            if cnt <= 0:
                continue
            fn_name = str(fn.get("name") or "")
            fnames = fn.get("filenames") or []
            rel = ""
            if fnames:
                try:
                    rel = Path(str(fnames[0])).resolve().relative_to(root_res).as_posix()
                except ValueError:
                    rel = Path(str(fnames[0])).name
            if fn_name and not fn_name.startswith("__"):
                called_functions.append({"name": fn_name, "filePath": rel, "count": cnt})

        for fobj in datum.get("files") or ():
            fpath = Path(str(fobj.get("filename") or ""))
            if not fpath.is_file() or fpath.name.startswith("krineon_harness."):
                continue
            try:
                rel = fpath.resolve().relative_to(root_res).as_posix()
            except ValueError:
                rel = fpath.name
            lines_txt = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
            lmax: dict[int, int] = {}
            cur_ln, cur_cnt, cur_has = 1, 0, False
            for seg in fobj.get("segments") or ():
                if len(seg) < 5:
                    continue
                sln, cnt, has_cnt = int(seg[0]), int(seg[2]), bool(seg[3])
                if cur_has:
                    for fill in range(cur_ln, sln):
                        lmax[fill] = max(lmax.get(fill, 0), cur_cnt)
                if has_cnt:
                    lmax[sln] = max(lmax.get(sln, 0), cnt)
                cur_ln, cur_cnt, cur_has = sln, cnt, has_cnt

            if not lmax:
                continue
            exec_lns = sorted(ln for ln, c in lmax.items() if c > 0)
            executed_lines[rel] = exec_lns
            line_hits[rel] = lmax
            total_inst_lines += len(lmax)
            total_exec_lines += len(exec_lns)
            file_cov_pct[rel] = round(100.0 * len(exec_lns) / len(lmax), 1)

            for ln in sorted(lmax):
                if ln > len(lines_txt):
                    continue
                src_line = lines_txt[ln - 1].strip()
                hits = lmax[ln]
                if hits > 0 and err_ret_re.search(src_line):
                    error_hot_spots.append({"filePath": rel, "line": ln, "hits": hits, "code": src_line[:120]})
                if hits > 0 and _BRANCH_PRED_RE.match(src_line):
                    body_hits = next(
                        (lmax[c] for c in range(ln + 1, min(len(lines_txt), ln + 4) + 1) if c in lmax),
                        hits,
                    )
                    branch_hits.append(
                        {
                            "filePath": rel,
                            "line": ln,
                            "predicate": src_line[:160],
                            "enteringHits": hits,
                            "passedHits": body_hits,
                            "unreachedBody": body_hits == 0,
                            "stateFields": _extract_state_fields(src_line),
                        }
                    )

    called_functions.sort(key=lambda item: (-item["count"], item["name"]))
    error_hot_spots.sort(key=lambda item: (-item["hits"], item["filePath"], item["line"]))
    pct = round(100.0 * total_exec_lines / total_inst_lines, 1) if total_inst_lines else 0.0
    return {
        "executedLines": executed_lines,
        "lineHitCounts": line_hits,
        "branchHits": branch_hits[:60],
        "calledFunctions": called_functions[:40],
        "errorHotSpots": error_hot_spots[:15],
        "moduleLineCoveragePct": pct,
        "fileCoveragePct": file_cov_pct,
    }


def _has_binary_link_artifact(link_args: tuple[str, ...]) -> bool:
    """Return True when ``link_args`` already supplies prebuilt .a/.o/.so/.dylib archives or objects."""
    for arg in link_args:
        tok = arg.strip()
        if not tok or tok.startswith("-"):
            continue
        low = tok.lower()
        if low.endswith((".a", ".o", ".so", ".dylib")) or ".so." in low:
            return True
    return False


def _resolve_link_args(link_args: tuple[str, ...], source_root: Path | None) -> list[str]:
    """Resolve relative .a/.o/.so paths against ``source_root`` so cached builds link cleanly."""
    out: list[str] = []
    for arg in link_args:
        tok = arg.strip()
        if not tok:
            continue
        if not tok.startswith("-") and source_root is not None:
            p = Path(tok)
            if not p.is_absolute():
                cand = (source_root / p).resolve()
                if cand.exists():
                    out.append(str(cand))
                    continue
        out.append(tok)
    return out


def _resolve_explicit_sources(source_files: tuple[str, ...], base_dir: Path) -> list[Path]:
    out: list[Path] = []
    for raw in source_files:
        tok = raw.strip()
        if not tok:
            continue
        p = Path(tok)
        cand = p.expanduser().resolve() if p.is_absolute() else (base_dir / p).resolve()
        if not cand.is_file():
            raise ValueError(f"--source-file not found: {raw!r} (looked at {cand})")
        out.append(cand)
    return out


def _build_cached_probe_binary(
    cache_root: Path,
    *,
    source_root: Path | None,
    driver_file: Path | None,
    spec: TargetSpec | None,
    kernel: ProofKernel | None,
    cflags: tuple[str, ...],
    link_args: tuple[str, ...],
    source_files: tuple[str, ...] = (),
    sanitizer: str,
    oom_inject: bool = False,
    io_fault: bool = False,
    sched_fuzz: bool = False,
    arch_32: bool = False,
    fast_forward: bool = False,
) -> tuple[Path | None, Path | None, str, dict[str, Any]]:
    """Compile and cache an ``llvm-cov`` instrumented binary for sub-2-second repeat probes."""
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    if not clang:
        return None, None, "clang is not installed", {}

    meta: dict[str, Any] = {"fastForwardSites": [], "arch32Mode": "", "nativeFuzzerEntry": False, "hasCustomMutator": False}
    use_m32 = False
    if arch_32:
        use_m32 = _host_supports_m32(clang)
        meta["arch32Mode"] = "native-m32" if use_m32 else "simulated-cap"

    resolved_links = _resolve_link_args(link_args, source_root)
    hasher = hashlib.sha256()
    hasher.update(
        f"san={sanitizer}|cflags={cflags}|link={resolved_links}|srcs={source_files}|oom={oom_inject}|io={io_fault}|sched={sched_fuzz}|m32={use_m32}|a32={arch_32}|ff={fast_forward}".encode("utf-8")
    )
    if spec is not None:
        hasher.update(spec.canonical_sha256().encode("utf-8"))
    if driver_file is not None and driver_file.is_file():
        hasher.update(driver_file.read_bytes())
    if source_root is not None and source_root.is_dir():
        for p in sorted(source_root.rglob("*"))[:120]:
            if p.is_file() and not p.is_symlink() and p.suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
                rel = p.relative_to(source_root)
                if not is_cleanroom_excluded(rel, exclude_markdown=True):
                    hasher.update(rel.as_posix().encode("utf-8"))
                    hasher.update(str(p.stat().st_mtime_ns).encode("utf-8"))
    key = hasher.hexdigest()[:16]
    bdir = cache_root / f"probe-{key}"
    cov_src = bdir / "src"
    cov_out = bdir / "out"
    cov_bin = cov_out / "target"
    meta_file = bdir / "meta.json"
    if cov_bin.is_file() and cov_src.is_dir():
        if meta_file.is_file():
            try:
                meta.update(json.loads(meta_file.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                pass
        return cov_bin, cov_src, "", meta

    bdir.mkdir(parents=True, exist_ok=True)
    cov_out.mkdir(parents=True, exist_ok=True)
    san_flags: list[str] = []
    if sanitizer == "address":
        san_flags = ["-fsanitize=address"]
    elif sanitizer == "undefined":
        san_flags = ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"]
    elif sanitizer == "thread":
        san_flags = ["-fsanitize=thread", "-pthread"]
    arch_flags = ["-m32"] if use_m32 else (["-DKRINEON_ARCH_32_SIM=1"] if arch_32 else [])
    ff_flags = ["-DKRINEON_FAST_FORWARD=1"] if fast_forward else []

    if driver_file is not None and driver_file.is_file():
        if not cov_src.exists():
            if source_root is not None and source_root.is_dir():
                shutil.copytree(source_root, cov_src, ignore=shutil.ignore_patterns(".git", "build", "target", ".venv"))
            else:
                cov_src.mkdir(parents=True, exist_ok=True)
        if fast_forward:
            meta["fastForwardSites"] = _apply_fast_forward_transform(cov_src)
        drv_dst = cov_src / f"krineon_probe_driver{driver_file.suffix or '.c'}"
        drv_text = driver_file.read_text(encoding="utf-8", errors="replace")
        has_fuzz_entry = bool(_FUZZ_ENTRY_RE.search(drv_text)) and not bool(_MAIN_RE.search(drv_text))
        meta["nativeFuzzerEntry"] = has_fuzz_entry
        meta["hasCustomMutator"] = bool(_CUSTOM_MUTATOR_RE.search(drv_text))
        drv_dst.write_text(drv_text + (_STANDALONE_FUZZ_MAIN if has_fuzz_entry else ""), encoding="utf-8")
        # P0-B: When --link provides prebuilt .a/.o/.so archives or explicit --source-file units are given,
        # NEVER dump every unrelated translation unit from the repo onto clang's command line!
        if source_files:
            lib_srcs = _resolve_explicit_sources(source_files, cov_src)
        elif _has_binary_link_artifact(link_args):
            lib_srcs = []
        else:
            lib_srcs = _library_c_sources(cov_src, exclude=drv_dst)
        all_srcs = [drv_dst, *lib_srcs]
        sdk_flags, needs_rt = sdk_compile_flags(oom_inject=oom_inject, io_faults=io_fault, sched_fuzz=sched_fuzz)
        if needs_rt:
            rt_dst = cov_src / "krineon_fuzz_runtime.c"
            shutil.copy2(RUNTIME_SRC_PATH, rt_dst)
            all_srcs.append(rt_dst)
        has_cpp = any(p.suffix.lower() in {".cc", ".cpp", ".cxx"} for p in all_srcs)
        cc = (clangxx or clang) if has_cpp else clang
        includes = [f"-I{cov_src / d}" for d in (".", "include", "src") if (cov_src / d).is_dir()]
        extra = (["-std=c++17", "-lstdc++"] if has_cpp else []) + arch_flags + ff_flags + sdk_flags + list(cflags) + resolved_links
        cmd = [
            cc,
            "-O0",
            "-g",
            "-fprofile-instr-generate",
            "-fcoverage-mapping",
            *san_flags,
            *includes,
            *(str(p) for p in all_srcs),
            *extra,
            "-o",
            str(cov_bin),
            "-lm",
        ]
        rc, log = run_group(cmd, cwd=cov_src, env=os.environ.copy(), timeout=45, log_path=bdir / "compile.log")
        if rc != 0 or not cov_bin.is_file():
            return None, cov_src, f"probe driver compile failed: {' '.join(log.split())[-300:]}", meta
        meta_file.write_text(json.dumps(meta), encoding="utf-8")
        return cov_bin, cov_src, "", meta

    if spec is not None and kernel is not None and spec.kind == TargetKind.GIT_BUILD:
        if not cov_src.exists():
            kernel._materialize_source(spec, cov_src)
        if fast_forward:
            meta["fastForwardSites"] = _apply_fast_forward_transform(cov_src)
        shim_root = bdir / "shim-root"
        shim_root.mkdir(exist_ok=True)
        shim_dir = _write_shim_dir(
            shim_root,
            {
                "cc": clang,
                "cxx": clangxx or clang,
                "driver": "",
                "compile": ["-O0", "-g", "-fprofile-instr-generate", "-fcoverage-mapping", *san_flags, *arch_flags, *ff_flags, "-Wno-error", "-Wno-unused-command-line-argument"],
                "link": ["-fprofile-instr-generate", *san_flags, *arch_flags],
                "strip_sanitizers": sanitizer == "none",
            },
        )
        try:
            _target_build(spec, kernel, cov_src, cov_out, shim_dir)
        except Exception as exc:
            return None, cov_src, f"probe build failed: {exc}", meta
        if cov_bin.is_file():
            meta_file.write_text(json.dumps(meta), encoding="utf-8")
            return cov_bin, cov_src, "", meta
        return None, cov_src, "probe build did not produce {out}/target", meta

    return None, None, "probe requires --spec-id or --driver", meta


def _run_python_probe(
    script_path: Path,
    src_root: Path,
    input_bytes: bytes,
    *,
    timeout: float,
) -> dict[str, Any]:
    """Execute a Python target under stdlib ``trace`` to capture exact line execution hits."""
    # v3.0 Case Study 2 self-hardening: launch with `-P -s` (PYTHONSAFEPATH=1, no user site-packages,
    # no "" / script dir at sys.path[0]) + isolated `cwd=tmp` so untrusted archives/repos containing
    # shadowing struct.py / json.py / trace.py / sitecustomize.py can NEVER hijack Krineon's probe wrapper.
    # Append src_root AFTER stdlib so legitimate project imports still work without shadowing stdlib.
    wrapper = (
        "import json, pathlib, runpy, sys, trace\n"
        "target = sys.argv[1]; out_path = sys.argv[2]; in_path = sys.argv[3]; src_root = sys.argv[4]\n"
        "sys.path = [p for p in sys.path if p not in ('', '.')]\n"
        "if src_root and src_root not in sys.path:\n"
        "    sys.path.append(src_root)\n"
        "sys.argv = [target, in_path]\n"
        "t = trace.Trace(count=1, trace=0)\n"
        "err = ''\n"
        "rc = 0\n"
        "try:\n"
        "    t.runfunc(runpy.run_path, target, run_name='__main__')\n"
        "except SystemExit as se:\n"
        "    rc = se.code if isinstance(se.code, int) else (0 if se.code is None else 1)\n"
        "except Exception as exc:\n"
        "    err = f'{type(exc).__name__}: {exc}'\n"
        "    rc = 1\n"
        "res = t.results()\n"
        "counts = {}\n"
        "for (fn, ln), cnt in res.counts.items():\n"
        "    counts.setdefault(fn, {})[str(ln)] = cnt\n"
        "pathlib.Path(out_path).write_text(json.dumps({'counts': counts, 'error': err, 'exitCode': rc}))\n"
        "sys.exit(rc)\n"
    )
    with tempfile.TemporaryDirectory(prefix="krineon-pyprobe-") as tmp:
        out_json = Path(tmp) / "trace.json"
        in_file = Path(tmp) / "input.bin"
        in_file.write_bytes(input_bytes)
        started = time.monotonic()
        py_bin = shutil.which("python3") or "python3"
        safe_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME"}
        }
        safe_env["PYTHONSAFEPATH"] = "1"
        safe_env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [py_bin, "-P", "-s", "-c", wrapper, str(script_path), str(out_json), str(in_file), str(src_root.resolve())],
            cwd=tmp,
            env=safe_env,
            input=input_bytes,
            capture_output=True,
            timeout=max(1.0, timeout),
            check=False,
        )
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        executed: dict[str, list[int]] = {}
        line_hits: dict[str, dict[int, int]] = {}
        branch_hits: list[dict[str, Any]] = []
        err_msg = ""
        root_res = src_root.resolve()
        if out_json.is_file():
            doc = json.loads(out_json.read_text(encoding="utf-8"))
            err_msg = str(doc.get("error") or "")
            for fn, cmap in (doc.get("counts") or {}).items():
                try:
                    rel = Path(fn).resolve().relative_to(root_res).as_posix()
                except ValueError:
                    continue
                hits = {int(k): int(v) for k, v in cmap.items() if int(v) > 0}
                if hits:
                    executed[rel] = sorted(hits)
                    line_hits[rel] = hits
                    lines_txt = (root_res / rel).read_text(encoding="utf-8", errors="replace").splitlines()
                    for ln in sorted(hits):
                        if 1 <= ln <= len(lines_txt):
                            st = lines_txt[ln - 1].strip()
                            if st.startswith(("if ", "elif ", "while ", "for ")):
                                body_h = next((hits.get(c, 0) for c in range(ln + 1, min(len(lines_txt), ln + 3) + 1)), 0)
                                branch_hits.append(
                                    {
                                        "filePath": rel,
                                        "line": ln,
                                        "predicate": st[:160],
                                        "enteringHits": hits[ln],
                                        "passedHits": body_h,
                                        "unreachedBody": body_h == 0,
                                        "stateFields": _extract_state_fields(st),
                                    }
                                )
        return {
            "exitCode": proc.returncode,
            "elapsedMs": elapsed_ms,
            "stdoutTail": proc.stdout.decode("utf-8", "replace")[-1000:],
            "stderrTail": (proc.stderr.decode("utf-8", "replace") + ("\n" + err_msg if err_msg else ""))[-1000:],
            "sanitizerDetected": bool(err_msg),
            "sanitizerReport": err_msg[:400],
            "executedLines": executed,
            "lineHitCounts": line_hits,
            "branchHits": branch_hits[:40],
            "calledFunctions": [],
            "errorHotSpots": [],
            "moduleLineCoveragePct": 0.0,
            "fileCoveragePct": {},
        }


def run_probe(
    store: CampaignStore,
    kernel: ProofKernel | None = None,
    *,
    spec_id: str = "",
    driver_file: Path | None = None,
    source_root: Path | None = None,
    input_bytes: bytes = b"",
    input_file: Path | None = None,
    cflags: tuple[str, ...] = (),
    link_args: tuple[str, ...] = (),
    source_files: tuple[str, ...] = (),
    watch_lines: tuple[str, ...] = (),
    sanitizer: str = "none",
    oom_inject: bool = False,
    io_fault: bool = False,
    io_fault_seq: int = 1,
    io_fault_mode: int = 0,
    sched_fuzz: bool = False,
    arch_32: bool = False,
    fast_forward: bool = False,
    soak_ops: int = 0,
    export_wire: Path | None = None,
    exec_bin: Path | None = None,
    exec_args: tuple[str, ...] = (),
    cargo_test: str = "",
    go_test: str = "",
    microvm_spec: str = "",
    vmlinux: Path | None = None,
    tcp_addr: str = "",
    server_cmd: tuple[str, ...] = (),
    compose_file: Path | None = None,
    target_url: str = "",
    question_id: str = "",
    actor: str = "ai",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run a fast target-state microscope probe and persist ``PRB-*`` into ``store/krineon.db``."""
    raw_in = input_file.read_bytes() if (input_file is not None and input_file.is_file()) else input_bytes
    spec: TargetSpec | None = kernel.registry.get(spec_id) if (spec_id and kernel is not None) else None
    src_root = source_root.expanduser().resolve() if source_root is not None else (
        Path(spec.source_uri).expanduser().resolve() if (spec is not None and spec.kind == TargetKind.GIT_BUILD and Path(spec.source_uri).is_dir()) else None
    )

    started = time.monotonic()
    trace_data: dict[str, Any] = {
        "exitCode": None,
        "elapsedMs": 0.0,
        "stdoutTail": "",
        "stderrTail": "",
        "sanitizerDetected": False,
        "sanitizerReport": "",
        "executedLines": {},
        "lineHitCounts": {},
        "branchHits": [],
        "calledFunctions": [],
        "errorHotSpots": [],
        "moduleLineCoveragePct": 0.0,
        "fileCoveragePct": {},
    }
    mode = "llvm-cov"
    drv_suf = driver_file.suffix.lower() if driver_file is not None else ""

    # Mode H: Multi-service docker-compose probe with auto-mounted coverage override (v2.6.1 P0-2)
    if compose_file is not None:
        mode = "compose-probe"
        trace_data = run_compose_probe(
            compose_file=compose_file,
            source_root=src_root,
            raw_in=raw_in,
            target_url=target_url,
            tcp_addr=tcp_addr,
            exec_bin=exec_bin,
            parse_llvm_cov_fn=_parse_llvm_cov_export,
            timeout=timeout,
        )

    # Mode F: Linux Kernel kcov MicroVM probe with auto-wrapped kcov guest collector (v2.6.1 P1-2)
    elif microvm_spec and kernel is not None:
        mode = "kernel-kcov-probe"
        vm_spec = kernel.registry.get(microvm_spec)
        vm_driver = kernel.drivers.get(TargetKind.KERNEL_IMAGE)
        if vm_driver is None:
            raise ValueError("MicroVMDriver is unavailable on ProofKernel")
        witness_payload = raw_in
        kcov_wrapped = False
        with tempfile.TemporaryDirectory(prefix="krineon-kcov-wrap-") as ktmp:
            if driver_file is not None and driver_file.is_file():
                if driver_file.suffix.lower() == ".c":
                    _, wrapped_artifact = build_kcov_wrapped_reproducer(driver_file, Path(ktmp))
                    witness_payload = wrapped_artifact.read_bytes()
                    kcov_wrapped = True
                else:
                    witness_payload = driver_file.read_bytes()
            req = ExecutionRequest(vm_spec, None, None, witness_payload, f"kcov-{int(time.time())}", timeout_seconds=max(5.0, timeout))
            t0 = time.monotonic()
            tel = vm_driver.execute(req)
        serial_txt = tel.vm_serial_log.decode("utf-8", "replace")
        kcov_data = parse_kcov_serial_and_symbolize(serial_txt, vmlinux=vmlinux, source_root=src_root)
        trace_data.update(
            exitCode=tel.exit_code,
            elapsedMs=round((time.monotonic() - t0) * 1000.0, 2),
            stdoutTail=serial_txt[-1000:],
            stderrTail=tel.stderr.decode("utf-8", "replace")[-1000:],
            kcovWrapped=kcov_wrapped,
            **kcov_data,
        )

    # Mode E: Prebuilt instrumented binary (`d8`, `workerd`, `mongod`, Bazel/SCons) with llvm-cov (v2.6 Pillar 2)
    elif exec_bin is not None:
        mode = "prebuilt-llvm-cov"
        trace_data = run_prebuilt_llvm_cov_probe(
            exec_bin,
            exec_args,
            src_root,
            raw_in,
            parse_llvm_cov_fn=_parse_llvm_cov_export,
            timeout=timeout,
        )

    # Mode G: Binary-protocol TCP server probe (MongoDB/Redis/gRPC/H2) with server-side coverage (v2.6 Pillar 5)
    elif tcp_addr or server_cmd or (spec is not None and spec.ingress.kind == "tcp-server"):
        mode = "tcp-probe"
        cmd_to_run = server_cmd
        if not cmd_to_run and spec is not None and kernel is not None and spec.kind == TargetKind.GIT_BUILD:
            with tempfile.TemporaryDirectory(prefix="krineon-tcp-build-") as btmp:
                s_dir, o_dir = Path(btmp) / "src", Path(btmp) / "out"
                kernel._materialize_source(spec, s_dir)
                binary = kernel._run_build(spec, s_dir, o_dir)
                argv_list = [str(binary), *spec.ingress.argv] if binary else list(spec.ingress.argv)
                trace_data = run_tcp_server_probe(
                    tcp_addr=tcp_addr,
                    server_cmd=tuple(argv_list),
                    source_root=s_dir,
                    raw_in=raw_in,
                    parse_llvm_cov_fn=_parse_llvm_cov_export,
                    timeout=timeout,
                )
        else:
            trace_data = run_tcp_server_probe(
                tcp_addr=tcp_addr,
                server_cmd=cmd_to_run,
                source_root=src_root,
                raw_in=raw_in,
                parse_llvm_cov_fn=_parse_llvm_cov_export,
                timeout=timeout,
            )

    # Mode A: HTTP server TargetSpec single-shot probe (+ NODE_V8_COVERAGE harvesting for Node/Next.js!)
    elif spec is not None and kernel is not None and spec.kind == TargetKind.GIT_BUILD and spec.ingress.kind == "http-server":
        mode = "http-probe"
        with tempfile.TemporaryDirectory(prefix="krineon-http-probe-") as tmp:
            tpath = Path(tmp)
            s_dir, o_dir = tpath / "src", tpath / "out"
            v8_cov_dir = tpath / "v8cov"
            v8_cov_dir.mkdir(parents=True, exist_ok=True)
            kernel._materialize_source(spec, s_dir)
            binary = kernel._run_build(spec, s_dir, o_dir)
            req = ExecutionRequest(spec, s_dir, binary, b"{}", "probe")
            prev_v8 = os.environ.get("NODE_V8_COVERAGE")
            os.environ["NODE_V8_COVERAGE"] = str(v8_cov_dir)
            try:
                with running_server(req) as srv:
                    wait_ready(lab_sender(srv.connect, {}, 2.0), srv.alive, spec.metadata, lambda: srv.log().decode("utf-8", "replace"))
                    try:
                        step = json.loads(raw_in.decode("utf-8")) if raw_in.strip() else {"method": "GET", "path": "/"}
                    except (UnicodeDecodeError, ValueError):
                        step = {"method": "POST", "path": "/", "body": raw_in.decode("utf-8", "replace")}
                    if not isinstance(step, dict):
                        step = {"method": "GET", "path": "/"}
                    method, _, wire = build_request(step, {}, host="127.0.0.1")
                    t0 = time.monotonic()
                    rep = exchange(srv.connect, wire, method=method, timeout=min(timeout, 5.0))
                    trace_data["elapsedMs"] = round((time.monotonic() - t0) * 1000.0, 2)
                    trace_data["exitCode"] = 0 if srv.alive() else (srv.process.poll() or 1)
                    trace_data["httpStatus"] = rep.status
                    trace_data["stdoutTail"] = rep.body[:2000]
                    trace_data["stderrTail"] = srv.log().decode("utf-8", "replace")[-1000:]
                    trace_data["sanitizerDetected"] = not srv.alive()
            finally:
                if prev_v8 is None:
                    os.environ.pop("NODE_V8_COVERAGE", None)
                else:
                    os.environ["NODE_V8_COVERAGE"] = prev_v8
            v8_cov = parse_v8_coverage_dir(v8_cov_dir, s_dir)
            if v8_cov["executedLines"]:
                trace_data.update(v8_cov)

    # Mode D: JS / TS / Node / Next.js micro-driver via NODE_V8_COVERAGE (v2.6 Pillar 2)
    elif driver_file is not None and drv_suf in {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}:
        mode = "js-v8-cov"
        trace_data = run_js_v8_probe(driver_file, src_root, raw_in, timeout=timeout)

    # Mode B: Python script driver
    elif driver_file is not None and drv_suf == ".py" and src_root is not None:
        mode = "python-trace"
        trace_data = _run_python_probe(driver_file.expanduser().resolve(), src_root, raw_in, timeout=timeout)

    # Mode B3: Go test/driver with `go test -race -covermode=atomic -coverprofile` (v2.6 Pillar 2)
    elif (driver_file is not None and drv_suf == ".go") or (go_test.strip() and src_root is not None):
        mode = "go-cov-probe"
        if src_root is None:
            src_root = driver_file.expanduser().resolve().parent if driver_file is not None else Path.cwd()
        trace_data = run_go_cov_probe(driver_file, src_root, raw_in, go_test=go_test, timeout=timeout)

    # Mode B2: Rust standalone (`rustc -C instrument-coverage`) or Cargo crate (`cargo test`) with llvm-cov (v2.6 Pillar 2)
    elif (driver_file is not None and drv_suf == ".rs") or (cargo_test.strip() and src_root is not None):
        mode = "rust-cov-probe"
        trace_data = run_rust_cov_probe(
            driver_file,
            src_root,
            raw_in,
            cargo_test=cargo_test,
            parse_llvm_cov_fn=_parse_llvm_cov_export,
            timeout=timeout,
        )

    # Mode C: Native C/C++ micro-driver or C/C++ git-build TargetSpec with cached llvm-cov build
    else:
        cache_root = store.root / "probe-cache"
        cov_bin, cov_src, build_err, build_meta = _build_cached_probe_binary(
            cache_root,
            source_root=src_root,
            driver_file=driver_file.expanduser().resolve() if driver_file is not None else None,
            spec=spec,
            kernel=kernel,
            cflags=cflags,
            link_args=link_args,
            source_files=source_files,
            sanitizer=sanitizer,
            oom_inject=oom_inject,
            io_fault=io_fault,
            sched_fuzz=sched_fuzz,
            arch_32=arch_32,
            fast_forward=fast_forward,
        )
        if cov_bin is None or cov_src is None:
            raise ValueError(build_err or "probe could not compile target")
        trace_data["buildMeta"] = build_meta

        with tempfile.TemporaryDirectory(prefix="krineon-probe-run-") as tmp:
            tpath = Path(tmp)
            profraw = tpath / "probe.profraw"
            profdata = tpath / "probe.profdata"
            in_path = tpath / "input.bin"
            in_path.write_bytes(raw_in)
            penv = {
                **os.environ,
                "LLVM_PROFILE_FILE": str(profraw),
                "ASAN_OPTIONS": "detect_leaks=0:symbolize=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            }
            if io_fault:
                penv["KRINEON_IO_FAULT_SEQ"] = str(max(1, int(io_fault_seq)))
                penv["KRINEON_IO_FAULT_MODE"] = str(int(io_fault_mode))
            if soak_ops > 0:
                penv["KRINEON_SOAK_OPS"] = str(int(soak_ops))
            if export_wire is not None:
                penv["KRINEON_EXPORT_WIRE_PATH"] = str(export_wire.expanduser().resolve())
            argv = [str(cov_bin)]
            use_file = spec is not None and spec.ingress.kind == "file" and driver_file is None
            if spec is not None and driver_file is None:
                argv.extend(spec.ingress.argv)
            if use_file:
                argv.append(str(in_path))
            t0 = time.monotonic()
            proc = subprocess.run(
                argv,
                input=None if use_file else raw_in,
                cwd=str(tpath),
                env=penv,
                capture_output=True,
                timeout=max(1.0, timeout),
                check=False,
            )
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            out_txt = proc.stdout.decode("utf-8", "replace")
            err_txt = proc.stderr.decode("utf-8", "replace")
            san_m = _SAN_HIT_RE.search(err_txt)
            soak_leak = ("KRINEON_SOAK_LEAK" in err_txt) or ("KRINEON_SOAK_DEGRADATION" in err_txt) or proc.returncode in {77, 78}
            soak_stats_m = re.search(r"KRINEON_SOAK_STATS\s+([^\n]+)", err_txt)
            trace_data.update(
                exitCode=proc.returncode,
                elapsedMs=elapsed_ms,
                stdoutTail=out_txt[-1000:],
                stderrTail=err_txt[-2000:],
                sanitizerDetected=bool(san_m) or proc.returncode < 0,
                sanitizerReport=(err_txt[san_m.start() : san_m.start() + 600] if san_m else ""),
                soakLeakDetected=soak_leak,
                soakStats=(soak_stats_m.group(1).strip() if soak_stats_m else ""),
            )
            llvm_profdata = shutil.which("llvm-profdata")
            llvm_cov = shutil.which("llvm-cov")
            if llvm_profdata and llvm_cov and profraw.is_file() and profraw.stat().st_size > 0:
                mproc = subprocess.run(
                    [llvm_profdata, "merge", "-sparse", str(profraw), "-o", str(profdata)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=15,
                )
                if mproc.returncode == 0 and profdata.is_file():
                    eproc = subprocess.run(
                        [llvm_cov, "export", str(cov_bin), f"-instr-profile={profdata}"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=20,
                    )
                    if eproc.returncode == 0 and eproc.stdout.strip():
                        cov_info = _parse_llvm_cov_export(json.loads(eproc.stdout), cov_src)
                        trace_data.update(cov_info)

    # Resolve watched lines (`FILE:LINE`)
    watched: list[dict[str, Any]] = []
    lhc = trace_data.get("lineHitCounts") or {}
    for w in watch_lines:
        wm = _WATCH_RE.match(w.strip())
        if not wm:
            continue
        wfile, wline = wm.group(1).lstrip("./"), int(wm.group(2))
        fmap = lhc.get(wfile) or next((v for k, v in lhc.items() if k.endswith(f"/{wfile}")), {})
        hits = int(fmap.get(wline, 0))
        watched.append({"filePath": wfile, "line": wline, "hits": hits, "reached": hits > 0})

    hdr_diff_detected, hdr_diff_reasons = detect_http_header_differential(
        raw_in,
        str(trace_data.get("stdoutTail") or ""),
        str(trace_data.get("stderrTail") or ""),
        mode=mode,
    )
    compose_nudge = (
        "HTTP duplicate-header / framing permissiveness detected on a standalone server: standalone closure is BLOCKED "
        "until tested behind a reverse proxy via `krineon probe --compose-file <compose.yml> --target-url <proxy-url>` "
        "where front-end vs. back-end header precedence bugs manifest."
        if hdr_diff_detected
        else ""
    )

    http_status = trace_data.get("httpStatus")
    error_body_note = (
        f"HTTP {http_status} error response observed: NEVER discard 4xx/5xx response bodies without inspecting them "
        "for leaked cross-tenant objects/fields, verbose error traces, SSTI reflection, or SSRF error strings."
        if isinstance(http_status, int) and http_status >= 400
        else ""
    )

    in_sha = store.put_blob(raw_in)
    fp = hashlib.sha256(f"{spec_id}|{driver_file}|{in_sha}|{time.time_ns()}".encode("utf-8")).hexdigest()
    probe_id = f"PRB-{fp[:14]}"
    payload = {
        "stage": "probe",
        "origin": "ai-bespoke",
        "mode": mode,
        "actor": actor,
        "recordedAtNs": time.time_ns(),
        "specId": spec_id,
        "driver": str(driver_file) if driver_file else "",
        "questionId": question_id or None,
        "inputSha256": in_sha,
        "exitCode": trace_data["exitCode"],
        "elapsedMs": trace_data["elapsedMs"],
        "sanitizerDetected": trace_data["sanitizerDetected"],
        "sanitizerReport": trace_data["sanitizerReport"],
        "moduleLineCoveragePct": trace_data["moduleLineCoveragePct"],
        "fileCoveragePct": trace_data["fileCoveragePct"],
        "executedLines": trace_data["executedLines"],
        "branchHits": trace_data["branchHits"][:30],
        "calledFunctions": trace_data["calledFunctions"][:30],
        "errorHotSpots": trace_data["errorHotSpots"][:10],
        "watchedLines": watched,
        "stdoutTail": trace_data["stdoutTail"],
        "stderrTail": trace_data["stderrTail"],
        "ioFaultInjected": bool(io_fault),
        "whiteboxFastForward": bool(fast_forward),
        "fastForwardSites": (trace_data.get("buildMeta") or {}).get("fastForwardSites") or [],
        "arch32Mode": (trace_data.get("buildMeta") or {}).get("arch32Mode") or "",
        "soakLeakDetected": bool(trace_data.get("soakLeakDetected")),
        "soakStats": str(trace_data.get("soakStats") or ""),
        "headerDifferentialDetected": hdr_diff_detected,
        "requiresComposeProbe": hdr_diff_detected,
        **({"headerDifferentialReasons": hdr_diff_reasons, "multiTierComposeNudge": compose_nudge} if hdr_diff_detected else {}),
        **({"httpStatus": http_status} if "httpStatus" in trace_data else {}),
        **({"errorBodyInspectionNote": error_body_note} if error_body_note else {}),
    }
    store.upsert_node(probe_id, "probe", fingerprint=fp, payload=payload, blob_sha256=in_sha)
    if question_id:
        store.link_if_exists(probe_id, question_id, "answers")
    record_trace(
        store,
        {
            "callId": probe_id,
            "name": "probe",
            "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "durationMs": round((time.monotonic() - started) * 1000.0, 2),
            "status": "triggered" if trace_data["sanitizerDetected"] else "ok",
            "inputBytes": len(raw_in),
            "outputBytes": len(trace_data["stdoutTail"]) + len(trace_data["stderrTail"]),
            "origin": "ai-bespoke",
            "specId": spec_id,
        },
    )
    return {"probeId": probe_id, **payload}


def promote_probe_to_target(
    store: CampaignStore,
    kernel: ProofKernel,
    *,
    driver_file: Path,
    source_root: Path,
    spec_id: str,
    revision: str = "HEAD",
    sanitizer: str = "address",
    oom_inject: bool = False,
    io_fault: bool = False,
    sched_fuzz: bool = False,
    cflags: tuple[str, ...] = (),
    link_args: tuple[str, ...] = (),
    source_files: tuple[str, ...] = (),
    baseline_bytes: bytes = b"",
    actor: str = "ai",
) -> dict[str, Any]:
    """Promote an AI-written micro-driver into an immutable ``origin='ai-bespoke'`` TargetSpec for ``krineon hunt``."""
    drv = driver_file.expanduser().resolve()
    root = source_root.expanduser().resolve()
    if not drv.is_file():
        raise ValueError(f"driver file not found: {drv}")
    if not root.is_dir():
        raise ValueError(f"source root not found: {root}")
    drv_text = drv.read_text(encoding="utf-8", errors="replace")
    has_fuzz_entry = bool(_FUZZ_ENTRY_RE.search(drv_text)) and not bool(_MAIN_RE.search(drv_text))
    has_custom_mutator = bool(_CUSTOM_MUTATOR_RE.search(drv_text))
    full_drv = drv_text + (_STANDALONE_FUZZ_MAIN if has_fuzz_entry else "")

    is_cpp = drv.suffix.lower() in {".cc", ".cpp", ".cxx"}
    # P0-B: Honor prebuilt .a/.o/.so --link artifacts or explicit --source-file units instead of globbing the whole repo
    if source_files:
        lib_srcs = [Path(s).as_posix() for s in source_files if s.strip()]
    elif _has_binary_link_artifact(link_args):
        lib_srcs = []
    else:
        lib_srcs = [p.relative_to(root).as_posix() for p in _library_c_sources(root, exclude=drv)]
    if any(Path(s).suffix.lower() in {".cc", ".cpp", ".cxx"} for s in lib_srcs):
        is_cpp = True
    includes = [f"-I{d}" for d in (".", "include", "src") if (root / d).is_dir()]
    sdk_flags, needs_rt = sdk_compile_flags(oom_inject=oom_inject, io_faults=io_fault, sched_fuzz=sched_fuzz)
    san_flags = {
        "address": ["-fsanitize=address"],
        "undefined": ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"],
        "thread": ["-fsanitize=thread", "-pthread"],
        "none": [],
    }.get(sanitizer, ["-fsanitize=address"])
    encoded = base64.b64encode(full_drv.encode("utf-8")).decode("ascii")
    rt_encoded = base64.b64encode(RUNTIME_SRC_PATH.read_bytes()).decode("ascii") if needs_rt else ""
    ext = ".cpp" if is_cpp else ".c"
    compiler = "${CXX:-clang++} -std=c++17" if is_cpp else "${CC:-clang}"
    script = (
        f'set -e; drv=$1 rt=$2 src=$3 out=$4; shift 4; cd "$src"; '
        f'printf %s "$drv" | base64 -d > "$out/ai_probe_driver{ext}"; '
        f'rt_src=""; if [ -n "$rt" ]; then printf %s "$rt" | base64 -d > "$out/krineon_fuzz_runtime.c"; rt_src="$out/krineon_fuzz_runtime.c"; fi; '
        f'{compiler} -g -O1 "$out/ai_probe_driver{ext}" $rt_src "$@" -o "$out/target"'
    )
    extra_link = _resolve_link_args(link_args, root)
    if is_cpp and "-lstdc++" not in extra_link:
        extra_link.append("-lstdc++")
    spec = TargetSpec(
        spec_id=spec_id.strip(),
        kind=TargetKind.GIT_BUILD,
        source_uri=str(root),
        revision=revision,
        ingress=IngressSpec(kind="stdin", custom_harness=True, library_entrypoint=True),
        build_command=(
            "sh",
            "-c",
            script,
            "krineon-ai-driver",
            encoded,
            rt_encoded,
            "{src}",
            "{out}",
            *san_flags,
            *sdk_flags,
            *includes,
            *list(cflags),
            *lib_srcs,
            *extra_link,
            "-lm",
        ),
        benign_baseline=baseline_bytes,
        metadata={
            "origin": "ai-bespoke",
            "promotedFrom": "probe",
            "driver": drv.name,
            "actor": actor.strip() or "ai",
            "nativeFuzzerEntry": has_fuzz_entry,
            "hasCustomMutator": has_custom_mutator,
            "sdkFlags": {"oomInject": oom_inject, "ioFaults": io_fault, "schedFuzz": sched_fuzz},
        },
    )
    digest = kernel.registry.register(spec)
    preflight = kernel.verify_target_baseline(spec.spec_id, expected_spec_sha256=digest)
    if not preflight.get("ok"):
        (kernel.registry.targets_dir / f"{spec.spec_id}.json").unlink(missing_ok=True)
        stderr_hint = f" | stderrTail: {preflight['stderrTail']}" if preflight.get("stderrTail") else ""
        raise KernelError(f"promoted probe driver failed baseline preflight: {preflight.get('error')}{stderr_hint}")
    store.upsert_node(
        f"SPEC-TGT-{digest[:14]}",
        "target_spec",
        fingerprint=digest,
        payload={
            "specId": spec.spec_id,
            "kind": spec.kind.value,
            "ingress": spec.ingress.kind,
            "sourceUri": spec.source_uri,
            "revision": spec.revision,
            "origin": "ai-bespoke",
            "promotedFrom": "probe",
            "nativeFuzzerEntry": has_fuzz_entry,
            "hasCustomMutator": has_custom_mutator,
            "specSha256": digest,
        },
    )
    return {
        "stage": "probe-promote",
        "specId": spec.spec_id,
        "specSha256": digest,
        "origin": "ai-bespoke",
        "nativeFuzzerEntry": has_fuzz_entry,
        "hasCustomMutator": has_custom_mutator,
        "preflight": preflight,
    }
