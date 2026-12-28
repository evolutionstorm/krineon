"""Coverage-guided fuzzer builds derived from the target's own ``build_command``.

The pinned build runs unmodified behind compiler shims that add coverage and
sanitizer instrumentation and link a small persistent-mode driver. ``main``,
``exit``, ``_exit``, ``abort`` and ``__assert_fail`` are redirected with
``ld --wrap``, so:

  - every executable the build produces (configure probes, generators, the target)
    still behaves normally unless ``KRINEON_FUZZ`` is set
  - repositories with several ``main()`` functions, C++ sources, or make / CMake
    builds need no source guessing
  - a target that calls ``exit()`` or aborts on bad input returns to the fuzzer
    instead of ending the campaign after a handful of executions

If the instrumented build is impossible, a plain "compile every source file"
build is tried. Every failed strategy reports a reason; nothing is swallowed.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.compile_ctx import extract_semantic_flags, find_compile_entry
from krineon.kernel import KernelError, OracleId, ProofKernel, TargetKind, TargetSpec

MAX_INPUT_BYTES = 1 << 20
_C_SUFFIXES = frozenset({".c"})
_CPP_SUFFIXES = frozenset({".cc", ".cpp", ".cxx"})
_SHIM_NAMES = ("clang", "clang++", "gcc", "g++", "cc", "c++")
_COUNTERS_RE = re.compile(r"Loaded \d+ modules?\s+\(\d+ (?:inline 8-bit counters|guards)")
_SAN_HEADER_RE = re.compile(
    r"(?:ERROR:\s*(Address|Memory|Thread)Sanitizer:\s*([A-Za-z0-9_-]+)|WARNING:\s*(Thread)Sanitizer:\s*([^\n(]+))"
)
_UBSAN_RE = re.compile(r"([^\s:]+):(\d+):(\d+): runtime error: ([^\n]+)")
_FRAME_RE = re.compile(r"^\s*#\d+ 0x[0-9a-f]+ (?:in (\S+)|\(([^)]+)\))", re.MULTILINE)
_DRIVER_FRAME_RE = re.compile(r"^(?:kr_one_input|fuzzer::|__wrap_main|LLVMFuzzerRunDriver|__libc_start|_start$)")
_RUNTIME_FRAME_RE = re.compile(r"^(?:__asan|__interceptor|__sanitizer|__ubsan|__msan|__tsan|mem(?:cpy|move|set|cmp)$|str\w+$)")

_DRIVER_SOURCE = r"""
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <iostream>
#ifdef __linux__
#include <stdio_ext.h>
#include <sys/mman.h>
#endif

static const char *const kr_static_argv[] = { @ARGV@ };
enum { KR_ARGC = @ARGC@, KR_FILE_INGRESS = @FILE@, KR_ARG_MAX = 4096, KR_FD_SCAN = 1024 };

static jmp_buf kr_env;
static volatile int kr_active;
static pid_t kr_pid;
static pthread_t kr_thread;
static unsigned char kr_base_fd[KR_FD_SCAN];
static char kr_args[KR_ARGC + 1][KR_ARG_MAX];
static char kr_input_path[1024];

#if defined(KRINEON_WRAP) && defined(__linux__)
struct KrCovMod { uint8_t *start; size_t len; uint8_t *shm; };
static KrCovMod kr_cov_mods[128];
static size_t kr_cov_nmods = 0;

static void kr_cov_flush_child(void) {
    if (getpid() == kr_pid) return;
    for (size_t m = 0; m < kr_cov_nmods; m++) {
        if (kr_cov_mods[m].shm && kr_cov_mods[m].start) {
            memcpy(kr_cov_mods[m].shm, kr_cov_mods[m].start, kr_cov_mods[m].len);
        }
    }
}

static void kr_cov_merge_parent(void) {
    for (size_t m = 0; m < kr_cov_nmods; m++) {
        uint8_t *dst = kr_cov_mods[m].start;
        uint8_t *src = kr_cov_mods[m].shm;
        if (!dst || !src) continue;
        for (size_t i = 0; i < kr_cov_mods[m].len; i++) {
            if (src[i]) {
                unsigned v = (unsigned)dst[i] + (unsigned)src[i];
                dst[i] = (uint8_t)(v > 255 ? 255 : v);
            }
        }
    }
}
#else
static void kr_cov_flush_child(void) {}
static void kr_cov_merge_parent(void) {}
#endif

/* Only the fuzzing thread of the fuzzing process may unwind into the driver. */
static void kr_unwind(void) {
    if (kr_active && getpid() == kr_pid && pthread_equal(pthread_self(), kr_thread)) {
        kr_active = 0;
        longjmp(kr_env, 1);
    }
}

extern "C" {
void krineon_disarm_faults(void) __attribute__((weak));
#ifdef KRINEON_WRAP
int __real_main(int, char **, char **);
[[noreturn]] void __real_exit(int);
[[noreturn]] void __real__exit(int);
[[noreturn]] void __real_abort(void);
[[noreturn]] void __real___assert_fail(const char *, const char *, unsigned, const char *);
void __real___sanitizer_cov_8bit_counters_init(uint8_t *, uint8_t *) __attribute__((weak));
void __wrap___sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) {
#ifdef __linux__
    if (start && stop && stop > start && kr_cov_nmods < 128) {
        size_t len = (size_t)(stop - start);
        void *shm = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        kr_cov_mods[kr_cov_nmods].start = start;
        kr_cov_mods[kr_cov_nmods].len = len;
        kr_cov_mods[kr_cov_nmods].shm = (shm == MAP_FAILED) ? NULL : (uint8_t *)shm;
        kr_cov_nmods++;
    }
#endif
    if (__real___sanitizer_cov_8bit_counters_init) __real___sanitizer_cov_8bit_counters_init(start, stop);
}
int LLVMFuzzerRunDriver(int *, char ***, int (*)(const uint8_t *, size_t));
[[noreturn]] void __wrap_exit(int code) { kr_cov_flush_child(); kr_unwind(); __real_exit(code); }
[[noreturn]] void __wrap__exit(int code) { kr_cov_flush_child(); kr_unwind(); __real__exit(code); }
[[noreturn]] void __wrap_abort(void) { kr_cov_flush_child(); kr_unwind(); __real_abort(); }
[[noreturn]] void __wrap___assert_fail(const char *e, const char *f, unsigned l, const char *fn) {
    kr_cov_flush_child();
    kr_unwind();
    __real___assert_fail(e, f, l, fn);
}
#define KR_TARGET_MAIN(c, v) __real_main(c, v, environ)
#else
int krineon_target_main(int, char **);
[[noreturn]] void krineon_target_exit(int code) { kr_unwind(); exit(code); }
#define KR_TARGET_MAIN(c, v) krineon_target_main(c, v)
#endif
}

static void kr_write_all(int fd, const uint8_t *data, size_t size) {
    while (size > 0) {
        ssize_t n = write(fd, data, size);
        if (n <= 0) return;
        data += n;
        size -= (size_t)n;
    }
}

static void kr_setup(void) {
    kr_pid = getpid();
    kr_thread = pthread_self();
    unsetenv("KRINEON_FUZZ");
    if (KR_FILE_INGRESS) {
        const char *tmp = getenv("TMPDIR");
        snprintf(kr_input_path, sizeof kr_input_path, "%s/krineon-%ld", tmp ? tmp : "/tmp", (long)kr_pid);
        mkdir(kr_input_path, 0700);
        strncat(kr_input_path, "/witness.bin", sizeof kr_input_path - strlen(kr_input_path) - 1);
    }
    for (int fd = 0; fd < KR_FD_SCAN; fd++) kr_base_fd[fd] = fcntl(fd, F_GETFD) != -1;
}

/* A pipe matches the Proof Kernel's stdin; larger inputs need a seekable file. */
static int kr_stdin_fd(const uint8_t *data, size_t size) {
    int fds[2];
#ifdef __linux__
    if (size > 65536) {
        int mem = memfd_create("krineon-stdin", MFD_CLOEXEC);
        if (mem < 0) return -1;
        kr_write_all(mem, data, size);
        lseek(mem, 0, SEEK_SET);
        return mem;
    }
#else
    if (size > 16384) size = 16384;
#endif
    if (pipe(fds) != 0) return -1;
    kr_write_all(fds[1], data, size);
    close(fds[1]);
    return fds[0];
}

/* Undo what the target would normally lose at process exit. */
static void kr_cleanup(void) {
    if (krineon_disarm_faults) krineon_disarm_faults();
    int null_fd = open("/dev/null", O_RDONLY);
    if (null_fd >= 0) {
        dup2(null_fd, STDIN_FILENO);
        if (null_fd != STDIN_FILENO) close(null_fd);
    }
#ifdef __GLIBC__
    if (fileno(stdin) != STDIN_FILENO) stdin = fdopen(STDIN_FILENO, "rb");
    __fpurge(stdin);
#endif
    clearerr(stdin);
    std::cin.clear();
    std::streamsize pending = std::cin.rdbuf() ? std::cin.rdbuf()->in_avail() : 0;
    if (pending > 0) std::cin.ignore(pending);
    std::cin.clear();
    std::cout.clear();
    for (int fd = 3, closed = 0; fd < KR_FD_SCAN && closed < 16; fd++) {
        if (kr_base_fd[fd]) continue;
        closed = close(fd) == 0 ? 0 : closed + 1;
    }
}

static int kr_one_input(const uint8_t *data, size_t size) {
    static int ready;
    if (!ready) { kr_setup(); ready = 1; }
    if (KR_FILE_INGRESS) {
        unlink(kr_input_path);
        int fd = open(kr_input_path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (fd < 0) return 0;
        kr_write_all(fd, data, size);
        close(fd);
    } else {
        int fd = kr_stdin_fd(data, size);
        if (fd < 0) return 0;
        dup2(fd, STDIN_FILENO);
        if (fd != STDIN_FILENO) close(fd);
    }
    static char *argv[KR_ARGC + 2];
    int argc = 0;
    for (; argc < KR_ARGC; argc++) {
        snprintf(kr_args[argc], KR_ARG_MAX, "%s", kr_static_argv[argc]);
        argv[argc] = kr_args[argc];
    }
    if (KR_FILE_INGRESS) {
        snprintf(kr_args[argc], KR_ARG_MAX, "%s", kr_input_path);
        argv[argc] = kr_args[argc];
        argc++;
    }
    argv[argc] = NULL;
#ifdef __GLIBC__
    optind = 0;
#else
    optind = 1;
#endif
    static int kr_fork_isolate = -1;
    if (kr_fork_isolate < 0) {
        const char *fi = getenv("KRINEON_FORK_ISOLATE");
        kr_fork_isolate = (fi && fi[0] == '1') ? 1 : 0;
    }
    if (kr_fork_isolate) {
        fflush(NULL);
#if defined(KRINEON_WRAP) && defined(__linux__)
        for (size_t m = 0; m < kr_cov_nmods; m++) {
            if (kr_cov_mods[m].shm) memset(kr_cov_mods[m].shm, 0, kr_cov_mods[m].len);
        }
#endif
        pid_t child = fork();
        if (child == 0) {
#if defined(KRINEON_WRAP) && defined(__linux__)
            for (size_t m = 0; m < kr_cov_nmods; m++) {
                if (kr_cov_mods[m].start) memset(kr_cov_mods[m].start, 0, kr_cov_mods[m].len);
            }
#endif
            try {
                int rc = KR_TARGET_MAIN(argc, argv);
                kr_cov_flush_child();
                _exit(rc & 0x7f);
            } catch (...) {
                kr_cov_flush_child();
                _exit(0);
            }
        } else if (child > 0) {
            int status = 0;
            waitpid(child, &status, 0);
            kr_cov_merge_parent();
            kr_cleanup();
            if (WIFSIGNALED(status)) {
                int sig = WTERMSIG(status);
                if (sig == SIGSEGV || sig == SIGABRT || sig == SIGBUS || sig == SIGFPE || sig == SIGILL) {
                    raise(sig);
                }
            } else if (WIFEXITED(status) && (WEXITSTATUS(status) == 77 || WEXITSTATUS(status) == 66)) {
                raise(SIGABRT);
            }
            return 0;
        }
    }
    if (setjmp(kr_env) == 0) {
        kr_active = 1;
        try {
            (void)KR_TARGET_MAIN(argc, argv);
        } catch (...) {
        }
    }
    kr_active = 0;
    kr_cleanup();
    return 0;
}

#ifdef KRINEON_WRAP
extern "C" int __wrap_main(int argc, char **argv, char **envp) {
    if (getenv("KRINEON_FUZZ")) return LLVMFuzzerRunDriver(&argc, &argv, kr_one_input);
    return __real_main(argc, argv, envp);
}
#else
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { return kr_one_input(data, size); }
#endif
"""

_SHIM_SOURCE = r"""#!@PYTHON@ -I
import json, os, sys
with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "shim.json")) as fh:
    cfg = json.load(fh)
args = sys.argv[1:]
tool = cfg["cxx"] if "++" in os.path.basename(sys.argv[0]) else cfg["cc"]
query = not args or any(
    a in ("--version", "-v", "-dumpversion", "-dumpmachine") or a.startswith(("-print-", "--print-")) for a in args
)
if not query:
    compile_only = any(a in ("-c", "-S", "-E", "-M", "-MM", "-fsyntax-only", "-r") for a in args)
    shared = "-shared" in args
    own_fuzzer = any(a.startswith("-fsanitize=") and "fuzzer" in a[11:].split(",") for a in args)
    if cfg.get("strip_sanitizers"):
        args = [
            a
            for a in args
            if not a.startswith(("-fsanitize=", "-fno-sanitize-recover", "-fsanitize-coverage=", "-Wl,--wrap="))
            and a != "-DKRINEON_FAULT_INJECT"
        ]
    if shared:
        args = [a for a in args if a not in ("-Wl,--no-undefined", "-Wl,-z,defs")]
    head, tail = [], list(cfg["compile"])
    if not compile_only and not shared and not own_fuzzer:
        if cfg["driver"]:
            head = [cfg["driver"]]
            if any(a.startswith("-x") for a in args):
                tail += ["-x", "none"]
        tail += cfg["link"]
    args = head + args + tail
os.execv(tool, [tool, *args])
"""


@dataclass
class FuzzBuild:
    """One ready-to-run fuzzer, or the reasons why none could be built."""

    binary: Path | None = None
    strategy: str = ""
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CrashSignature:
    kind: str  # "asan-fault" | "ubsan-fault" | "other"
    key: str


def fuzz_env(work_dir: Path, *, symbolize: bool = False, fork_isolate: bool = False) -> dict[str, str]:
    """Scrubbed environment matching the Proof Kernel's, plus the fuzz-mode switch."""
    tmp = work_dir / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    sym = int(symbolize)
    asan_opts = f"detect_leaks=0:symbolize={sym}" + (":exitcode=77" if fork_isolate else "")
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": str(tmp),
        "TMPDIR": str(tmp),
        "KRINEON_FUZZ": "1",
        "ASAN_OPTIONS": asan_opts,
        "UBSAN_OPTIONS": f"halt_on_error=1:print_stacktrace=0:symbolize={sym}",
        "TSAN_OPTIONS": f"halt_on_error=1:exitcode=66:symbolize={sym}",
        "MSAN_OPTIONS": f"abort_on_error=1:symbolize={sym}",
    }
    if fork_isolate:
        env["KRINEON_FORK_ISOLATE"] = "1"
    return env


def run_group(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
    log_path: Path,
    stdin: Path | None = None,
) -> tuple[int | None, str]:
    """Run ``cmd`` in its own process group, logging to a file so noisy targets cannot exhaust memory."""
    with log_path.open("wb") as log, (stdin or Path(os.devnull)).open("rb") as source:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=source,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        rc: int | None = None
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        finally:
            # Fork-mode workers must never outlive the round.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
    with log_path.open("rb") as log:
        log.seek(max(0, log_path.stat().st_size - 262_144))
        return rc, log.read().decode("utf-8", "replace")


def _c_string(text: str) -> str:
    return '"' + "".join(
        chr(b) if 32 <= b < 127 and chr(b) not in '"\\?' else f"\\{b:03o}" for b in text.encode("utf-8")
    ) + '"'


def _tail(text: str, limit: int = 300) -> str:
    return " ".join(text.split())[-limit:]


def _find_fuzzer_runtime(clang: str) -> Path | None:
    proc = subprocess.run([clang, "-print-resource-dir"], capture_output=True, text=True, check=False, timeout=20)
    lib_root = Path(proc.stdout.strip() or "/nonexistent") / "lib"
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    for path in sorted(lib_root.rglob("libclang_rt.fuzzer_no_main*.a")):
        if path.stem.endswith(f"-{arch}") or path.parent.name.startswith(arch):
            return path
    return None


def _sanitizer_flags(spec: TargetSpec, oracle_id: OracleId) -> list[str]:
    declared = " ".join([*spec.build_command, *map(str, dict(spec.metadata.get("buildEnv") or {}).values())])
    if "KRINEON_FAULT_INJECT" in declared:
        return []
    if oracle_id == OracleId.UBSAN_FAULT:
        return ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"]
    # ASan cannot be combined with MSan / TSan: honor the sanitizer the target pins.
    if re.search(r"-fsanitize=\S*\b(?:memory|thread)\b", declared):
        return []
    return ["-fsanitize=address"]


def _compile_driver(spec: TargetSpec, clangxx: str, work_dir: Path, *, wrap: bool) -> Path:
    argv = ["target", *spec.ingress.argv]
    source = work_dir / "krineon_driver.cc"
    source.write_text(
        _DRIVER_SOURCE.replace("@ARGV@", ", ".join(_c_string(a) for a in argv))
        .replace("@ARGC@", str(len(argv)))
        .replace("@FILE@", "1" if spec.ingress.kind == "file" else "0"),
        encoding="utf-8",
    )
    obj = work_dir / "krineon_driver.o"
    cmd = [clangxx, "-std=c++17", "-O1", "-fexceptions", "-c", str(source), "-o", str(obj)]
    if wrap:
        cmd.append("-DKRINEON_WRAP=1")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=60)
    if proc.returncode != 0:
        raise KernelError(f"fuzz driver did not compile: {_tail(proc.stderr)}")
    return obj


def _check_fuzzer(binary: Path, work_dir: Path) -> str:
    """Return '' when ``binary`` is an instrumented fuzzer, else the reason it is not."""
    if not binary.is_file():
        return "the build did not produce {out}/target"
    try:
        _, log = run_group(
            [str(binary), "-runs=0"],
            cwd=work_dir,
            env=fuzz_env(work_dir),
            timeout=20,
            log_path=work_dir / "probe.log",
        )
    except OSError as exc:
        return f"fuzzer binary is not executable: {exc}"
    if not _COUNTERS_RE.search(log):
        return "the built target carries no coverage instrumentation (the build did not use the shimmed C/C++ compiler)"
    return ""


def _write_shims(work_dir: Path, *, cc: str, cxx: str, driver: Path, runtime: Path, sanitize: list[str]) -> Path:
    config = {
        "cc": cc,
        "cxx": cxx,
        "driver": str(driver),
        "compile": [
            "-fsanitize=fuzzer-no-link",
            *sanitize,
            "-g",
            "-fno-omit-frame-pointer",
            "-Wno-error",
            "-Wno-unused-command-line-argument",
        ],
        "link": [
            "-Wl,--wrap=main,--wrap=exit,--wrap=_exit,--wrap=abort,--wrap=__assert_fail,--wrap=__sanitizer_cov_8bit_counters_init",
            str(runtime),
            "-lstdc++",
            "-lm",
            "-lpthread",
            "-ldl",
        ],
    }
    return _write_shim_dir(work_dir, config)


def _write_shim_dir(work_dir: Path, config: dict[str, object]) -> Path:
    """A directory of compiler names that all run ``shim.py`` with this configuration."""
    shim_dir = work_dir / "shims"
    shim_dir.mkdir()
    (shim_dir / "shim.json").write_text(json.dumps(config), encoding="utf-8")
    script = shim_dir / "shim.py"
    script.write_text(_SHIM_SOURCE.replace("@PYTHON@", sys.executable), encoding="utf-8")
    script.chmod(0o700)
    for name in _SHIM_NAMES:
        (shim_dir / name).symlink_to(script)
    return shim_dir


def _target_build(
    spec: TargetSpec, kernel: ProofKernel, src: Path, out: Path, shim_dir: Path, extra_env: dict[str, str] | None = None
) -> None:
    cmd = [tok.replace("{src}", str(src)).replace("{out}", str(out)) for tok in spec.build_command]
    if Path(cmd[0]).name in _SHIM_NAMES:
        cmd[0] = str(shim_dir / Path(cmd[0]).name)
    env = kernel._build_env(spec, src, out)
    for key, name in (("CC", "clang"), ("CXX", "clang++")):
        env[key] = shlex.join([str(shim_dir / name), *shlex.split(env.get(key, ""))[1:]])
    env["PATH"] = os.pathsep.join([str(shim_dir), env.get("PATH", os.defpath)])
    env["ASAN_OPTIONS"] = "detect_leaks=0"  # helper programs run by the build may leak
    env.update(extra_env or {})
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(src),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=kernel._build_timeout(spec),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KernelError(f"instrumented build could not complete: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        raise KernelError(f"instrumented build failed: {_tail((proc.stderr or proc.stdout).decode('utf-8', 'replace'))}")


def _source_glob_command(src_root: Path, pinned_root: Path) -> list[str]:
    sources: list[Path] = []
    for path in sorted(src_root.rglob("*")):
        if not path.is_file() or path.is_symlink() or path.suffix.lower() not in _C_SUFFIXES | _CPP_SUFFIXES:
            continue
        rel = path.relative_to(src_root)
        if is_cleanroom_excluded(rel, exclude_markdown=True) or "test" in path.stem.lower() or "tests" in rel.parts:
            continue
        sources.append(path)
    flags: list[str] = []
    # compile_commands.json is usually untracked and names files in the original checkout
    comp_db = pinned_root / "compile_commands.json"
    if comp_db.is_file():
        for source in sources:
            entry = find_compile_entry(comp_db, pinned_root / source.relative_to(src_root))
            if entry is not None:
                flags.extend(f for f in extract_semantic_flags(entry, source) if f not in flags)
    if len({p.suffix.lower() in _CPP_SUFFIXES for p in sources}) > 1:
        flags = [f for f in flags if not f.startswith("-std=")]
    return ["-O1", f"-I{src_root}", *flags, *(str(p) for p in sources)] if sources else []


def build_fuzzer(spec: TargetSpec, kernel: ProofKernel, oracle_id: OracleId, work_dir: Path) -> FuzzBuild:
    """Build a coverage-guided fuzzer for a native stdin/file target."""
    result = FuzzBuild()
    if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind not in {"stdin", "file"}:
        result.reasons.append(
            f"coverage-guided fuzzing supports git-build stdin/file targets, not {spec.kind.value}/{spec.ingress.kind}"
        )
        return result
    clang, clangxx = shutil.which("clang"), shutil.which("clang++")
    if not clang or not clangxx:
        result.reasons.append("clang and clang++ are required for coverage-guided fuzzing")
        return result

    work_dir.mkdir(parents=True, exist_ok=True)
    src = work_dir / "src"
    wrap = sys.platform.startswith("linux")
    try:
        kernel._materialize_source(spec, src)
        driver = _compile_driver(spec, clangxx, work_dir, wrap=wrap)
    except (KernelError, OSError, subprocess.SubprocessError) as exc:
        result.reasons.append(str(exc))
        return result
    sanitize = _sanitizer_flags(spec, oracle_id)

    shim_dir: Path | None = None
    if wrap:
        runtime = _find_fuzzer_runtime(clang)
        if runtime is None:
            result.reasons.append("clang's libclang_rt.fuzzer_no_main runtime is not installed")
            return result
        shim_dir = _write_shims(work_dir, cc=clang, cxx=clangxx, driver=driver, runtime=runtime, sanitize=sanitize)
        out = work_dir / "out"
        out.mkdir()
        try:
            _target_build(spec, kernel, src, out, shim_dir)
            problem = _check_fuzzer(out / "target", work_dir)
        except KernelError as exc:
            problem = str(exc)
        if not problem:
            result.binary, result.strategy = out / "target", "target-build"
            return result
        result.reasons.append(f"target-build: {problem}")

    glob_cmd = _source_glob_command(src, Path(spec.source_uri).expanduser().resolve())
    if not glob_cmd:
        result.reasons.append("no C/C++ sources to instrument")
        return result
    glob_bin = work_dir / "glob-target"
    if shim_dir is not None:
        cmd = [str(shim_dir / "clang"), *glob_cmd, "-o", str(glob_bin)]
    else:
        # No `ld --wrap` outside Linux: rename the symbols in the target sources instead.
        renames = ["-Dmain=krineon_target_main", "-Dexit=krineon_target_exit"]
        fuzz_flags = ["-fsanitize=fuzzer", *sanitize, "-lc++"]
        cmd = [clang, *renames, *glob_cmd, str(driver), *fuzz_flags, "-o", str(glob_bin)]
    try:
        proc = subprocess.run(cmd, cwd=str(src), capture_output=True, text=True, check=False, timeout=120)
        problem = f"compile failed: {_tail(proc.stderr)}" if proc.returncode != 0 else _check_fuzzer(glob_bin, work_dir)
    except (OSError, subprocess.TimeoutExpired) as exc:
        problem = f"compile could not complete: {type(exc).__name__}"
    if not problem:
        result.binary, result.strategy = glob_bin, "source-glob"
        return result
    result.reasons.append(f"source-glob: {problem}")
    return result


def classify_crash(log: str) -> CrashSignature:
    """Reduce a sanitizer report to an oracle kind plus a stable de-duplication key."""
    ub = _UBSAN_RE.search(log)
    san = _SAN_HEADER_RE.search(log)
    if ub and (san is None or ub.start() < san.start()):
        message = re.sub(r"-?\b(?:0x[0-9a-f]+|\d+)\b", "N", ub.group(4))
        return CrashSignature("ubsan-fault", f"{Path(ub.group(1)).name}:{ub.group(2)}:{ub.group(3)}:{message[:80]}")
    if san:
        bug_kind = re.sub(r"\s+", "-", (san.group(2) or san.group(4) or "sanitizer-fault").strip().lower())
        first_stack = re.split(r"\n\s*\n", log[san.end():], maxsplit=1)[0]
        frames = [a or Path(b).name for a, b in _FRAME_RE.findall(first_stack)]
        cut = next((i for i, f in enumerate(frames) if _DRIVER_FRAME_RE.match(f)), len(frames))
        named = [f for f in frames[:cut] if not _RUNTIME_FRAME_RE.match(f)]
        return CrashSignature("asan-fault", "|".join([bug_kind, *named[:3]]))
    if "deadly signal" in log or "DEADLYSIGNAL" in log:
        return CrashSignature("other", "signal-without-sanitizer-report")
    return CrashSignature("other", "fuzz-target-exited" if "fuzz target exited" in log else "not-reproduced")


def triage_crash(binary: Path, artifact: Path, work_dir: Path) -> CrashSignature:
    """Replay one crash artifact in a fresh fuzzer process and classify it."""
    _, log = run_group(
        [str(binary), "-close_fd_mask=1", "-detect_leaks=0", str(artifact)],
        cwd=work_dir,
        env=fuzz_env(work_dir, symbolize=True),
        timeout=20,
        log_path=work_dir / f"triage-{artifact.name}.log",
    )
    return classify_crash(log)
