"""Composable C/C++ runtime SDK helpers (`krineon_fuzz.h` + `--with-oom-inject`, `--with-sched-fuzz`, `--with-io-faults`)."""

from __future__ import annotations

from pathlib import Path

SDK_DIR = Path(__file__).resolve().parent
HEADER_PATH = SDK_DIR / "krineon_fuzz.h"
RUNTIME_SRC_PATH = SDK_DIR / "krineon_fuzz_runtime.c"

OOM_WRAP_FLAGS: tuple[str, ...] = (
    "-DKRINEON_OOM_INJECT=1",
    "-Wl,--wrap=malloc",
    "-Wl,--wrap=calloc",
    "-Wl,--wrap=realloc",
    "-Wl,--wrap=posix_memalign",
    "-Wl,--wrap=aligned_alloc",
    "-Wl,--wrap=valloc",
)

IO_WRAP_FLAGS: tuple[str, ...] = (
    "-DKRINEON_IO_FAULT_INJECT=1",
    "-Wl,--wrap=read",
    "-Wl,--wrap=write",
    "-Wl,--wrap=recv",
    "-Wl,--wrap=send",
    "-Wl,--wrap=open",
    "-Wl,--wrap=openat",
    "-Wl,--wrap=accept",
    "-Wl,--wrap=clock_gettime",
)

SCHED_WRAP_FLAGS: tuple[str, ...] = (
    "-DKRINEON_SCHED_FUZZ=1",
    "-pthread",
    "-Wl,--wrap=pthread_mutex_lock",
    "-Wl,--wrap=pthread_mutex_unlock",
    "-Wl,--wrap=pthread_rwlock_rdlock",
    "-Wl,--wrap=pthread_rwlock_wrlock",
    "-Wl,--wrap=pthread_rwlock_unlock",
    "-Wl,--wrap=pthread_cond_wait",
    "-Wl,--wrap=pthread_cond_signal",
    "-Wl,--wrap=pthread_cond_broadcast",
)


def sdk_compile_flags(
    *,
    oom_inject: bool = False,
    io_faults: bool = False,
    sched_fuzz: bool = False,
) -> tuple[list[str], bool]:
    """Return ``(flags, needs_runtime_c)`` for compiling an AI-authored driver with ``krineon_fuzz.h``."""
    flags = [f"-I{SDK_DIR}"]
    needs_rt = False
    if oom_inject:
        flags.extend(OOM_WRAP_FLAGS)
        needs_rt = True
    if io_faults:
        flags.extend(IO_WRAP_FLAGS)
        needs_rt = True
    if sched_fuzz:
        flags.extend(SCHED_WRAP_FLAGS)
        needs_rt = True
    return flags, needs_rt
