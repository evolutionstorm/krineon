"""Unified Kernel Driver interface and clean-room local native driver.

Phase 2 plugs ContainerDriver, MicroVMDriver, and WebBrokerDriver into this
exact Driver ABC without changing ProofKernel or VerdictReceipt semantics.
"""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetSpec


class SandboxUnavailableError(KernelError):
    """Raised fail-closed when required OS/VM isolation is unavailable."""


@dataclass(frozen=True)
class ExecutionRequest:
    """Single hermetic execution request dispatched from ProofKernel to a Driver."""

    target_spec: TargetSpec
    work_dir: Path
    binary_path: Path | None
    witness_bytes: bytes
    nonce_hex: str
    timeout_seconds: float = 15.0


class Driver(ABC):
    """Single execution contract across Native, MicroVM, and Web backends."""

    sandbox_kind: str = "unisolated"
    is_isolated: bool = False

    @abstractmethod
    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        """Execute one pure-data witness against a pinned TargetSpec."""


def _signal_name_from_returncode(rc: int | None) -> str | None:
    if rc is None or rc >= 0:
        return None
    try:
        return signal.Signals(-rc).name
    except ValueError:
        return f"SIG{-rc}"


class LocalNativeDriver(Driver):
    """Clean-room ephemeral subprocess driver for local-unisolated native targets.

    - Runs every invocation in a brand-new ephemeral directory with isolated
      ``TMPDIR`` and ``HOME`` to prevent cross-run state carryover.
    - Scrubs environment completely (zero ``LD_PRELOAD`` or caller env inheritance).
    - Isolates ASan/UBSan logs inside a Verifier-private ``0o700`` directory
      outside target ``TMPDIR``/``HOME`` (eliminating stderr-echo spoofing).
    - Delivers ``witness_bytes`` strictly as inert stdin or a read-only input file,
      never interpolated into shell or argv flags.
    """

    sandbox_kind: str = "local-process"
    is_isolated: bool = False

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        if request.binary_path is None or not request.binary_path.is_file():
            raise KernelError(f"target binary is absent: {request.binary_path}")

        ingress = request.target_spec.ingress
        if ingress.kind not in {"stdin", "file"}:
            raise KernelError(
                f"LocalNativeDriver supports stdin/file ingress; got {ingress.kind!r}"
            )

        with tempfile.TemporaryDirectory(prefix="krineon-kern-run-") as run_tmp:
            run_root = Path(run_tmp)
            # Ephemeral execution workspace completely isolated per invocation
            exec_cwd = run_root / "cwd"
            exec_tmp = run_root / "tmp"
            exec_home = run_root / "home"
            exec_cwd.mkdir(mode=0o700)
            exec_tmp.mkdir(mode=0o700)
            exec_home.mkdir(mode=0o700)

            # Separate Verifier-private sanitizer log directory (outside target TMPDIR/HOME).
            # LLVM sanitizer_common shares a single global log_path across ASan/UBSan/MSan/TSan,
            # so use one unified Verifier-private prefix and parse headers by sanitizer type.
            san_dir = run_root / "verifier-san-private"
            san_dir.mkdir(mode=0o700)
            san_prefix = san_dir / "sanitizer.log"

            argv = [str(request.binary_path.resolve()), *ingress.argv]
            stdin_payload: bytes | None = None
            if ingress.kind == "stdin":
                stdin_payload = request.witness_bytes
            elif ingress.kind == "file":
                input_file = run_root / "witness.bin"
                input_file.write_bytes(request.witness_bytes)
                try:
                    input_file.chmod(0o400)
                except OSError:
                    pass
                argv.append(str(input_file))

            # Strictly scrubbed environment — never inherit caller LD_PRELOAD, secrets, or ASAN_OPTIONS
            env = {
                "PATH": os.defpath,
                "LANG": "C",
                "LC_ALL": "C",
                "TMPDIR": str(exec_tmp),
                "HOME": str(exec_home),
                "ASAN_OPTIONS": (
                    f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}"
                ),
                "UBSAN_OPTIONS": (
                    f"print_stacktrace=1:halt_on_error=1:log_path={san_prefix}"
                ),
            }

            process = subprocess.Popen(
                argv,
                cwd=str(exec_cwd),
                env=env,
                stdin=subprocess.PIPE if stdin_payload is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
            )
            timed_out = False
            try:
                stdout, stderr = process.communicate(
                    input=stdin_payload,
                    timeout=request.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
                stdout, stderr = process.communicate()

            target_pid = process.pid
            san_bytes = b""
            exact_san = san_dir / f"sanitizer.log.{target_pid}"
            if exact_san.is_file() and not exact_san.is_symlink():
                san_bytes = exact_san.read_bytes()

            return RawTelemetry(
                exit_code=process.returncode,
                signal_name=_signal_name_from_returncode(process.returncode),
                target_pid=target_pid,
                timed_out=timed_out,
                stdout=stdout,
                stderr=stderr,
                asan_private_log=san_bytes,
                ubsan_private_log=san_bytes,
                sandbox_kind=self.sandbox_kind,
                nonce_hex=request.nonce_hex,
            )
