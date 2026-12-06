"""Offline ContainerDriver (Docker / nsjail) for hermetic native verification.

Enforces:
  - Offline networking (``--network=none`` / nsjail network namespace)
  - Read-only rootfs + ephemeral tmpfs per run (zero cross-run state carryover)
  - Dropped capabilities (``--cap-drop=ALL``, ``no-new-privileges``) and strict
    PIDs / memory / CPU / timeout limits
  - Verifier-private sanitizer log mount (``ASAN_OPTIONS=log_path=/krineon-san/sanitizer.log``)
    completely separate from target ``/tmp`` and ``stderr``
  - Optional pinned host/container GDB inspection for ``controlled-pc``
  - Fail-closed ``SandboxUnavailableError`` whenever Docker/nsjail is absent or
    unreachable (no silent downgrade).
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from krineon.kernel.drivers.base import (
    Driver,
    ExecutionRequest,
    SandboxUnavailableError,
    signal_name_from_returncode,
)
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetKind

_PID_FROM_SAN_LOG_RE = re.compile(r"==(\d+)==ERROR:")


def _default_popen_runner(
    argv: list[str],
    *,
    stdin_bytes: bytes | None,
    timeout: float,
) -> tuple[int | None, bytes, bytes, bool]:
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )
    timed_out = False
    try:
        out, err = proc.communicate(input=stdin_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out, err = proc.communicate()
    return proc.returncode, out, err, timed_out


class ContainerDriver(Driver):
    """Fail-closed offline Docker / nsjail execution driver."""

    sandbox_kind: str = "container"
    is_isolated: bool = True

    def __init__(
        self,
        *,
        backend: str = "auto",
        default_image: str | None = None,
        memory_limit: str = "512m",
        pids_limit: int = 128,
        cpus_limit: str = "1.0",
        which_fn: Callable[[str], str | None] = shutil.which,
        runner_fn: Callable[..., tuple[int | None, bytes, bytes, bool]] = _default_popen_runner,
    ) -> None:
        if backend not in {"auto", "docker", "nsjail"}:
            raise KernelError(f"unsupported container backend: {backend!r}")
        self.backend = backend
        self.default_image = default_image
        self.memory_limit = memory_limit
        self.pids_limit = pids_limit
        self.cpus_limit = cpus_limit
        self._which = which_fn
        self._runner = runner_fn

    def _select_backend(self, target_kind: TargetKind) -> tuple[str, str]:
        if target_kind == TargetKind.OCI_IMAGE:
            docker = self._which("docker")
            if not docker:
                raise SandboxUnavailableError("docker is required for OCI_IMAGE targets")
            return "docker", docker

        if self.backend in {"auto", "nsjail"}:
            nsjail = self._which("nsjail")
            if nsjail:
                return "nsjail", nsjail
            if self.backend == "nsjail":
                raise SandboxUnavailableError("nsjail binary is unavailable")

        if self.backend in {"auto", "docker"}:
            docker = self._which("docker")
            if docker:
                return "docker", docker
            if self.backend == "docker":
                raise SandboxUnavailableError("docker binary is unavailable")

        raise SandboxUnavailableError(
            "neither nsjail nor docker is installed for isolated ContainerDriver execution"
        )

    def _read_private_san_log(self, san_dir: Path) -> tuple[bytes, int]:
        candidates = sorted(
            p for p in san_dir.glob("sanitizer.log.*") if p.is_file() and not p.is_symlink()
        )
        if not candidates:
            return b"", 0
        raw = candidates[0].read_bytes()
        # Prefer PID parsed from filename suffix (sanitizer.log.<pid>)
        suffix = candidates[0].name.rsplit(".", 1)[-1]
        pid = int(suffix) if suffix.isdigit() else 0
        if pid == 0:
            m = _PID_FROM_SAN_LOG_RE.search(raw.decode("utf-8", "replace"))
            if m:
                pid = int(m.group(1))
        return raw, pid

    def _build_docker_command(
        self,
        docker_bin: str,
        request: ExecutionRequest,
        *,
        san_dir: Path,
        witness_file: Path | None,
    ) -> list[str]:
        spec = request.target_spec
        image = spec.revision if spec.kind == TargetKind.OCI_IMAGE else (
            spec.metadata.get("containerImage") or self.default_image
        )
        if not isinstance(image, str) or not image.strip():
            raise SandboxUnavailableError(
                "ContainerDriver (docker) requires an OCI digest image or containerImage in TargetSpec"
            )
        san_prefix = "/krineon-san/sanitizer.log"
        cmd: list[str] = [
            docker_bin,
            "run",
            "--rm",
            "--interactive",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--memory={self.memory_limit}",
            f"--pids-limit={self.pids_limit}",
            f"--cpus={self.cpus_limit}",
            "-v",
            f"{san_dir}:/krineon-san:rw",
            "-e",
            "LANG=C",
            "-e",
            "LC_ALL=C",
            "-e",
            f"ASAN_OPTIONS=detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}",
            "-e",
            f"UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:log_path={san_prefix}",
        ]
        if witness_file is not None:
            cmd.extend(["-v", f"{witness_file}:/krineon-input/witness.bin:ro"])

        target_argv: list[str]
        if spec.kind == TargetKind.GIT_BUILD:
            if request.binary_path is None or not request.binary_path.is_file():
                raise KernelError("ContainerDriver requires compiled binary_path for GIT_BUILD target")
            cmd.extend(["-v", f"{request.binary_path.resolve()}:/krineon-target/target:ro"])
            target_argv = ["/krineon-target/target", *spec.ingress.argv]
        else:
            if not spec.ingress.argv:
                raise KernelError("OCI_IMAGE TargetSpec requires non-empty ingress.argv entrypoint")
            target_argv = list(spec.ingress.argv)

        if witness_file is not None:
            target_argv.append("/krineon-input/witness.bin")

        if request.observe_pc:
            # Pinned in-container system gdb observation for controlled-pc without argv challenge
            target_argv = [
                "/usr/bin/gdb",
                "-q",
                "-nx",
                "-batch",
                "-ex",
                "set pagination off",
                "-ex",
                "run",
                "-ex",
                "info inferiors",
                "-ex",
                "info registers pc rip eip",
                "--args",
                *target_argv,
            ]

        cmd.append(image)
        cmd.extend(target_argv)
        return cmd

    def _build_nsjail_command(
        self,
        nsjail_bin: str,
        request: ExecutionRequest,
        *,
        san_dir: Path,
        exec_tmp: Path,
        witness_file: Path | None,
    ) -> list[str]:
        if request.binary_path is None or not request.binary_path.is_file():
            raise KernelError("nsjail ContainerDriver requires compiled binary_path")
        spec = request.target_spec
        san_prefix = san_dir / "sanitizer.log"
        cmd: list[str] = [
            nsjail_bin,
            "--mode",
            "o",
            "--quiet",
            "--disable_clone_newnet=false",
            "--time_limit",
            str(max(1, int(request.timeout_seconds))),
            "--rlimit_as",
            "512",
            "--rlimit_fsize",
            "16",
            "--rlimit_nproc",
            str(self.pids_limit),
            "--cwd",
            str(exec_tmp),
            "--env",
            f"PATH={os.defpath}",
            "--env",
            "LANG=C",
            "--env",
            "LC_ALL=C",
            "--env",
            f"TMPDIR={exec_tmp}",
            "--env",
            f"HOME={exec_tmp}",
            "--env",
            f"ASAN_OPTIONS=detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}",
            "--env",
            f"UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:log_path={san_prefix}",
            "--",
        ]
        target_argv = [str(request.binary_path.resolve()), *spec.ingress.argv]
        if witness_file is not None:
            target_argv.append(str(witness_file))
        if request.observe_pc:
            gdb_bin = self._which("gdb")
            if not gdb_bin:
                raise SandboxUnavailableError("pinned system gdb unavailable for controlled-pc")
            target_argv = [
                gdb_bin,
                "-q",
                "-nx",
                "-batch",
                "-ex",
                "set pagination off",
                "-ex",
                "run",
                "-ex",
                "info inferiors",
                "-ex",
                "info registers pc rip eip",
                "--args",
                *target_argv,
            ]
        cmd.extend(target_argv)
        return cmd

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        spec = request.target_spec
        if spec.kind not in {TargetKind.GIT_BUILD, TargetKind.OCI_IMAGE}:
            raise KernelError(f"ContainerDriver does not support target kind {spec.kind.value!r}")
        if spec.ingress.kind not in {"stdin", "file"}:
            raise KernelError(f"ContainerDriver supports stdin/file ingress; got {spec.ingress.kind!r}")

        backend_name, backend_bin = self._select_backend(spec.kind)

        with tempfile.TemporaryDirectory(prefix="krineon-ctr-") as tmp:
            tmp_root = Path(tmp)
            san_dir = tmp_root / "san-private"
            exec_tmp = tmp_root / "exec-tmp"
            san_dir.mkdir(mode=0o700)
            exec_tmp.mkdir(mode=0o700)

            witness_file: Path | None = None
            stdin_payload: bytes | None = None
            if spec.ingress.kind == "stdin":
                stdin_payload = request.witness_bytes
            else:
                witness_file = tmp_root / "witness.bin"
                witness_file.write_bytes(request.witness_bytes)
                try:
                    witness_file.chmod(0o444)
                except OSError:
                    pass

            if backend_name == "docker":
                cmd = self._build_docker_command(
                    backend_bin, request, san_dir=san_dir, witness_file=witness_file
                )
            else:
                cmd = self._build_nsjail_command(
                    backend_bin,
                    request,
                    san_dir=san_dir,
                    exec_tmp=exec_tmp,
                    witness_file=witness_file,
                )

            rc, stdout, stderr, timed_out = self._runner(
                cmd,
                stdin_bytes=stdin_payload,
                timeout=request.timeout_seconds,
            )
            # Detect unreachable Docker daemon cleanly and fail closed
            if (
                backend_name == "docker"
                and rc in {125, 126, 127}
                and b"Cannot connect to the Docker daemon" in stderr
            ):
                raise SandboxUnavailableError("docker daemon is unreachable")

            san_bytes, parsed_pid = self._read_private_san_log(san_dir)
            debugger_bytes = stdout + b"\n" + stderr if request.observe_pc else b""

            return RawTelemetry(
                exit_code=rc,
                signal_name=signal_name_from_returncode(rc),
                target_pid=parsed_pid,
                timed_out=timed_out,
                stdout=stdout,
                stderr=stderr,
                asan_private_log=san_bytes,
                ubsan_private_log=san_bytes,
                debugger_transcript=debugger_bytes,
                sandbox_kind=f"container-{backend_name}",
                nonce_hex=request.nonce_hex,
            )
