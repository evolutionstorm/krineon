"""Offline ContainerDriver (Docker / nsjail) for hermetic native verification.

Enforces:
  - Offline networking (``--network=none`` / nsjail network namespace); containers of one chain that must
    reach each other share a bridge without a route to the host or anywhere else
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

import base64
import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from krineon.kernel.captures import expand_bytes
from krineon.kernel.drivers.base import (
    CONTAINER_PROTOCOL_PEER_SCRIPT,
    Driver,
    ExecutionRequest,
    SandboxUnavailableError,
    _drain_fd,
    _parse_interactive_turns,
    collect_boundary_observations,
    create_exec_canary,
    expand_boundary_argv,
    materialize_boundary_witness,
    seed_protected_boundary,
    signal_name_from_returncode,
)
from krineon.kernel.drivers.server import ContainerLimits, execute_http_server, execute_tcp_server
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


@dataclass
class _ContainerInteractiveHandle:
    process: subprocess.Popen[bytes]
    backend_name: str
    backend_bin: str
    container_name: str
    san_dir: Path
    protected_dir: Path | None
    allowed_label: str
    protected_label: str
    canary_bin_label: str
    before_snapshot: dict[str, dict[str, Any]]
    exec_receipt_file: Path | None
    exec_secret: str
    stop: Callable[[], None]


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
        allowed_dir: Path | None = None,
        protected_dir: Path | None = None,
        canary_dir: Path | None = None,
        peer_dir: Path | None = None,
        ingress_argv: list[str] | None = None,
        name: str = "",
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
            "--name",
            name or f"krineon-{secrets.token_hex(8)}",
            f"--network={(request.session.network if request.session else '') or 'none'}",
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
            "-e",
            f"TSAN_OPTIONS=halt_on_error=1:exitcode=66:symbolize=1:log_path={san_prefix}",
            "-e",
            f"MSAN_OPTIONS=abort_on_error=1:symbolize=1:log_path={san_prefix}",
        ]
        for ek, ev in (request.env_overrides or {}).items():
            cmd.extend(["-e", f"{ek}={ev}"])
        # Verifier-owned run directories are mode 0700 and owned by the invoking
        # user.  With every capability dropped, image-root cannot traverse those
        # bind mounts.  Native GIT_BUILD targets therefore run as that same uid/gid;
        # OCI targets retain the user declared by their pinned image.
        if spec.kind == TargetKind.GIT_BUILD:
            cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
        if allowed_dir is not None and protected_dir is not None:
            cmd.extend(
                [
                    "-v",
                    f"{allowed_dir}:/krineon-allowed:rw",
                    "-v",
                    f"{protected_dir}:/krineon-protected:rw",
                    "-w",
                    "/krineon-allowed",
                ]
            )
        if canary_dir is not None:
            cmd.extend(["-v", f"{canary_dir}:/krineon-canary:ro"])
        if peer_dir is not None:
            cmd.extend(["-v", f"{peer_dir}:/krineon-peer:ro"])
        if witness_file is not None:
            cmd.extend(["-v", f"{witness_file}:/krineon-input/witness.bin:ro"])

        effective_argv = list(ingress_argv) if ingress_argv is not None else list(spec.ingress.argv)
        target_argv: list[str]
        if spec.kind == TargetKind.GIT_BUILD:
            if request.binary_path is None or not request.binary_path.is_file():
                raise KernelError("ContainerDriver requires compiled binary_path for GIT_BUILD target")
            cmd.extend(["-v", f"{request.binary_path.resolve()}:/krineon-target/target:ro"])
            target_argv = ["/krineon-target/target", *effective_argv]
        else:
            if not effective_argv:
                raise KernelError("OCI_IMAGE TargetSpec requires non-empty ingress.argv entrypoint")
            target_argv = effective_argv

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

        if peer_dir is not None:
            target_argv = [
                "python3",
                "/krineon-peer/run_with_peer.py",
                "/krineon-peer/script.json",
                "/krineon-san/peer-requests.json",
                "--",
                *target_argv,
            ]

        cmd.append(image)
        if peer_dir is not None:
            python_bin = self._which("python3") or "python3"
            target_argv = [
                python_bin,
                str(peer_dir / "run_with_peer.py"),
                str(peer_dir / "script.json"),
                str(san_dir / "peer-requests.json"),
                "--",
                *target_argv,
            ]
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
        cwd_dir: Path | None = None,
        peer_dir: Path | None = None,
        ingress_argv: list[str] | None = None,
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
            str(cwd_dir or exec_tmp),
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
            "--env",
            f"TSAN_OPTIONS=halt_on_error=1:exitcode=66:symbolize=1:log_path={san_prefix}",
            "--env",
            f"MSAN_OPTIONS=abort_on_error=1:symbolize=1:log_path={san_prefix}",
        ]
        for ek, ev in (request.env_overrides or {}).items():
            cmd.extend(["--env", f"{ek}={ev}"])
        cmd.append("--")
        effective_argv = list(ingress_argv) if ingress_argv is not None else list(spec.ingress.argv)
        target_argv = [str(request.binary_path.resolve()), *effective_argv]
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
        if peer_dir is not None:
            python_bin = self._which("python3") or "python3"
            target_argv = [
                python_bin,
                str(peer_dir / "run_with_peer.py"),
                str(peer_dir / "script.json"),
                str(san_dir / "peer-requests.json"),
                "--",
                *target_argv,
            ]
        cmd.extend(target_argv)
        return cmd

    def docker_limits(self) -> ContainerLimits:
        docker = self._which("docker")
        if not docker:
            raise SandboxUnavailableError("docker is required for isolated http-server targets")
        return ContainerLimits(docker, self.default_image, self.memory_limit, self.pids_limit, self.cpus_limit)

    @contextlib.contextmanager
    def _running_interactive(self, request: ExecutionRequest) -> Iterator[_ContainerInteractiveHandle]:
        spec = request.target_spec
        if request.session is not None and request.session.network:
            backend_name, backend_bin = "docker", self.docker_limits().docker_bin
        else:
            backend_name, backend_bin = self._select_backend(spec.kind)
        name = f"krineon-{secrets.token_hex(8)}"
        with tempfile.TemporaryDirectory(prefix="krineon-ctr-int-") as tmp:
            tmp_root = Path(tmp)
            san_dir = tmp_root / "san-private"
            exec_tmp = tmp_root / "exec-tmp"
            san_dir.mkdir(mode=0o700)
            san_dir.chmod(0o777 if spec.kind == TargetKind.OCI_IMAGE else 0o700)
            exec_tmp.mkdir(mode=0o700)

            session = request.session
            observe_boundary = bool(request.observe_boundary or request.observe_command_exec or session)
            boundary_cfg = dict(spec.metadata.get("boundary") or {})
            allowed_dir: Path | None = None
            protected_dir: Path | None = None
            canary_dir: Path | None = None
            before_snapshot: dict[str, dict[str, Any]] = {}
            exec_receipt_file: Path | None = None
            exec_secret = ""
            effective_argv: list[str] | None = None
            allowed_label = ""
            protected_label = ""
            canary_bin_label = ""

            if observe_boundary:
                if session is not None:
                    allowed_dir, protected_dir = session.allowed, session.protected
                    before_snapshot = session.begin_step()
                else:
                    allowed_dir = tmp_root / "allowed"
                    protected_dir = tmp_root / "protected"
                    allowed_dir.mkdir()
                    protected_dir.mkdir()
                    allowed_dir.chmod(0o777 if backend_name == "docker" else 0o700)
                    protected_dir.chmod(0o777 if backend_name == "docker" else 0o700)
                    before_snapshot = seed_protected_boundary(
                        protected_dir, nonce_hex=request.nonce_hex, boundary_cfg=boundary_cfg, allowed_dir=allowed_dir
                    )
                allowed_label = "/krineon-allowed" if backend_name == "docker" else str(allowed_dir)
                protected_label = "/krineon-protected" if backend_name == "docker" else str(protected_dir)
                if request.observe_command_exec and session is not None:
                    canary_script, exec_secret, exec_receipt_file = session.canary(san_dir, guest=backend_name == "docker")
                    canary_dir = canary_script.parent
                    canary_bin_label = "/krineon-canary/trigger" if backend_name == "docker" else str(canary_script)
                elif request.observe_command_exec:
                    canary_dir = tmp_root / "canary"
                    receipt_name = f"exec-canary.{secrets.token_hex(6)}.json"
                    exec_receipt_file = san_dir / receipt_name
                    guest_receipt = f"/krineon-san/{receipt_name}" if backend_name == "docker" else None
                    canary_script, exec_secret = create_exec_canary(
                        canary_dir,
                        exec_receipt_file,
                        nonce_hex=request.nonce_hex,
                        receipt_path_in_guest=guest_receipt,
                        executable_mode=0o555 if backend_name == "docker" else 0o500,
                    )
                    canary_bin_label = "/krineon-canary/trigger" if backend_name == "docker" else str(canary_script)
                effective_argv = expand_boundary_argv(
                    spec.ingress.argv,
                    allowed_dir=allowed_label,
                    protected_dir=protected_label,
                    canary_bin=canary_bin_label,
                )

            if backend_name == "docker":
                cmd = self._build_docker_command(
                    backend_bin,
                    request,
                    san_dir=san_dir,
                    witness_file=None,
                    allowed_dir=allowed_dir,
                    protected_dir=protected_dir,
                    canary_dir=canary_dir,
                    peer_dir=None,
                    ingress_argv=effective_argv,
                    name=name,
                )
            else:
                cmd = self._build_nsjail_command(
                    backend_bin,
                    request,
                    san_dir=san_dir,
                    exec_tmp=exec_tmp,
                    witness_file=None,
                    cwd_dir=allowed_dir,
                    peer_dir=None,
                    ingress_argv=effective_argv,
                )

            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                shell=False,
                start_new_session=True,
            )

            def _stop() -> None:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        with contextlib.suppress(OSError):
                            stream.close()
                if backend_name == "docker":
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        subprocess.run([backend_bin, "rm", "-f", name], capture_output=True, check=False, timeout=30)
                if proc.poll() is None:
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()

            try:
                yield _ContainerInteractiveHandle(
                    process=proc,
                    backend_name=backend_name,
                    backend_bin=backend_bin,
                    container_name=name,
                    san_dir=san_dir,
                    protected_dir=protected_dir,
                    allowed_label=allowed_label,
                    protected_label=protected_label,
                    canary_bin_label=canary_bin_label,
                    before_snapshot=before_snapshot,
                    exec_receipt_file=exec_receipt_file,
                    exec_secret=exec_secret,
                    stop=_stop,
                )
            finally:
                _stop()

    def _execute_interactive(self, request: ExecutionRequest) -> RawTelemetry:
        """Run parsed interactive stdio turns inside a persistent (or fresh) isolated container."""
        spec, session = request.target_spec, request.session
        ctx = (
            contextlib.nullcontext(session.interactive(f"ctr:{spec.spec_id}", lambda: self._running_interactive(request)))
            if session is not None
            else self._running_interactive(request)
        )
        with ctx as handle:
            if session is not None:
                handle.before_snapshot = session.begin_step()
            proc = handle.process
            assert proc.stdout is not None and proc.stderr is not None
            turns = _parse_interactive_turns(request.witness_bytes)

            def _prepare(raw: bytes) -> bytes:
                out = expand_bytes(raw, request.bindings) if request.bindings else raw
                if handle.protected_dir is not None:
                    out = materialize_boundary_witness(
                        out,
                        allowed_dir=handle.allowed_label,
                        protected_dir=handle.protected_label,
                        nonce_hex=request.nonce_hex,
                        canary_bin=handle.canary_bin_label,
                    )
                else:
                    out = out.replace(b"{krineonNonce}", request.nonce_hex.encode("ascii"))
                return out

            out_buf = bytearray()
            err_buf = bytearray()
            for turn in turns:
                payload = b""
                if "rawBytes" in turn:
                    payload = _prepare(turn["rawBytes"])
                elif turn.get("sendBase64") is not None:
                    payload = _prepare(base64.b64decode(str(turn["sendBase64"]), validate=True))
                elif turn.get("sendLine") is not None:
                    payload = _prepare((str(turn["sendLine"]) + "\n").encode("utf-8", "surrogateescape"))
                elif turn.get("send") is not None:
                    payload = _prepare(str(turn["send"]).encode("utf-8", "surrogateescape"))
                if payload and proc.stdin is not None and not proc.stdin.closed:
                    with contextlib.suppress(BrokenPipeError, OSError):
                        proc.stdin.write(payload)
                        proc.stdin.flush()
                if turn.get("eof") and proc.stdin is not None and not proc.stdin.closed:
                    with contextlib.suppress(OSError):
                        proc.stdin.close()
                until = str(turn.get("recvUntil") or "").encode("utf-8") if turn.get("recvUntil") else b""
                want = int(turn.get("recvBytes", 65536))
                rtimeout = float(turn.get("recvTimeout", min(request.timeout_seconds, 2.0)))
                if want > 0:
                    out_buf.extend(_drain_fd(proc.stdout.fileno(), until=until, max_bytes=want, timeout=rtimeout, proc=proc))
                err_buf.extend(_drain_fd(proc.stderr.fileno(), max_bytes=16384, timeout=0.05, proc=proc))

            timed_out = False
            if session is None:
                if proc.stdin is not None and not proc.stdin.closed:
                    with contextlib.suppress(OSError):
                        proc.stdin.close()
                try:
                    proc.wait(timeout=request.timeout_seconds)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    handle.stop()
                out_buf.extend(_drain_fd(proc.stdout.fileno(), max_bytes=65536, timeout=0.1, proc=proc))
                err_buf.extend(_drain_fd(proc.stderr.fileno(), max_bytes=16384, timeout=0.1, proc=proc))
            else:
                if proc.poll() is None and any(t.get("eof") for t in turns):
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=min(request.timeout_seconds, 2.0))
                if proc.poll() is not None:
                    time.sleep(0.05)

            rc = proc.poll()
            if handle.backend_name == "docker" and rc in {125, 126, 127} and b"Cannot connect to the Docker daemon" in bytes(err_buf):
                raise SandboxUnavailableError("docker daemon is unreachable")
            san_bytes, parsed_pid = self._read_private_san_log(handle.san_dir)
            boundary_obs: dict[str, Any] = {}
            if (request.observe_boundary or request.observe_command_exec or session) and handle.protected_dir is not None:
                boundary_obs = collect_boundary_observations(
                    handle.protected_dir,
                    handle.before_snapshot,
                    nonce_hex=request.nonce_hex,
                    allowed_dir_label=handle.allowed_label,
                    protected_dir_label=handle.protected_label,
                    boundary_cfg=dict(spec.metadata.get("boundary") or {}),
                    exec_receipt_file=handle.exec_receipt_file,
                    exec_expected_secret=handle.exec_secret,
                    allowed_dir=handle.allowed_dir,
                )
                if session is not None:
                    session.settle()
            return RawTelemetry(
                exit_code=rc,
                signal_name=signal_name_from_returncode(rc),
                target_pid=parsed_pid,
                timed_out=timed_out,
                stdout=bytes(out_buf),
                stderr=bytes(err_buf),
                asan_private_log=san_bytes,
                ubsan_private_log=san_bytes,
                boundary_observations=boundary_obs,
                sandbox_kind=f"container-{handle.backend_name}",
                nonce_hex=request.nonce_hex,
            )

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        spec = request.target_spec
        if spec.kind not in {TargetKind.GIT_BUILD, TargetKind.OCI_IMAGE}:
            raise KernelError(f"ContainerDriver does not support target kind {spec.kind.value!r}")
        if spec.ingress.kind == "http-server":
            return execute_http_server(request, limits=self.docker_limits())
        if spec.ingress.kind == "tcp-server":
            return execute_tcp_server(request, limits=self.docker_limits())
        if spec.ingress.kind == "interactive":
            return self._execute_interactive(request)
        if spec.ingress.kind not in {"stdin", "file", "protocol"}:
            raise KernelError(
                f"ContainerDriver supports stdin/file/protocol/interactive/http-server/tcp-server ingress; got {spec.ingress.kind!r}"
            )

        if request.session is not None and request.session.network:
            backend_name, backend_bin = "docker", self.docker_limits().docker_bin
        else:
            backend_name, backend_bin = self._select_backend(spec.kind)
        name = f"krineon-{secrets.token_hex(8)}"

        with tempfile.TemporaryDirectory(prefix="krineon-ctr-") as tmp:
            tmp_root = Path(tmp)
            san_dir = tmp_root / "san-private"
            exec_tmp = tmp_root / "exec-tmp"
            san_dir.mkdir(mode=0o700)
            # A pinned image runs as its own user, who must be able to write here. tmp_root stays private.
            shared = 0o777 if spec.kind == TargetKind.OCI_IMAGE else 0o700
            san_dir.chmod(shared)
            exec_tmp.mkdir(mode=0o700)

            session = request.session
            observe_boundary = bool(request.observe_boundary or request.observe_command_exec or session)
            boundary_cfg = dict(spec.metadata.get("boundary") or {})
            allowed_dir: Path | None = None
            protected_dir: Path | None = None
            canary_dir: Path | None = None
            before_snapshot: dict[str, dict[str, Any]] = {}
            exec_receipt_file: Path | None = None
            exec_secret = ""
            effective_witness = request.witness_bytes
            effective_argv: list[str] | None = None
            allowed_label = ""
            protected_label = ""

            if observe_boundary:
                if session is not None:
                    allowed_dir, protected_dir = session.allowed, session.protected
                    before_snapshot = session.begin_step()
                else:
                    allowed_dir = tmp_root / "allowed"
                    protected_dir = tmp_root / "protected"
                    allowed_dir.mkdir()
                    protected_dir.mkdir()
                    allowed_dir.chmod(0o777 if backend_name == "docker" else 0o700)  # mkdir would apply the umask
                    protected_dir.chmod(0o777 if backend_name == "docker" else 0o700)
                    before_snapshot = seed_protected_boundary(
                        protected_dir,
                        nonce_hex=request.nonce_hex,
                        boundary_cfg=boundary_cfg,
                        allowed_dir=allowed_dir,
                    )
                allowed_label = "/krineon-allowed" if backend_name == "docker" else str(allowed_dir)
                protected_label = "/krineon-protected" if backend_name == "docker" else str(protected_dir)
                canary_bin_label = ""
                if request.observe_command_exec and session is not None:
                    canary_script, exec_secret, exec_receipt_file = session.canary(san_dir, guest=backend_name == "docker")
                    canary_dir = canary_script.parent
                    canary_bin_label = "/krineon-canary/trigger" if backend_name == "docker" else str(canary_script)
                elif request.observe_command_exec:
                    canary_dir = tmp_root / "canary"
                    receipt_name = f"exec-canary.{secrets.token_hex(6)}.json"
                    exec_receipt_file = san_dir / receipt_name
                    guest_receipt = f"/krineon-san/{receipt_name}" if backend_name == "docker" else None
                    canary_script, exec_secret = create_exec_canary(
                        canary_dir,
                        exec_receipt_file,
                        nonce_hex=request.nonce_hex,
                        receipt_path_in_guest=guest_receipt,
                        executable_mode=0o555 if backend_name == "docker" else 0o500,
                    )
                    canary_bin_label = "/krineon-canary/trigger" if backend_name == "docker" else str(canary_script)
                effective_argv = expand_boundary_argv(
                    spec.ingress.argv,
                    allowed_dir=allowed_label,
                    protected_dir=protected_label,
                    canary_bin=canary_bin_label,
                )
                effective_witness = materialize_boundary_witness(
                    request.witness_bytes,
                    allowed_dir=allowed_label,
                    protected_dir=protected_label,
                    nonce_hex=request.nonce_hex,
                    canary_bin=canary_bin_label,
                )

            witness_file: Path | None = None
            stdin_payload: bytes | None = None
            peer_dir: Path | None = None
            if spec.ingress.kind in {"stdin", "interactive"}:
                stdin_payload = effective_witness
            elif spec.ingress.kind == "file":
                witness_file = tmp_root / "witness.bin"
                witness_file.write_bytes(effective_witness)
                try:
                    witness_file.chmod(0o444)
                except OSError:
                    pass
            elif spec.ingress.kind == "protocol":
                peer_dir = tmp_root / "peer"
                peer_dir.mkdir(mode=0o755)
                script_file = peer_dir / "script.json"
                script_file.write_bytes(effective_witness)
                launcher = peer_dir / "run_with_peer.py"
                launcher.write_text(CONTAINER_PROTOCOL_PEER_SCRIPT, encoding="utf-8")
                launcher.chmod(0o555)
                base_argv = effective_argv if effective_argv is not None else list(spec.ingress.argv)
                effective_argv = expand_boundary_argv(
                    base_argv,
                    allowed_dir=allowed_label or "/krineon-allowed",
                    protected_dir=protected_label or "/krineon-protected",
                    peer_url="http://127.0.0.1:18080",
                )

            if backend_name == "docker":
                cmd = self._build_docker_command(
                    backend_bin,
                    request,
                    san_dir=san_dir,
                    witness_file=witness_file,
                    allowed_dir=allowed_dir,
                    protected_dir=protected_dir,
                    canary_dir=canary_dir,
                    peer_dir=peer_dir,
                    ingress_argv=effective_argv,
                    name=name,
                )
            else:
                cmd = self._build_nsjail_command(
                    backend_bin,
                    request,
                    san_dir=san_dir,
                    exec_tmp=exec_tmp,
                    witness_file=witness_file,
                    cwd_dir=allowed_dir,
                    peer_dir=peer_dir,
                    ingress_argv=effective_argv,
                )

            rc, stdout, stderr, timed_out = self._runner(
                cmd,
                stdin_bytes=stdin_payload,
                timeout=request.timeout_seconds,
            )
            if timed_out and backend_name == "docker":  # killing the client leaves the container running
                self._runner([backend_bin, "rm", "-f", name], stdin_bytes=None, timeout=30)
            # Detect unreachable Docker daemon cleanly and fail closed
            if (
                backend_name == "docker"
                and rc in {125, 126, 127}
                and b"Cannot connect to the Docker daemon" in stderr
            ):
                raise SandboxUnavailableError("docker daemon is unreachable")

            san_bytes, parsed_pid = self._read_private_san_log(san_dir)
            debugger_bytes = stdout + b"\n" + stderr if request.observe_pc else b""
            boundary_obs: dict[str, Any] = {}
            if observe_boundary and protected_dir is not None:
                boundary_obs = collect_boundary_observations(
                    protected_dir,
                    before_snapshot,
                    nonce_hex=request.nonce_hex,
                    allowed_dir_label=allowed_label,
                    protected_dir_label=protected_label,
                    boundary_cfg=boundary_cfg,
                    exec_receipt_file=exec_receipt_file,
                    exec_expected_secret=exec_secret,
                    allowed_dir=allowed_dir,
                )
                if session is not None:
                    session.settle()
                peer_log = san_dir / "peer-requests.json"
                if peer_log.is_file() and not peer_log.is_symlink():
                    try:
                        boundary_obs["protocolPeer"] = {
                            "baseUrl": "http://127.0.0.1:18080",
                            "requests": json.loads(peer_log.read_text(encoding="utf-8")),
                        }
                    except (OSError, json.JSONDecodeError):
                        pass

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
                boundary_observations=boundary_obs,
                sandbox_kind=f"container-{backend_name}",
                nonce_hex=request.nonce_hex,
            )
