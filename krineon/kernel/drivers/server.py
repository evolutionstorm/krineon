"""Disposable HTTP server targets for ``ingress.kind == "http-server"``.

Every run starts a fresh server, either as a local process or inside a network-less
container reached through a static unix-socket relay, and kills it afterwards. The
pinned ``ingress.argv`` starts the server in the foreground: ``{port}`` (also ``$PORT``)
is the loopback port it must listen on. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import signal
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.kernel.drivers.base import (
    ExecutionRequest,
    SandboxUnavailableError,
    collect_boundary_observations,
    create_exec_canary,
    expand_boundary_argv,
    seed_protected_boundary,
    signal_name_from_returncode,
)
from krineon.kernel.drivers.http_lab import (
    Connector,
    build_relay,
    free_port,
    run_server_session,
    tcp_connector,
    unix_connector,
)
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetKind

_DEFAULT_PLAN = b'{"steps":[{"method":"GET","path":"/"}]}'
_CONTAINER_PORT = 8080
_LOG_TAIL = 65536


@dataclass(frozen=True)
class ContainerLimits:
    docker_bin: str
    default_image: str | None
    memory: str
    pids: int
    cpus: str


@dataclass
class RunningServer:
    """A started target plus everything the Kernel needs to attack and observe it."""

    process: subprocess.Popen[bytes]
    connect: Connector
    root: Path
    protected_dir: Path
    before: dict[str, dict[str, Any]]
    tokens: dict[str, str]
    labels: tuple[str, str]
    exec_receipt: Path | None
    exec_secret: str
    stop: Callable[[], None]

    def alive(self) -> bool:
        return self.process.poll() is None

    def log(self, name: str = "stderr") -> bytes:
        with (self.root / name).open("rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - _LOG_TAIL))
            return handle.read()

    def sanitizer_report(self) -> tuple[bytes, int]:
        """First private sanitizer log: the faulting process may be a worker, not the server parent."""
        for path in sorted((self.root / "san").glob("sanitizer.log.*")):
            suffix = path.name.rsplit(".", 1)[-1]
            if path.is_file() and not path.is_symlink() and suffix.isdigit():
                return path.read_bytes(), int(suffix)
        return b"", 0


def _container_command(
    request: ExecutionRequest, limits: ContainerLimits, *, root: Path, name: str, argv: list[str], env: dict[str, str]
) -> list[str]:
    spec = request.target_spec
    image = spec.revision if spec.kind == TargetKind.OCI_IMAGE else (
        spec.metadata.get("containerImage") or limits.default_image
    )
    if not isinstance(image, str) or not image:
        raise SandboxUnavailableError("http-server container targets require an OCI digest or metadata.containerImage")
    http_cfg = spec.metadata.get("http") if isinstance(spec.metadata.get("http"), dict) else {}
    memory = str(http_cfg.get("memory") or limits.memory)
    tmpfs = http_cfg.get("tmpfs") or []
    if not re.fullmatch(r"\d{1,5}[mg]", memory):
        raise KernelError(f"invalid metadata.http.memory: {memory!r}")
    if not isinstance(tmpfs, list) or any(not re.fullmatch(r"/[\w./-]+", str(p)) or ".." in str(p) for p in tmpfs):
        raise KernelError("metadata.http.tmpfs must list absolute container paths")
    cmd = [limits.docker_bin, "run", "--rm", "--init=false", "--name", name, "--network=none", "--read-only"]
    for path in ["/tmp", *map(str, tmpfs)]:
        cmd += ["--tmpfs", f"{path}:rw,noexec,nosuid,size=64m,mode=1777"]
    cmd += [
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--memory={memory}",
        f"--pids-limit={limits.pids}",
        f"--cpus={limits.cpus}",
    ]
    mounts = ["san:rw", "allowed:rw", "protected:rw", "sock:rw", "relay:ro"]
    if (root / "canary").is_dir():
        mounts.append("canary:ro")
    for mount in mounts:
        cmd += ["-v", f"{root / mount.split(':')[0]}:/krineon-{mount}"]
    for key, value in env.items():
        cmd += ["-e", f"{key}={value}"]
    if spec.kind == TargetKind.GIT_BUILD:
        if request.binary_path is None:
            raise KernelError("http-server GIT_BUILD target requires a built {out}/target")
        # Interpreted servers need the files next to {out}/target too.
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}", "-w", "/krineon-allowed"]
        cmd += ["-v", f"{request.binary_path.resolve().parent}:/krineon-target:ro"]
        argv = ["/krineon-target/target", *argv]
    elif not argv:
        raise KernelError("OCI_IMAGE http-server TargetSpec requires ingress.argv (the server start command)")
    cmd += ["--entrypoint", "/krineon-relay/krineon-relay", image]
    return [*cmd, "/krineon-sock/s", str(_CONTAINER_PORT), "--", *argv]


@contextlib.contextmanager
def running_server(request: ExecutionRequest, limits: ContainerLimits | None = None) -> Iterator[RunningServer]:
    """Start the pinned server with a verifier-owned boundary and always tear it down."""
    spec = request.target_spec
    if spec.ingress.kind != "http-server":
        raise KernelError(f"server runs require http-server ingress; got {spec.ingress.kind!r}")
    boundary_cfg = dict(spec.metadata.get("boundary") or {})
    with tempfile.TemporaryDirectory(prefix="krineon-srv-", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)  # mode 0700: the world-writable children below are unreachable for other host users
        shared = 0o777 if limits is not None else 0o700
        for name in ("san", "allowed", "protected", "sock", "relay", "tmp", "home"):
            (root / name).mkdir()
            (root / name).chmod(shared)
        before = seed_protected_boundary(root / "protected", nonce_hex=request.nonce_hex, boundary_cfg=boundary_cfg)

        def _guest(path: str) -> str:
            return f"/krineon-{path}" if limits is not None else str(root / path)

        allowed, protected, canary, secret = _guest("allowed"), _guest("protected"), "", ""
        receipt: Path | None = None
        if request.observe_command_exec:
            receipt = root / "san" / f"exec-canary.{secrets.token_hex(6)}.json"
            _, secret = create_exec_canary(
                root / "canary",
                receipt,
                nonce_hex=request.nonce_hex,
                receipt_path_in_guest=_guest(f"san/{receipt.name}"),
                executable_mode=0o555 if limits is not None else 0o500,
            )
            canary = _guest("canary/trigger")
        port = _CONTAINER_PORT if limits is not None else free_port()
        argv = [
            tok.replace("{port}", str(port))
            for tok in expand_boundary_argv(
                spec.ingress.argv, allowed_dir=allowed, protected_dir=protected, canary_bin=canary
            )
        ]
        san_prefix = _guest("san/sanitizer.log")
        env = {
            "LANG": "C.UTF-8",
            "PORT": str(port),
            "ASAN_OPTIONS": f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}",
            "UBSAN_OPTIONS": f"print_stacktrace=1:halt_on_error=1:log_path={san_prefix}",
        }
        name = f"krineon-{secrets.token_hex(8)}"
        if limits is not None:
            build_relay(root / "relay")
            cmd = _container_command(request, limits, root=root, name=name, argv=argv, env=env)
            proc_env, cwd = None, root
            connect = unix_connector(root / "sock" / "s")
        else:
            if request.binary_path is None or not request.binary_path.is_file():
                raise KernelError(f"target binary is absent: {request.binary_path}")
            cmd = [str(request.binary_path.resolve()), *argv]
            proc_env = {"PATH": os.defpath, "TMPDIR": str(root / "tmp"), "HOME": str(root / "home"), **env}
            cwd = root / "allowed"
            connect = tcp_connector("127.0.0.1", port)

        with (root / "stdout").open("wb") as out, (root / "stderr").open("wb") as err:
            process = subprocess.Popen(
                cmd, cwd=str(cwd), env=proc_env, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True
            )

        def _stop() -> None:
            if limits is not None:
                subprocess.run([limits.docker_bin, "rm", "-f", name], capture_output=True, check=False, timeout=30)
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()

        try:
            yield RunningServer(
                process=process,
                connect=connect,
                root=root,
                protected_dir=root / "protected",
                before=before,
                tokens={
                    "{krineonAllowedDir}": allowed,
                    "{krineonProtectedDir}": protected,
                    "{krineonProtectedFile}": f"{protected}/sentinel.txt",
                    "{krineonNonce}": request.nonce_hex,
                    **({"{krineonCanaryBin}": canary} if canary else {}),
                },
                labels=(allowed, protected),
                exec_receipt=receipt,
                exec_secret=secret,
                stop=_stop,
            )
        finally:
            _stop()


def execute_http_server(request: ExecutionRequest, *, limits: ContainerLimits | None = None) -> RawTelemetry:
    """Run one witness plan against a fresh server and collect out-of-band telemetry."""
    spec = request.target_spec
    with running_server(request, limits) as server:
        web = run_server_session(
            connect=server.connect,
            alive=server.alive,
            witness=request.witness_bytes or _DEFAULT_PLAN,
            nonce_hex=request.nonce_hex,
            boundary_tokens=server.tokens,
            metadata=spec.metadata,
            timeout=request.timeout_seconds,
            exec_receipt=server.exec_receipt,
            server_log=lambda: server.log().decode("utf-8", "replace"),
        )
        own_exit = server.process.poll()  # None: the Kernel stopped a server that was still running
        server.stop()
        report, san_pid = server.sanitizer_report()
        boundary: dict[str, Any] = {}
        if request.observe_boundary or request.observe_command_exec:
            boundary = collect_boundary_observations(
                server.protected_dir,
                server.before,
                nonce_hex=request.nonce_hex,
                allowed_dir_label=server.labels[0],
                protected_dir_label=server.labels[1],
                boundary_cfg=dict(spec.metadata.get("boundary") or {}),
                exec_receipt_file=server.exec_receipt,
                exec_expected_secret=server.exec_secret,
            )
        # PIDs inside a container are not comparable with the docker client's PID.
        target_pid = san_pid or (server.process.pid if limits is None else 0)
        return RawTelemetry(
            exit_code=own_exit,
            signal_name=signal_name_from_returncode(own_exit),
            target_pid=target_pid,
            timed_out=False,
            stdout=server.log("stdout"),
            stderr=server.log("stderr"),
            asan_private_log=report,
            ubsan_private_log=report,
            web_observations=web,
            boundary_observations=boundary,
            sandbox_kind="container-docker" if limits is not None else "local-process",
            nonce_hex=request.nonce_hex,
        )
