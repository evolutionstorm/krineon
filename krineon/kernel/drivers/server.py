"""Disposable HTTP server targets for ``ingress.kind == "http-server"``.

Every run starts a fresh server, either as a local process or inside a network-less
container reached through a static unix-socket relay, and kills it afterwards. The
pinned ``ingress.argv`` starts the server in the foreground: ``{port}`` (also ``$PORT``)
is the loopback port it must listen on. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.kernel.captures import expand_bytes
from krineon.kernel.drivers.base import (
    ExecutionRequest,
    SandboxUnavailableError,
    collect_boundary_observations,
    create_exec_canary,
    expand_boundary_argv,
    materialize_boundary_witness,
    seed_protected_boundary,
    signal_name_from_returncode,
)
from krineon.kernel.drivers.http_lab import (
    Connector,
    build_relay,
    free_port,
    lab_sender,
    run_server_session,
    tcp_connector,
    unix_connector,
    wait_ready,
)
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetKind

_DEFAULT_PLAN = b'{"steps":[{"method":"GET","path":"/"}]}'
_CONTAINER_PORT = 8080
_PEER_PORT = 8081  # where the relay answers other containers of the same chain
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
    base_url: str = ""  # how other targets of the same chain reach it, if they can

    def alive(self) -> bool:
        return self.process.poll() is None

    def log(self, name: str = "stderr") -> bytes:
        with (self.root / name).open("rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - _LOG_TAIL))
            return handle.read()

    def sanitizer_logs(self) -> set[Path]:
        return set((self.root / "san").glob("sanitizer.log.*"))

    def sanitizer_report(self, seen: set[Path]) -> tuple[bytes, int]:
        """First new private sanitizer log: the faulting process may be a worker, not the server parent."""
        for path in sorted(self.sanitizer_logs() - seen):
            suffix = path.name.rsplit(".", 1)[-1]
            if path.is_file() and not path.is_symlink() and suffix.isdigit():
                return path.read_bytes(), int(suffix)
        return b"", 0


def _container_command(
    request: ExecutionRequest, limits: ContainerLimits, *, dirs: dict[str, Path], name: str, argv: list[str], env: dict[str, str]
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
    cmd = [limits.docker_bin, "run", "--rm", "--init=false", "--name", name, "--read-only"]
    network = request.session.network if request.session else ""
    cmd.append(f"--network={network or 'none'}")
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
    if "canary" in dirs:
        mounts.append("canary:ro")
    for mount in mounts:
        cmd += ["-v", f"{dirs[mount.split(':')[0]]}:/krineon-{mount}"]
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
    return [*cmd, "/krineon-sock/s", f"{_CONTAINER_PORT}:{_PEER_PORT}" if network else str(_CONTAINER_PORT), "--", *argv]


@contextlib.contextmanager
def running_server(
    request: ExecutionRequest,
    limits: ContainerLimits | None = None,
    *,
    extra_env: dict[str, str] | None = None,
) -> Iterator[RunningServer]:
    """Start the pinned HTTP or TCP server with a verifier-owned boundary and always tear it down."""
    spec = request.target_spec
    if spec.ingress.kind not in {"http-server", "tcp-server"}:
        raise KernelError(f"server runs require http-server or tcp-server ingress; got {spec.ingress.kind!r}")
    boundary_cfg = dict(spec.metadata.get("boundary") or {})
    with tempfile.TemporaryDirectory(prefix="krineon-srv-", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)  # mode 0700: the world-writable children below are unreachable for other host users
        shared = 0o777 if limits is not None else 0o700
        session = request.session
        dirs = {name: root / name for name in ("san", "allowed", "protected", "sock", "relay", "tmp", "home")}
        for path in dirs.values():
            path.mkdir()
            path.chmod(shared)
        if session is not None:
            dirs.update(allowed=session.allowed, protected=session.protected)
            before = session.begin_step()
        else:
            before = seed_protected_boundary(
                dirs["protected"], nonce_hex=request.nonce_hex, boundary_cfg=boundary_cfg, allowed_dir=dirs["allowed"]
            )

        def _guest(path: str) -> str:
            top, _, rest = path.partition("/")
            return f"/krineon-{path}" if limits is not None else str(dirs[top] / rest)

        allowed, protected, canary, secret = _guest("allowed"), _guest("protected"), "", ""
        receipt: Path | None = None
        if request.observe_command_exec and session is not None:
            script, secret, receipt = session.canary(dirs["san"], guest=limits is not None)
            dirs["canary"] = script.parent
            canary = _guest("canary/trigger")
        elif request.observe_command_exec:
            dirs["canary"] = root / "canary"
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
        upstream_url = str((extra_env or {}).get("UPSTREAM_URL") or "")
        argv = [
            tok.replace("{port}", str(port)).replace("{upstream}", upstream_url)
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
            "TSAN_OPTIONS": f"halt_on_error=1:exitcode=66:symbolize=1:log_path={san_prefix}",
            "MSAN_OPTIONS": f"abort_on_error=1:symbolize=1:log_path={san_prefix}",
            **dict(request.env_overrides or {}),
            **(extra_env or {}),
        }
        name = f"krineon-{secrets.token_hex(8)}"
        scheme = "tcp" if spec.ingress.kind == "tcp-server" else "http"
        base_url = f"{scheme}://127.0.0.1:{port}"
        if limits is not None:
            base_url = f"{scheme}://{name}:{_PEER_PORT}" if session is not None and session.network else ""
            build_relay(root / "relay")
            cmd = _container_command(request, limits, dirs=dirs, name=name, argv=argv, env=env)
            proc_env, cwd = None, root
            connect = unix_connector(root / "sock" / "s")
        else:
            if request.binary_path is None or not request.binary_path.is_file():
                raise KernelError(f"target binary is absent: {request.binary_path}")
            cmd = [str(request.binary_path.resolve()), *argv]
            proc_env = {"PATH": os.defpath, "TMPDIR": str(root / "tmp"), "HOME": str(root / "home"), **env}
            cwd = dirs["allowed"]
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
                protected_dir=dirs["protected"],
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
                base_url=base_url,
            )
        finally:
            _stop()


@contextlib.contextmanager
def _ready_running_server(
    request: ExecutionRequest,
    limits: ContainerLimits | None,
    extra_env: dict[str, str] | None,
) -> Iterator[RunningServer]:
    """Start a server and wait until it answers, retrying transient ephemeral port bind collisions."""
    attempts = 1 if limits is not None else 4
    for attempt in range(attempts):
        with contextlib.ExitStack() as stack:
            srv = stack.enter_context(running_server(request, limits, extra_env=extra_env))
            log = lambda: srv.log().decode("utf-8", "replace")  # noqa: E731
            try:
                if request.target_spec.ingress.kind == "tcp-server":
                    wait_tcp_ready(srv.connect, srv.alive, request.target_spec.metadata, log)
                else:
                    wait_ready(lab_sender(srv.connect, {}, 2.0), srv.alive, request.target_spec.metadata, log)
            except SandboxUnavailableError as exc:
                if "Address already in use" not in str(exc) or attempt + 1 >= attempts:
                    raise
                time.sleep(0.05)
                continue
            yield srv
            return


def session_server(request: ExecutionRequest, limits: ContainerLimits | None = None) -> RunningServer:
    """The server of this target for the current chain run, started on first use."""
    extra = dict(request.session.service_env) if request.session and request.session.service_env else None
    return request.session.server(request.target_spec.spec_id, lambda: _ready_running_server(request, limits, extra))


def wait_tcp_ready(
    connect: Connector, alive: Callable[[], bool], metadata: dict[str, Any], server_log: Callable[[], str]
) -> None:
    """Wait until a tcp-server accepts a TCP connection."""
    tcp_cfg = metadata.get("tcp") if isinstance(metadata.get("tcp"), dict) else (
        metadata.get("http") if isinstance(metadata.get("http"), dict) else {}
    )
    deadline = time.monotonic() + float(tcp_cfg.get("startupSeconds") or 30)
    while True:
        try:
            sock = connect(0.5)
            sock.close()
            return
        except OSError:
            if not alive() or time.monotonic() > deadline:
                state = "did not accept TCP connections" if alive() else "exited during startup"
                raise SandboxUnavailableError(f"tcp-server target {state}: {' '.join(server_log().split())[-300:]}")
            time.sleep(0.05)


def reachable_server(request: ExecutionRequest, limits: ContainerLimits | None = None) -> RunningServer:
    """A chain server that other targets are about to contact, so it must already answer."""
    server = session_server(request, limits)
    log = lambda: server.log().decode("utf-8", "replace")  # noqa: E731
    if request.target_spec.ingress.kind == "tcp-server":
        wait_tcp_ready(server.connect, server.alive, request.target_spec.metadata, log)
    else:
        wait_ready(lab_sender(server.connect, {}, 2.0), server.alive, request.target_spec.metadata, log)
    return server


def _tcp_exchange(
    connect: Connector,
    witness: bytes,
    *,
    tokens: dict[str, str],
    bindings: dict[str, bytes] | None,
    timeout: float,
    alive: Callable[[], bool],
) -> tuple[bytes, list[str]]:
    """Run raw bytes or a JSON ``{"turns": [...]}`` script over a TCP server connection."""
    turns: list[dict[str, Any]]
    try:
        doc = json.loads(witness.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get("turns"), list):
        turns = [t for t in doc["turns"] if isinstance(t, dict)]
    else:
        turns = [{"rawBytes": witness, "recvBytes": 65536, "recvTimeout": min(timeout, 2.0)}]

    def _subst_bytes(data: bytes) -> bytes:
        out = data
        if bindings:
            out = expand_bytes(out, bindings)
        for k, v in tokens.items():
            out = out.replace(k.encode("utf-8"), v.encode("utf-8", "surrogateescape"))
        return out

    received = bytearray()
    errors: list[str] = []
    sock: socket.socket | None = None
    try:
        for idx, turn in enumerate(turns):
            if sock is None or turn.get("newConnection"):
                if sock is not None:
                    with contextlib.suppress(OSError):
                        sock.close()
                try:
                    sock = connect(min(timeout, 5.0))
                except OSError as exc:
                    errors.append(f"turn {idx} connect: {type(exc).__name__}")
                    sock = None
                    break
            if delay := float(turn.get("delayMs") or 0):
                time.sleep(min(delay / 1000.0, 2.0))
            payload = b""
            if "rawBytes" in turn:
                payload = _subst_bytes(turn["rawBytes"])
            elif turn.get("sendBase64") is not None:
                payload = _subst_bytes(base64.b64decode(str(turn["sendBase64"]), validate=True))
            elif turn.get("sendLine") is not None:
                payload = _subst_bytes((str(turn["sendLine"]) + "\n").encode("utf-8", "surrogateescape"))
            elif turn.get("send") is not None:
                payload = _subst_bytes(str(turn["send"]).encode("utf-8", "surrogateescape"))
            if payload:
                try:
                    sock.settimeout(min(timeout, 5.0))
                    sock.sendall(payload)
                except OSError as exc:
                    errors.append(f"turn {idx} send: {type(exc).__name__}")
            if turn.get("halfClose"):
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_WR)
            want = int(turn.get("recvBytes", 65536))
            until = str(turn.get("recvUntil") or "").encode("utf-8") if turn.get("recvUntil") else b""
            rtimeout = float(turn.get("recvTimeout", min(timeout, 1.5)))
            if want > 0:
                buf = bytearray()
                deadline = time.monotonic() + rtimeout
                while len(buf) < want and time.monotonic() < deadline:
                    rem = max(0.05, deadline - time.monotonic())
                    sock.settimeout(min(rem, 0.25 if buf and not until else rem))
                    try:
                        chunk = sock.recv(min(4096, want - len(buf)))
                    except socket.timeout:
                        if buf and not until:
                            break
                        if not alive():
                            break
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if until and until in buf:
                        break
                received.extend(buf)
    finally:
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()
    return bytes(received), errors


def execute_tcp_server(request: ExecutionRequest, *, limits: ContainerLimits | None = None) -> RawTelemetry:
    """Run one witness or multi-turn TCP script against a disposable tcp-server target."""
    spec, session = request.target_spec, request.session
    attempts = 1 if (session is not None or limits is not None) else 4
    for attempt in range(attempts):
        try:
            return _execute_tcp_server_once(request, limits=limits)
        except SandboxUnavailableError as exc:
            if "Address already in use" not in str(exc) or attempt + 1 >= attempts:
                raise
            time.sleep(0.05)
    raise AssertionError("unreachable")


def _execute_tcp_server_once(request: ExecutionRequest, *, limits: ContainerLimits | None = None) -> RawTelemetry:
    spec, session = request.target_spec, request.session
    with contextlib.nullcontext(session_server(request, limits)) if session else running_server(request, limits) as server:
        if session:
            server.before = session.begin_step()
        known_logs = server.sanitizer_logs() if session else set()
        log = lambda: server.log().decode("utf-8", "replace")  # noqa: E731
        wait_tcp_ready(server.connect, server.alive, spec.metadata, log)
        canary = f"KRINEON-CANARY-{request.nonce_hex}"
        all_tokens = {"{nonce}": request.nonce_hex, "{verifierCanary}": canary, **server.tokens}
        received, errors = _tcp_exchange(
            server.connect,
            request.witness_bytes or b"",
            tokens=all_tokens,
            bindings=request.bindings,
            timeout=request.timeout_seconds,
            alive=server.alive,
        )
        if server.exec_receipt is not None and (not session or session.step_waits_for_canary):
            settle = time.monotonic() + 2.0
            while time.monotonic() < settle and not (server.exec_receipt.is_file() and server.exec_receipt.stat().st_size):
                time.sleep(0.05)
        else:
            time.sleep(0.15)
        own_exit = server.process.poll()
        if not session:
            server.stop()
        report, san_pid = server.sanitizer_report(known_logs)
        boundary: dict[str, Any] = {}
        if request.observe_boundary or request.observe_command_exec or session:
            boundary = collect_boundary_observations(
                server.protected_dir,
                server.before,
                nonce_hex=request.nonce_hex,
                allowed_dir_label=server.labels[0],
                protected_dir_label=server.labels[1],
                boundary_cfg=dict(spec.metadata.get("boundary") or {}),
                exec_receipt_file=server.exec_receipt,
                exec_expected_secret=server.exec_secret,
                allowed_dir=server.root / "allowed",
            )
        if session:
            session.settle()
        target_pid = san_pid or (server.process.pid if limits is None else 0)
        return RawTelemetry(
            exit_code=own_exit,
            signal_name=signal_name_from_returncode(own_exit),
            target_pid=target_pid,
            timed_out=False,
            stdout=received + server.log("stdout"),
            stderr=server.log("stderr"),
            asan_private_log=report,
            ubsan_private_log=report,
            web_observations={"serverSession": True, "tcpSession": True, "errors": errors, "serverAlive": server.alive()},
            boundary_observations=boundary,
            sandbox_kind="container-docker" if limits is not None else "local-process",
            nonce_hex=request.nonce_hex,
        )


@contextlib.contextmanager
def private_network(docker_bin: str) -> Iterator[str]:
    """A bridge between the containers of one chain, without a route to the host or anywhere else."""
    name = f"krineon-net-{secrets.token_hex(8)}"
    isolated = ["--internal", "--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated"]
    made = subprocess.run(
        [docker_bin, "network", "create", *isolated, name], capture_output=True, text=True, check=False, timeout=60
    )
    if made.returncode:  # an older Docker would leave the host reachable, so there is no fallback
        raise SandboxUnavailableError(f"no isolated container network (needs Docker 28): {' '.join(made.stderr.split())[-200:]}")
    try:
        yield name
    finally:
        subprocess.run([docker_bin, "network", "rm", name], capture_output=True, check=False, timeout=60)


def execute_http_server(request: ExecutionRequest, *, limits: ContainerLimits | None = None) -> RawTelemetry:
    """Run one witness plan against a server and collect out-of-band telemetry.

    The server is fresh, except in a chain that shares its workspace: there it stays up between steps.
    """
    attempts = 1 if (request.session is not None or limits is not None) else 4
    for attempt in range(attempts):
        try:
            return _execute_http_server_once(request, limits=limits)
        except SandboxUnavailableError as exc:
            if "Address already in use" not in str(exc) or attempt + 1 >= attempts:
                raise
            time.sleep(0.05)
    raise AssertionError("unreachable")


def _execute_http_server_once(request: ExecutionRequest, *, limits: ContainerLimits | None = None) -> RawTelemetry:
    spec, session = request.target_spec, request.session
    with contextlib.nullcontext(session_server(request, limits)) if session else running_server(request, limits) as server:
        if session:
            server.before = session.begin_step()
        known_logs = server.sanitizer_logs() if session else set()
        captured: dict[str, bytes] = {}
        web = run_server_session(
            connect=server.connect,
            alive=server.alive,
            witness=request.witness_bytes or _DEFAULT_PLAN,
            nonce_hex=request.nonce_hex,
            boundary_tokens=server.tokens,
            metadata=spec.metadata,
            timeout=request.timeout_seconds,
            exec_receipt=server.exec_receipt if not session or session.step_waits_for_canary else None,
            server_log=lambda: server.log().decode("utf-8", "replace"),
            bindings=request.bindings,
            captures=request.captures,
            captured=captured,
            peer_connectors=dict(session.service_connectors) if session else None,
        )
        own_exit = server.process.poll()  # None: the Kernel stopped a server that was still running
        if not session:
            server.stop()
        report, san_pid = server.sanitizer_report(known_logs)
        boundary: dict[str, Any] = {}
        if request.observe_boundary or request.observe_command_exec or session:
            boundary = collect_boundary_observations(
                server.protected_dir,
                server.before,
                nonce_hex=request.nonce_hex,
                allowed_dir_label=server.labels[0],
                protected_dir_label=server.labels[1],
                boundary_cfg=dict(spec.metadata.get("boundary") or {}),
                exec_receipt_file=server.exec_receipt,
                exec_expected_secret=server.exec_secret,
                allowed_dir=server.root / "allowed",
            )
        if session:
            session.settle()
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
            captured=captured,
        )
