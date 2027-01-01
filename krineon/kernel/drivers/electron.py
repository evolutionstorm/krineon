"""Disposable Headless Electron Driver for ProofKernel (Krineon v2.6.1 P1-1).

Verifies ``electron-ipc-rce`` and ``electron-preload-escape`` strictly out-of-band:
  - Boots the pinned Electron binary inside an ephemeral ``--user-data-dir`` under
    ``xvfb-run`` (or ``--ozone-platform=headless``) with an ephemeral CDP port
  - Connects to the allocated CDP WebSocket (``/json`` -> ``webSocketDebuggerUrl``)
    to deliver untrusted renderer payloads via ``Page.navigate`` / ``Runtime.evaluate``
    on stock ``.asar`` Electron builds without requiring app-side witness hooks
  - Plants a verifier-private executable canary (``{krineonCanaryBin}``) writing a
    fresh per-run nonce receipt on execution (``electron-ipc-rce``)
  - Plants a verifier-private main-process/preload secret ONLY in a mode-0600 file
    (``KRINEON_PRELOAD_SECRET_FILE`` — NEVER exported in ``process.env``!), read &
    unlinked once by the main-process hook so renderer env leaks cannot spoof it
  - Fail-closed ``SandboxUnavailableError`` when the Electron executable is absent.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from krineon.kernel.drivers.base import (
    Driver,
    ExecutionRequest,
    SandboxUnavailableError,
    create_exec_canary,
    signal_name_from_returncode,
)
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _ws_send_text(sock: socket.socket, text: str) -> None:
    payload = text.encode("utf-8")
    mask = os.urandom(4)
    n = len(payload)
    header = bytearray([0x81])
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise EOFError("WebSocket closed")
        buf.extend(chunk)
    return bytes(buf)


def _ws_recv_text(sock: socket.socket) -> str:
    while True:
        hdr = _ws_recv_exact(sock, 2)
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", _ws_recv_exact(sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _ws_recv_exact(sock, 8))[0]
        mask = _ws_recv_exact(sock, 4) if masked else b""
        data = _ws_recv_exact(sock, length)
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        if opcode == 0x8:
            raise EOFError("WebSocket close frame")
        if opcode == 0x9:
            continue  # ignore ping
        if opcode in (0x1, 0x2, 0x0):
            return data.decode("utf-8", "replace")


def drive_cdp_session(
    cdp_port: int,
    witness_doc: dict[str, Any],
    *,
    canary_bin: str = "",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Connect to Electron's CDP ``/json`` target and drive ``Page.navigate`` / ``Runtime.evaluate``."""
    info: dict[str, Any] = {"cdpConnected": False, "navigated": False, "evalOutput": ""}
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json", timeout=min(2.0, timeout)) as resp:
            targets = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return info
    ws_url = ""
    for item in targets if isinstance(targets, list) else ():
        if isinstance(item, dict) and item.get("webSocketDebuggerUrl"):
            ws_url = str(item["webSocketDebuggerUrl"])
            if item.get("type") == "page":
                break
    if not ws_url:
        return info

    parsed = urllib.parse.urlparse(ws_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or cdp_port
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected_accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")

    with socket.create_connection((host, port), timeout=min(2.0, timeout)) as sock:
        sock.settimeout(min(3.0, timeout))
        hs = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(hs)
        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf:
            chunk = sock.recv(4096)
            if not chunk:
                return info
            resp_buf += chunk
        hdr_text = resp_buf.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace")
        if "101" not in hdr_text.splitlines()[0] or expected_accept not in hdr_text:
            return info
        info["cdpConnected"] = True
        msg_id = 1

        def _cdp_call(method: str, params: dict[str, Any]) -> dict[str, Any]:
            nonlocal msg_id
            cid = msg_id
            msg_id += 1
            _ws_send_text(sock, json.dumps({"id": cid, "method": method, "params": params}))
            deadline = time.monotonic() + min(2.5, timeout)
            while time.monotonic() < deadline:
                raw = _ws_recv_text(sock)
                obj = json.loads(raw)
                if obj.get("id") == cid:
                    return obj
            return {}

        url = str(witness_doc.get("url") or "").replace("{krineonCanaryBin}", canary_bin).strip()
        if url:
            _cdp_call("Page.enable", {})
            _cdp_call("Page.navigate", {"url": url})
            info["navigated"] = True
            time.sleep(0.15)

        eval_js = str(witness_doc.get("evalJs") or "").replace("{krineonCanaryBin}", canary_bin).strip()
        if eval_js:
            rep = _cdp_call("Runtime.evaluate", {"expression": eval_js, "awaitPromise": True, "returnByValue": True})
            val = ((rep.get("result") or {}).get("result") or {}).get("value")
            if val is not None:
                info["evalOutput"] = json.dumps(val) if not isinstance(val, str) else val
    return info


def _default_electron_runner(
    argv: list[str],
    *,
    env: dict[str, str],
    cwd: Path,
    cdp_port: int,
    witness_doc: dict[str, Any],
    canary_bin: str,
    timeout: float,
) -> tuple[int | None, bytes, bytes, bool, dict[str, Any]]:
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )
    cdp_info: dict[str, Any] = {"cdpConnected": False, "navigated": False, "evalOutput": ""}
    timed_out = False
    own_exit: int | None = None
    driver_stopped = False
    need_cdp = bool(witness_doc.get("url") or witness_doc.get("evalJs"))
    deadline = time.monotonic() + max(1.0, timeout)

    # Poll for CDP target readiness while process is alive; exits immediately if one-shot binary finishes
    if need_cdp:
        cdp_deadline = min(deadline, time.monotonic() + min(4.0, timeout * 0.6))
        while time.monotonic() < cdp_deadline:
            if proc.poll() is not None:
                break
            cdp_info = drive_cdp_session(cdp_port, witness_doc, canary_bin=canary_bin, timeout=2.0)
            if cdp_info.get("cdpConnected"):
                time.sleep(0.2)
                own_exit = proc.poll()
                if own_exit is None:
                    driver_stopped = True
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        proc.terminate()
                break
            time.sleep(0.05)

    remaining = max(0.2, deadline - time.monotonic())
    try:
        out, err = proc.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        timed_out = not cdp_info.get("cdpConnected")
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out, err = proc.communicate()
    reported_rc = own_exit if driver_stopped else proc.returncode
    return reported_rc, out, err, timed_out, cdp_info


class ElectronDriver(Driver):
    """Disposable headless Electron verification driver (Xvfb / Ozone headless + CDP)."""

    sandbox_kind: str = "electron-headless"
    is_isolated: bool = False

    def __init__(
        self,
        *,
        which_fn: Callable[[str], str | None] = shutil.which,
        runner_fn: Callable[..., tuple[Any, ...]] = _default_electron_runner,
    ) -> None:
        self._which = which_fn
        self._runner = runner_fn

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        spec = request.target_spec
        if spec.ingress.kind != "electron-app":
            raise KernelError(f"ElectronDriver requires ingress.kind='electron-app'; got {spec.ingress.kind!r}")

        try:
            witness_doc = json.loads(request.witness_bytes.decode("utf-8")) if request.witness_bytes.strip() else {}
        except (UnicodeDecodeError, ValueError) as exc:
            raise KernelError(f"electron-app witness must be JSON: {exc}") from exc
        if not isinstance(witness_doc, dict):
            raise KernelError("electron-app witness must be a JSON object")

        electron_bin = ""
        if request.binary_path is not None and request.binary_path.is_file():
            electron_bin = str(request.binary_path)
        elif spec.metadata.get("electronBin"):
            electron_bin = str(spec.metadata["electronBin"])
        else:
            electron_bin = self._which("electron") or ""
        if not electron_bin or (not Path(electron_bin).is_file() and not self._which(electron_bin)):
            raise SandboxUnavailableError(
                f"Electron binary unavailable ({electron_bin or 'electron'}); pin metadata.electronBin or build target"
            )

        with tempfile.TemporaryDirectory(prefix="krineon-electron-") as tmp:
            tpath = Path(tmp)
            user_data = tpath / "user-data"
            user_data.mkdir(parents=True, exist_ok=True)
            canary_dir = tpath / "canary"
            canary_dir.mkdir(parents=True, exist_ok=True)

            # Out-of-band verifier-private exec canary (`{krineonCanaryBin}`) + mode-0600 preload secret file
            exec_receipt = canary_dir / "exec-receipt.txt"
            canary_bin, exec_secret = create_exec_canary(canary_dir, exec_receipt, nonce_hex=request.nonce_hex)
            preload_secret = f"KRINEON-PRELOAD-{request.nonce_hex[:12]}-{secrets.token_hex(8)}"
            preload_secret_file = canary_dir / "preload-secret.txt"
            preload_secret_file.write_text(preload_secret, encoding="utf-8")
            try:
                preload_secret_file.chmod(0o600)
            except OSError:
                pass

            raw_witness_txt = json.dumps(witness_doc)
            if preload_secret in raw_witness_txt:
                raise KernelError("electron-app witness may not self-plant verifier preload secret")

            expanded_txt = raw_witness_txt.replace("{krineonCanaryBin}", str(canary_bin))
            witness_file = tpath / "electron-witness.json"
            witness_file.write_text(expanded_txt, encoding="utf-8")

            cdp_port = _pick_free_port()
            xvfb = self._which("xvfb-run")
            argv: list[str] = []
            if xvfb and not spec.metadata.get("skipXvfb"):
                argv.extend([xvfb, "-a"])
            argv.append(electron_bin)
            argv.extend(
                [
                    f"--user-data-dir={user_data}",
                    f"--remote-debugging-port={cdp_port}",
                    "--no-first-run",
                    "--disable-gpu",
                ]
            )
            if not xvfb:
                argv.append("--ozone-platform=headless")

            for arg in spec.ingress.argv:
                argv.append(
                    str(arg)
                    .replace("{witness}", str(witness_file))
                    .replace("{cdpPort}", str(cdp_port))
                    .replace("{krineonCanaryBin}", str(canary_bin))
                )
            if witness_doc.get("deepLink"):
                argv.append(str(witness_doc["deepLink"]).replace("{krineonCanaryBin}", str(canary_bin)))

            # Security invariant (v2.6.1 P1-1): NEVER expose KRINEON_PRELOAD_SECRET in process.env!
            # Only pass the mode-0600 file path for main-process read-and-unlink.
            env = {k: v for k, v in os.environ.items() if k != "KRINEON_PRELOAD_SECRET"}
            for ek, ev in (request.env_overrides or {}).items():
                if ek != "KRINEON_PRELOAD_SECRET":
                    env[str(ek)] = str(ev)
            env.update(
                {
                    "KRINEON_ELECTRON_WITNESS": str(witness_file),
                    "KRINEON_CANARY_BIN": str(canary_bin),
                    "KRINEON_PRELOAD_SECRET_FILE": str(preload_secret_file),
                    "KRINEON_CDP_PORT": str(cdp_port),
                }
            )
            cwd = request.work_dir if (request.work_dir and request.work_dir.is_dir()) else tpath
            run_out = self._runner(
                argv,
                env=env,
                cwd=cwd,
                cdp_port=cdp_port,
                witness_doc=witness_doc,
                canary_bin=str(canary_bin),
                timeout=request.timeout_seconds,
            )
            if len(run_out) == 5:
                rc, out_b, err_b, timed_out, cdp_info = run_out
            else:
                rc, out_b, err_b, timed_out = run_out
                cdp_info = {"cdpConnected": False, "navigated": False, "evalOutput": ""}

            exec_triggered = False
            exec_nonce_matched = False
            if exec_receipt.is_file():
                receipt_txt = exec_receipt.read_text(encoding="utf-8", errors="replace")
                exec_triggered = True
                exec_nonce_matched = exec_secret in receipt_txt

            renderer_leak_file = user_data / "krineon-renderer-output.txt"
            leak_haystack = "\n".join(
                [
                    out_b.decode("utf-8", "replace"),
                    str(cdp_info.get("evalOutput") or ""),
                    renderer_leak_file.read_text(encoding="utf-8", errors="replace") if renderer_leak_file.is_file() else "",
                ]
            )
            preload_leaked = preload_secret in leak_haystack

            clean_out = out_b.replace(preload_secret.encode("utf-8"), b"[REDACTED-PRELOAD-SECRET]")
            clean_err = err_b.replace(preload_secret.encode("utf-8"), b"[REDACTED-PRELOAD-SECRET]")

            return RawTelemetry(
                exit_code=rc,
                signal_name=signal_name_from_returncode(rc),
                target_pid=0,
                timed_out=timed_out,
                stdout=clean_out,
                stderr=clean_err,
                boundary_observations={
                    "electronSession": True,
                    "headlessMode": "xvfb" if (xvfb and not spec.metadata.get("skipXvfb")) else "ozone-headless",
                    "cdpPort": cdp_port,
                    "cdpConnected": bool(cdp_info.get("cdpConnected")),
                    "cdpNavigated": bool(cdp_info.get("navigated")),
                    "preloadSecretInEnv": False,
                    "execCanaryTriggered": exec_triggered,
                    "execCanaryNonceMatched": exec_nonce_matched,
                    "preloadCanaryLeaked": preload_leaked,
                    "controlLeaked": False,
                },
                sandbox_kind=self.sandbox_kind,
                nonce_hex=request.nonce_hex,
            )
