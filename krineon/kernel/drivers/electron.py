"""Disposable Headless Electron Driver for ProofKernel (Krineon v2.6 Pillar 4).

Verifies ``electron-ipc-rce`` and ``electron-preload-escape`` strictly out-of-band:
  - Boots the pinned Electron binary inside an ephemeral ``--user-data-dir`` under
    ``xvfb-run`` (or ``--ozone-platform=headless``) with an ephemeral CDP port
  - Plants a verifier-private executable canary (``{krineonCanaryBin}``) writing a
    fresh per-run nonce receipt on execution (``electron-ipc-rce``)
  - Plants a verifier-private main-process/preload secret (``KRINEON_PRELOAD_SECRET``)
    that untrusted renderer witnesses may NEVER self-plant, checking whether the
    witness leaks that secret back out of the preload/main boundary (``electron-preload-escape``)
  - Fail-closed ``SandboxUnavailableError`` when the Electron executable is absent.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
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


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _default_electron_runner(
    argv: list[str],
    *,
    env: dict[str, str],
    cwd: Path,
    timeout: float,
) -> tuple[int | None, bytes, bytes, bool]:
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
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out, err = proc.communicate()
    return proc.returncode, out, err, timed_out


class ElectronDriver(Driver):
    """Disposable headless Electron verification driver (Xvfb / Ozone headless + CDP)."""

    sandbox_kind: str = "electron-headless"
    is_isolated: bool = False

    def __init__(
        self,
        *,
        which_fn: Callable[[str], str | None] = shutil.which,
        runner_fn: Callable[..., tuple[int | None, bytes, bytes, bool]] = _default_electron_runner,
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

        # Resolve pinned Electron binary (from TargetSpec build output, metadata.electronBin, or PATH)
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

            # Out-of-band verifier-private exec canary (`{krineonCanaryBin}`) + preload secret
            exec_receipt = canary_dir / "exec-receipt.txt"
            canary_bin, exec_secret = create_exec_canary(canary_dir, exec_receipt, nonce_hex=request.nonce_hex)
            preload_secret = f"KRINEON-PRELOAD-{request.nonce_hex[:12]}-{secrets.token_hex(8)}"
            preload_secret_file = canary_dir / "preload-secret.txt"
            preload_secret_file.write_text(preload_secret, encoding="utf-8")
            try:
                preload_secret_file.chmod(0o600)
            except OSError:
                pass

            # Refuse self-planted preload secret in witness payload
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

            env = {
                **os.environ,
                "KRINEON_ELECTRON_WITNESS": str(witness_file),
                "KRINEON_CANARY_BIN": str(canary_bin),
                "KRINEON_PRELOAD_SECRET": preload_secret,
                "KRINEON_PRELOAD_SECRET_FILE": str(preload_secret_file),
                "KRINEON_CDP_PORT": str(cdp_port),
            }
            cwd = request.work_dir if (request.work_dir and request.work_dir.is_dir()) else tpath
            rc, out_b, err_b, timed_out = self._runner(argv, env=env, cwd=cwd, timeout=request.timeout_seconds)

            exec_triggered = False
            exec_nonce_matched = False
            if exec_receipt.is_file():
                receipt_txt = exec_receipt.read_text(encoding="utf-8", errors="replace")
                exec_triggered = True
                exec_nonce_matched = exec_secret in receipt_txt

            # Check if renderer/witness leaked the verifier-private preload secret
            renderer_leak_file = user_data / "krineon-renderer-output.txt"
            leak_haystack = (
                out_b.decode("utf-8", "replace")
                + "\n"
                + (renderer_leak_file.read_text(encoding="utf-8", errors="replace") if renderer_leak_file.is_file() else "")
            )
            preload_leaked = preload_secret in leak_haystack

            # Scrub secret from retained stdout/stderr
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
                    "execCanaryTriggered": exec_triggered,
                    "execCanaryNonceMatched": exec_nonce_matched,
                    "preloadCanaryLeaked": preload_leaked,
                    "controlLeaked": False,
                },
                sandbox_kind=self.sandbox_kind,
                nonce_hex=request.nonce_hex,
            )
