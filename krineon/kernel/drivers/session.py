"""Ephemeral state shared by the steps of one chain run (Proof Kernel).

Every repetition gets a new session: one writable workspace, one protected directory, one
command canary, and servers that stay up from their first use to the end of the run.
"""

from __future__ import annotations

import contextlib
import dataclasses
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from krineon.kernel.drivers.base import (
    _snapshot_directory,
    collect_boundary_observations,
    create_exec_canary,
    seed_protected_boundary,
)
from krineon.kernel.oracles import RawTelemetry


class SharedSession:
    def __init__(self, root: Path, *, nonce_hex: str, boundary_cfg: dict[str, Any], network: str = "") -> None:
        self.root = root  # mode 0700, so the world-writable children stay private to the Verifier
        self.nonce_hex = nonce_hex
        self.network = network  # the private container network of this chain, or none
        self.boundary_cfg = boundary_cfg
        self.allowed, self.protected, self._private = (root / n for n in ("allowed", "protected", "private"))
        for path, mode in ((self.allowed, 0o777), (self.protected, 0o777), (self._private, 0o700)):
            path.mkdir()
            path.chmod(mode)
        self._before = seed_protected_boundary(
            self.protected, nonce_hex=nonce_hex, boundary_cfg=boundary_cfg, allowed_dir=self.allowed
        )
        self._canaries: dict[bool, tuple[Path, str, str]] = {}
        self._watched: dict[Path, str] = {}  # live canary receipt -> its secret
        self._fired = self._private / "fired.json"
        self._fired_secret = ""
        self._servers: dict[str, Any] = {}
        self._interactives: dict[str, Any] = {}
        self.service_env: dict[str, str] = {}
        self.service_connectors: dict[str, Any] = {}
        self._lock = threading.RLock()
        self._stack = contextlib.ExitStack()
        self.step_waits_for_canary = False  # only a step that claims command execution waits by itself

    def begin_step(self) -> dict[str, dict[str, Any]]:
        """Snapshot the protected directory, so a step is only credited with its own effects."""
        with self._lock:
            self.settle()
            files, _ = _snapshot_directory(self.protected)
            return {rel: {"sha256": info["sha256"], "size": info["size"]} for rel, info in files.items()}

    def canary(self, san_dir: Path, *, guest: bool) -> tuple[Path, str, Path]:
        """Return ``(script, secret, receipt)``. The path stays the same for every step of the run."""
        with self._lock:
            if guest not in self._canaries:
                name = f"exec-canary.{secrets.token_hex(6)}.json"
                script, secret = create_exec_canary(
                    self.root / ("canary-guest" if guest else "canary-host"),
                    self._private / name,
                    nonce_hex=self.nonce_hex,
                    receipt_path_in_guest=f"/krineon-san/{name}" if guest else None,
                    executable_mode=0o555 if guest else 0o500,
                )
                self._canaries[guest] = (script, secret, name)
            script, secret, name = self._canaries[guest]
            receipt = (san_dir if guest else self._private) / name
            self._watched[receipt] = secret
            return script, secret, receipt

    def settle(self) -> None:
        """Keep the first canary receipt of the run and re-arm the live ones."""
        with self._lock:
            for receipt, secret in self._watched.items():
                if receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_size:
                    if not self._fired_secret:
                        self._fired.write_bytes(receipt.read_bytes())
                        self._fired_secret = secret
                    receipt.unlink()

    def wait_for_canary(self, seconds: float = 2.0) -> None:
        """A server may start the canary after it answered, so the run ends with one last look."""
        deadline = time.monotonic() + seconds
        self.settle()
        while (self._servers or self._interactives) and self._watched and not self._fired_secret and time.monotonic() < deadline:
            time.sleep(0.05)
            self.settle()

    def server(self, key: str, start: Any) -> Any:
        """Start a server once and keep it until the run ends."""
        with self._lock:
            if key not in self._servers:
                self._servers[key] = self._stack.enter_context(start())
            return self._servers[key]

    def interactive(self, key: str, start: Any) -> Any:
        """Start a persistent single-process interactive stdio target once and keep it across steps."""
        with self._lock:
            if key not in self._interactives:
                self._interactives[key] = self._stack.enter_context(start())
            return self._interactives[key]

    def whole_run(self, telemetry: RawTelemetry) -> RawTelemetry:
        """The last step's telemetry with every boundary effect since the run began.

        Judging the terminal oracle on the last step alone would hide an effect that an
        earlier step already had, and make the last step look necessary.
        """
        self.wait_for_canary()
        observed = collect_boundary_observations(
            self.protected,
            self._before,
            nonce_hex=self.nonce_hex,
            allowed_dir_label=str(self.allowed),
            protected_dir_label=str(self.protected),
            boundary_cfg=self.boundary_cfg,
            exec_receipt_file=self._fired if self._fired_secret else None,
            exec_expected_secret=self._fired_secret,
            allowed_dir=self.allowed,
        )
        return dataclasses.replace(telemetry, boundary_observations=observed)

    def staged_files(self) -> dict[str, str]:
        """Workspace files that hold the run nonce, with their digests."""
        files, _ = _snapshot_directory(self.allowed)
        return {rel: info["sha256"] for rel, info in files.items() if self.nonce_hex.encode() in info["raw"]}

    def close(self) -> None:
        self._stack.close()
