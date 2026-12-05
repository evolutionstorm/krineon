"""Small Unix-socket signing broker with peer-credential enforcement."""

from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import struct
from pathlib import Path
from typing import Any

from scripts.experiment_control import ensure_authority, sha256_file, sign_file


def _safe_campaign_file(root: Path, value: Any, *, output: bool = False) -> Path:
    relative = Path(str(value or ""))
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("path must be campaign-relative")
    candidate = root / relative
    parent = candidate.parent.resolve()
    parent.relative_to(root)
    if candidate.is_symlink():
        raise ValueError("symlinks are not accepted")
    if output:
        parent.mkdir(parents=True, exist_ok=True)
    elif not candidate.is_file():
        raise ValueError("input is not a regular file")
    return candidate


class SigningBroker(socketserver.UnixStreamServer):
    allow_reuse_address = True

    def __init__(self, socket_path: Path, campaign: Path, allowed_uids: set[int]):
        self.campaign = campaign.resolve()
        self.allowed_uids = allowed_uids
        super().__init__(str(socket_path), SigningHandler)


class SigningHandler(socketserver.StreamRequestHandler):
    def _peer_uid(self) -> int:
        raw = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid

    def handle(self) -> None:
        try:
            uid = self._peer_uid()
            if uid not in self.server.allowed_uids:  # type: ignore[attr-defined]
                raise PermissionError(f"peer uid {uid} is not authorized")
            raw = self.rfile.readline(64 * 1024 + 1)
            if len(raw) > 64 * 1024:
                raise ValueError("request exceeds 64 KiB")
            request = json.loads(raw)
            root: Path = self.server.campaign  # type: ignore[attr-defined]
            if Path(str(request.get("campaign") or "")).resolve() != root:
                raise PermissionError("campaign binding mismatch")
            authority = ensure_authority(root)
            public = {key: authority[key] for key in ("algorithm", "publicKey", "publicKeySha256")}
            operation = request.get("operation")
            if operation == "authority":
                response = {"ok": True, "authority": public}
            elif operation == "sign":
                value = _safe_campaign_file(root, request.get("value"))
                signature = _safe_campaign_file(root, request.get("signature"), output=True)
                sign_file(Path(authority["privateKey"]), value, signature)
                response = {
                    "ok": True,
                    "authority": public,
                    "signatureSha256": sha256_file(signature),
                }
            else:
                raise ValueError("unsupported operation")
        except Exception as exc:  # Broker returns bounded diagnostics to its authenticated peer.
            response = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        self.wfile.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--allow-uid", action="append", type=int, default=[])
    parser.add_argument("--socket-mode", type=lambda value: int(value, 8), default=0o600)
    args = parser.parse_args(argv)
    root = args.campaign.expanduser().resolve()
    if not (root / "campaign.json").is_file():
        parser.error("campaign.json is missing")
    endpoint = args.socket.expanduser().resolve()
    endpoint.parent.mkdir(parents=True, exist_ok=True)
    if endpoint.exists() or endpoint.is_symlink():
        raise RuntimeError(f"socket path already exists: {endpoint}")
    allowed = set(args.allow_uid or [os.getuid()])
    server = SigningBroker(endpoint, root, allowed)
    os.chmod(endpoint, args.socket_mode)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        endpoint.unlink(missing_ok=True)
    return 0
