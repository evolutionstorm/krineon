"""Stateless bounded WebSocket client backed by krineon.kernel WebScopeContract.

Migrated from ``scripts/web_websocket_broker.py`` with zero imports from legacy
``scripts/``.
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
from typing import Any
from urllib.parse import urlsplit

from krineon.kernel.drivers.web_broker import (
    PrincipalVault,
    WebScopeContract,
    redact_secrets,
)
from krineon.kernel.spec import KernelError


class WebSocketDiscoveryError(KernelError):
    """Raised when bounded WebSocket discovery fails framing or scope checks."""


def encode_ws_frame(payload: bytes, *, opcode: int = 0x1, mask: bytes | None = None) -> bytes:
    """Encode one RFC 6455 WebSocket frame with optional 4-byte client mask."""
    first = 0x80 | (opcode & 0x0F)
    length = len(payload)
    mask_bit = 0x80 if mask is not None else 0x00
    if length < 126:
        header = bytes([first, mask_bit | length])
    elif length < 65536:
        header = bytes([first, mask_bit | 126]) + length.to_bytes(2, "big")
    else:
        header = bytes([first, mask_bit | 127]) + length.to_bytes(8, "big")
    if mask is None:
        return header + payload
    if len(mask) != 4:
        raise WebSocketDiscoveryError("WebSocket mask must be exactly 4 bytes")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return header + mask + masked


def decode_ws_frame(raw: bytes) -> dict[str, Any]:
    """Decode one complete RFC 6455 WebSocket frame."""
    if len(raw) < 2:
        raise WebSocketDiscoveryError("WebSocket frame truncated")
    opcode = raw[0] & 0x0F
    masked = bool(raw[1] & 0x80)
    length = raw[1] & 0x7F
    idx = 2
    if length == 126:
        length = int.from_bytes(raw[idx : idx + 2], "big")
        idx += 2
    elif length == 127:
        length = int.from_bytes(raw[idx : idx + 8], "big")
        idx += 8
    mask_key = b""
    if masked:
        mask_key = raw[idx : idx + 4]
        idx += 4
    body = raw[idx : idx + length]
    if masked:
        body = bytes(b ^ mask_key[i % 4] for i, b in enumerate(body))
    return {"opcode": opcode, "masked": masked, "payload": body}


def _read_exact(sock: socket.socket, size: int, pending: bytearray) -> bytes:
    while len(pending) < size:
        chunk = sock.recv(max(1, size - len(pending)))
        if not chunk:
            raise WebSocketDiscoveryError("WebSocket closed during frame read")
        pending.extend(chunk)
    out = bytes(pending[:size])
    del pending[:size]
    return out


def read_frame(sock: socket.socket, max_bytes: int, pending: bytearray | None = None) -> bytes:
    buf = pending if pending is not None else bytearray()
    head = _read_exact(sock, 2, buf)
    length = head[1] & 0x7F
    ext = b""
    if length == 126:
        ext = _read_exact(sock, 2, buf)
        length = int.from_bytes(ext, "big")
    elif length == 127:
        ext = _read_exact(sock, 8, buf)
        length = int.from_bytes(ext, "big")
    if length > max_bytes:
        raise WebSocketDiscoveryError("WebSocket frame exceeds configured limit")
    mask = _read_exact(sock, 4, buf) if head[1] & 0x80 else b""
    payload = _read_exact(sock, length, buf)
    return head + ext + mask + payload


def exchange_frames(
    *,
    url: str,
    scope: WebScopeContract,
    frames: list[bytes],
    vault: PrincipalVault | None = None,
    principal_id: str | None = None,
    timeout: float = 5.0,
    max_frame_bytes: int = 65536,
) -> dict[str, Any]:
    """Send bounded WebSocket frames within WebScopeContract and redact vault secrets."""
    if len(frames) > 16:
        raise WebSocketDiscoveryError("at most 16 frames permitted per bounded exchange")
    parsed = urlsplit(url)
    scope.validate_request(
        "GET",
        url.replace("ws://", "http://", 1).replace("wss://", "https://", 1),
    )
    host = parsed.hostname
    if not host:
        raise WebSocketDiscoveryError(f"invalid WebSocket URL: {url!r}")
    port = parsed.port or (443 if parsed.scheme in {"wss", "https"} else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

    headers: dict[str, str] = {}
    secrets_list = vault.all_secret_values() if vault is not None else []
    if vault is not None and principal_id:
        creds = vault.get(principal_id)
        headers.update(creds.headers)
        if creds.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in creds.cookies.items())

    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket = (
        ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
        if parsed.scheme in {"wss", "https"}
        else raw_sock
    )
    transcript: list[dict[str, Any]] = []
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {parsed.netloc}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
            *(f"{k}: {v}" for k, v in headers.items()),
        ]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        head_buf = bytearray()
        while b"\r\n\r\n" not in head_buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise WebSocketDiscoveryError("WebSocket closed during handshake")
            head_buf.extend(chunk)
        head, rest = bytes(head_buf).split(b"\r\n\r\n", 1)
        if b"101" not in head.splitlines()[0]:
            raise WebSocketDiscoveryError("WebSocket upgrade rejected")
        pending = bytearray(rest)
        for payload in frames:
            sock.sendall(encode_ws_frame(payload, mask=os.urandom(4)))
            reply = decode_ws_frame(read_frame(sock, max_frame_bytes, pending))["payload"]
            transcript.append(
                {
                    "sentSha256": hashlib.sha256(payload).hexdigest(),
                    "receivedSha256": hashlib.sha256(reply).hexdigest(),
                    "receivedRedacted": redact_secrets(reply.decode("utf-8", "replace"), secrets_list),
                }
            )
    finally:
        sock.close()
    return {"url": redact_secrets(url, secrets_list), "framesSent": len(frames), "transcript": transcript}
