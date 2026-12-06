#!/usr/bin/env python3
"""Bounded WebSocket frame transport backed by krineon.kernel WebScopeContract."""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from krineon.kernel.drivers.web_broker import (
    PrincipalVault,
    WebScopeContract,
    redact_secrets,
)
from krineon.kernel.spec import KernelError

try:
    from web_protocol_codecs import parse_websocket_frame, websocket_frame
except ModuleNotFoundError:
    from scripts.web_protocol_codecs import parse_websocket_frame, websocket_frame


class WebSocketBrokerError(KernelError):
    """Raised when a bounded WebSocket exchange fails scope or framing checks."""


def _headers(sock: socket.socket, maximum: int = 64 * 1024) -> tuple[bytes, bytearray]:
    value = bytearray()
    while b"\r\n\r\n" not in value:
        chunk = sock.recv(4096)
        if not chunk:
            raise WebSocketBrokerError("WebSocket closed during handshake")
        value.extend(chunk)
        if len(value) > maximum:
            raise WebSocketBrokerError("WebSocket handshake headers exceed 64 KiB")
    head, extra = bytes(value).split(b"\r\n\r\n", 1)
    return head, bytearray(extra)


def _receive_exact(sock: socket.socket, size: int, pending: bytearray) -> bytes:
    while len(pending) < size:
        chunk = sock.recv(max(1, size - len(pending)))
        if not chunk:
            raise WebSocketBrokerError("WebSocket closed during a frame")
        pending.extend(chunk)
    value = bytes(pending[:size])
    del pending[:size]
    return value


def _frame(sock: socket.socket, maximum: int, pending: bytearray | None = None) -> bytes:
    buffered = pending if pending is not None else bytearray()
    header = _receive_exact(sock, 2, buffered)
    length = header[1] & 0x7F
    extension = b""
    if length == 126:
        extension = _receive_exact(sock, 2, buffered)
        length = int.from_bytes(extension, "big")
    elif length == 127:
        extension = _receive_exact(sock, 8, buffered)
        length = int.from_bytes(extension, "big")
    if length > maximum:
        raise WebSocketBrokerError("WebSocket response frame exceeds its cap")
    mask = _receive_exact(sock, 4, buffered) if header[1] & 0x80 else b""
    payload = _receive_exact(sock, length, buffered)
    return header + extension + mask + payload


def execute_frames(
    *,
    url: str,
    scope: WebScopeContract,
    frames: list[bytes],
    vault: PrincipalVault | None = None,
    principal_id: str | None = None,
    timeout: float = 5.0,
    max_frame_bytes: int = 65536,
) -> dict[str, Any]:
    """Send bounded WebSocket frames inside WebScopeContract and return redacted transcripts."""
    if len(frames) > 16:
        raise WebSocketBrokerError("WebSocket broker permits at most 16 frames per exchange")
    parsed = urlsplit(url)
    http_equiv = url.replace("ws://", "http://", 1).replace("wss://", "https://", 1)
    scope.validate_request("GET", http_equiv)

    host = parsed.hostname
    if not host:
        raise WebSocketBrokerError(f"invalid WebSocket URL: {url!r}")
    port = parsed.port or (443 if parsed.scheme in {"wss", "https"} else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

    extra_headers: dict[str, str] = {}
    secrets_list: list[str] = []
    if vault is not None:
        secrets_list = vault.all_secret_values()
        if principal_id:
            creds = vault.get(principal_id)
            extra_headers.update(creds.headers)
            if creds.cookies:
                extra_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in creds.cookies.items())

    key = base64.b64encode(os.urandom(16)).decode("ascii")
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket = raw_sock
    if parsed.scheme in {"wss", "https"}:
        sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)

    transcript: list[dict[str, Any]] = []
    try:
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {parsed.netloc}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in extra_headers.items():
            req_lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8"))
        head, pending = _headers(sock)
        if b"101" not in head.splitlines()[0]:
            raise WebSocketBrokerError("WebSocket upgrade rejected by server")

        for payload in frames:
            if len(payload) > max_frame_bytes:
                raise WebSocketBrokerError("outbound WebSocket frame exceeds max_frame_bytes")
            sock.sendall(websocket_frame(payload, mask=os.urandom(4)))
            raw_reply = _frame(sock, max_frame_bytes, pending)
            parsed_reply = parse_websocket_frame(raw_reply)
            reply_bytes = bytes(parsed_reply.get("payload") or b"")
            transcript.append(
                {
                    "sentSha256": hashlib.sha256(payload).hexdigest(),
                    "receivedSha256": hashlib.sha256(reply_bytes).hexdigest(),
                    "receivedRedacted": redact_secrets(
                        reply_bytes.decode("utf-8", "replace"), secrets_list
                    ),
                }
            )
    finally:
        sock.close()

    return {
        "url": redact_secrets(url, secrets_list),
        "framesSent": len(frames),
        "transcript": transcript,
    }
