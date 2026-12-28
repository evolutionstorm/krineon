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
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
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


def encode_ws_frame(
    payload: bytes,
    *,
    opcode: int = 0x1,
    mask: bytes | None = None,
    fin: bool = True,
    rsv: int = 0,
) -> bytes:
    """Encode one RFC 6455 WebSocket frame with configurable FIN, RSV1..3 bits, and optional 4-byte mask."""
    first = (0x80 if fin else 0x00) | ((rsv & 0x07) << 4) | (opcode & 0x0F)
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


def encode_ws_fragments(
    payload: bytes,
    *,
    chunk_size: int = 4,
    opcode: int = 0x1,
    mask: bytes | None = None,
    rsv: int = 0,
    interleave_ping: bytes | None = None,
) -> list[bytes]:
    """Encode ``payload`` as RFC 6455 fragmented frames, optionally interleaving a mid-message PING control frame."""
    step = max(1, int(chunk_size))
    chunks = [payload[i : i + step] for i in range(0, len(payload), step)] or [b""]
    frames: list[bytes] = []
    for idx, chunk in enumerate(chunks):
        is_first = idx == 0
        is_last = idx == len(chunks) - 1
        frames.append(
            encode_ws_frame(
                chunk,
                opcode=opcode if is_first else 0x0,
                mask=mask,
                fin=is_last,
                rsv=rsv if is_first else 0,
            )
        )
        if is_first and not is_last and interleave_ping is not None:
            frames.append(encode_ws_frame(interleave_ping, opcode=0x9, mask=mask, fin=True))
    return frames


H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def encode_h2_frame(frame_type: int, payload: bytes, *, flags: int = 0, stream_id: int = 0) -> bytes:
    """Encode one raw RFC 7540 HTTP/2 frame (9-byte header + payload)."""
    length = len(payload)
    if length >= (1 << 24):
        raise WebSocketDiscoveryError("HTTP/2 frame payload exceeds 24-bit maximum length")
    header = bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, frame_type & 0xFF, flags & 0xFF])
    header += struct.pack(">I", stream_id & 0x7FFFFFFF)
    return header + payload


def decode_h2_frame(raw: bytes) -> dict[str, Any]:
    """Decode one raw RFC 7540 HTTP/2 frame."""
    if len(raw) < 9:
        raise WebSocketDiscoveryError("HTTP/2 frame truncated")
    length = (raw[0] << 16) | (raw[1] << 8) | raw[2]
    frame_type = raw[3]
    flags = raw[4]
    stream_id = struct.unpack(">I", raw[5:9])[0] & 0x7FFFFFFF
    return {
        "length": length,
        "type": frame_type,
        "flags": flags,
        "streamId": stream_id,
        "payload": raw[9 : 9 + length],
    }


def encode_h2_continuation_split(
    header_block: bytes,
    *,
    stream_id: int = 1,
    chunk_size: int = 8,
    end_stream: bool = True,
) -> bytes:
    """Split an HPACK header block across HEADERS (type 0x1) + CONTINUATION (type 0x9) frames."""
    step = max(1, int(chunk_size))
    chunks = [header_block[i : i + step] for i in range(0, len(header_block), step)] or [b""]
    out = bytearray()
    for idx, chunk in enumerate(chunks):
        is_first = idx == 0
        is_last = idx == len(chunks) - 1
        flags = (0x01 if (is_first and end_stream) else 0x00) | (0x04 if is_last else 0x00)
        out.extend(encode_h2_frame(0x01 if is_first else 0x09, chunk, flags=flags, stream_id=stream_id))
    return bytes(out)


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


def exchange_concurrent_frames(
    *,
    url: str,
    scope: WebScopeContract,
    frames: list[bytes],
    connections: int = 4,
    vault: PrincipalVault | None = None,
    principal_id: str | None = None,
    timeout: float = 5.0,
    max_frame_bytes: int = 65536,
) -> dict[str, Any]:
    """Synchronize ``connections`` (2..8) WebSocket clients on a barrier and fire ``frames`` simultaneously."""
    count = max(2, min(8, int(connections)))
    if not frames or len(frames) > 8:
        raise WebSocketDiscoveryError("concurrent WebSocket race accepts 1..8 frames per connection")
    parsed = urlsplit(url)
    scope.validate_request("GET", url.replace("ws://", "http://", 1).replace("wss://", "https://", 1))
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

    barrier = threading.Barrier(count, timeout=timeout)

    def _worker(slot: int) -> dict[str, Any]:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        sock: socket.socket = (
            ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
            if parsed.scheme in {"wss", "https"}
            else raw_sock
        )
        replies: list[str] = []
        try:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            req = "\r\n".join([
                f"GET {path} HTTP/1.1",
                f"Host: {parsed.netloc}",
                "Upgrade: websocket",
                "Connection: Upgrade",
                f"Sec-WebSocket-Key: {key}",
                "Sec-WebSocket-Version: 13",
                *(f"{k}: {v}" for k, v in headers.items()),
            ]) + "\r\n\r\n"
            sock.sendall(req.encode("utf-8"))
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
            barrier.wait()
            for payload in frames:
                sock.sendall(encode_ws_frame(payload, mask=os.urandom(4)))
                reply = decode_ws_frame(read_frame(sock, max_frame_bytes, pending))["payload"]
                replies.append(redact_secrets(reply.decode("utf-8", "replace"), secrets_list))
        finally:
            sock.close()
        return {"slot": slot, "replies": replies}

    with ThreadPoolExecutor(count) as pool:
        results = list(pool.map(_worker, range(count)))
    return {
        "url": redact_secrets(url, secrets_list),
        "connections": count,
        "framesPerConnection": len(frames),
        "results": results,
    }
