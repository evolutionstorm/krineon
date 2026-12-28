"""Stateless bounded WebSocket client backed by krineon.kernel WebScopeContract.

Migrated from ``scripts/web_websocket_broker.py`` with zero imports from legacy
``scripts/``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import random
import socket
import ssl
import struct
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from krineon.discovery.semantic import _record_lead
from krineon.kernel import ExecutionRequest, ProofKernel, TargetKind
from krineon.kernel.drivers.base import SandboxUnavailableError
from krineon.kernel.drivers.server import running_server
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


def _ws_probe_raw(connect: Any, path: str, raw_frames: list[bytes], *, timeout: float = 3.0) -> tuple[str, bytes]:
    """Perform a raw WebSocket upgrade on ``connect()``, send ``raw_frames``, and observe reply."""
    try:
        sock = connect(timeout)
    except OSError:
        return "reject", b""
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        head_buf = bytearray()
        while b"\r\n\r\n" not in head_buf:
            chunk = sock.recv(4096)
            if not chunk:
                return "reject", b""
            head_buf.extend(chunk)
        head, rest = bytes(head_buf).split(b"\r\n\r\n", 1)
        if b"101" not in head.splitlines()[0]:
            return "reject", head[:128]
        for frame in raw_frames:
            try:
                sock.sendall(frame)
            except OSError:
                break
        pending = bytearray(rest)
        sock.settimeout(timeout)
        try:
            reply_raw = read_frame(sock, 65536, pending)
            decoded = decode_ws_frame(reply_raw)
            if decoded["opcode"] == 0x8:
                return "close", decoded["payload"]
            return "accept", decoded["payload"]
        except (WebSocketDiscoveryError, socket.timeout, OSError):
            return "reject", b""
    finally:
        sock.close()


def _h2_probe_raw(connect: Any, wire: bytes, *, timeout: float = 3.0) -> tuple[str, bytes]:
    """Send raw HTTP/2 client preface + frames on ``connect()`` and observe the terminal response frame."""
    try:
        sock = connect(timeout)
    except OSError:
        return "reject", b""
    try:
        sock.sendall(wire)
        deadline = time.monotonic() + timeout
        buf = bytearray()
        off = 0
        last_frame: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            while len(buf) - off < 9 and time.monotonic() < deadline:
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    chunk = b""
                if not chunk:
                    break
                buf.extend(chunk)
            if len(buf) - off < 9:
                break
            f = decode_h2_frame(bytes(buf[off:]))
            need = off + 9 + f["length"]
            while len(buf) < need and time.monotonic() < deadline:
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    chunk = b""
                if not chunk:
                    break
                buf.extend(chunk)
            if len(buf) < need:
                break
            f = decode_h2_frame(bytes(buf[off:]))
            last_frame = f
            off = need
            if f["type"] in {0x1, 0x0, 0x3, 0x7}:  # HEADERS, DATA, RST_STREAM, GOAWAY
                break
        if last_frame is None:
            return "reject", b""
        if last_frame["type"] in {0x3, 0x7}:  # RST_STREAM / GOAWAY
            return "reject", last_frame["payload"][:64]
        return "accept", last_frame["payload"][:256]
    except OSError:
        return "reject", b""
    finally:
        sock.close()


def _raw_deflate(data: bytes) -> bytes:
    """RFC 7692 permessage-deflate compression (raw DEFLATE with trailing 00 00 ff ff stripped)."""
    comp = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
    out = comp.compress(data) + comp.flush(zlib.Z_SYNC_FLUSH)
    return out[:-4] if out.endswith(b"\x00\x00\xff\xff") else out


def _hpack_literal(name: bytes, value: bytes) -> bytes:
    """Encode an unindexed HPACK literal header field (0x00, name len + name, value len + value)."""
    return b"\x00" + bytes([len(name) & 0x7F]) + name + bytes([len(value) & 0x7F]) + value


def _mutate_ws_frames(frames: list[bytes], rng: random.Random, payload: bytes) -> tuple[str, list[bytes]]:
    """Apply one evolutionary WebSocket framing/compression/masking mutation."""
    mask = bytes(rng.getrandbits(8) for _ in range(4))
    choice = rng.randrange(7)
    if choice == 0:
        # Fragment with interleaved control frame (ping/pong) and varied split point
        split = max(1, rng.randrange(1, max(2, len(payload))))
        ctrl = rng.choice([b"", b"kr", b"\x00" * 4])
        return "ws-evo-frag-interleave", encode_ws_fragments(payload, chunk_size=split, mask=mask, interleave_ping=ctrl)
    if choice == 1:
        # RSV1 permessage-deflate valid or truncated compressed frame
        comp = _raw_deflate(payload)
        if rng.random() < 0.5 and len(comp) > 2:
            comp = comp[:-1]
        return "ws-evo-deflate", [encode_ws_frame(comp, mask=mask, rsv=0x4)]
    if choice == 2:
        # Flip FIN/RSV/opcode bits on an existing frame
        mutated = [bytearray(f) for f in frames if len(f) >= 2]
        if mutated:
            pick = mutated[rng.randrange(len(mutated))]
            pick[0] ^= rng.choice([0x80, 0x40, 0x20, 0x10, 0x01, 0x08, 0x09])
            return "ws-evo-header-bitflip", [bytes(f) for f in mutated]
    if choice == 3:
        # Non-minimal 16-bit extended payload length encoding (len < 126 encoded with marker 126)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return "ws-evo-nonminimal-len", [bytes([0x81, 0x80 | 126]) + struct.pack("!H", len(payload)) + mask + masked]
    if choice == 4:
        # Continuation frame without initial data frame (opcode=0)
        return "ws-evo-orphan-cont", [encode_ws_frame(payload, opcode=0x0, mask=mask, fin=True)]
    if choice == 5:
        # Oversized control frame (RFC 6455 forbids control payloads > 125 bytes)
        return "ws-evo-oversized-ctrl", [encode_ws_frame(b"A" * 130, opcode=0x9, mask=mask, fin=True)]
    # Mixed masked + unmasked continuation split
    mid = max(1, len(payload) // 2)
    return "ws-evo-mixed-mask", [
        encode_ws_frame(payload[:mid], opcode=0x1, mask=mask, fin=False),
        encode_ws_frame(payload[mid:], opcode=0x0, mask=None, fin=True),
    ]


def _mutate_h2_wire(wire: bytes, rng: random.Random, base_hdr: bytes) -> tuple[str, bytes]:
    """Apply one evolutionary HTTP/2 framing/HPACK/stream-state mutation."""
    settings = encode_h2_frame(0x4, b"", flags=0, stream_id=0)
    choice = rng.randrange(8)
    if choice == 0:
        # Duplicate :path or :authority pseudo-headers via literal HPACK
        smuggled = base_hdr + _hpack_literal(b":path", rng.choice([b"/admin", b"/../admin", b"/internal"]))
        return "h2-evo-dup-pseudo", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, smuggled, flags=0x5, stream_id=1)
    if choice == 1:
        # Split HPACK block across N CONTINUATION frames with injected control/bad flags
        chunk = rng.choice([2, 3, 5])
        block = base_hdr + _hpack_literal(b"transfer-encoding", b"chunked")
        cont = encode_h2_continuation_split(block, stream_id=1, chunk_size=chunk)
        return "h2-evo-hpack-te-split", H2_CLIENT_PREFACE + settings + cont
    if choice == 2:
        # PADDED HEADERS with invalid pad_len >= payload length
        pad_len = len(base_hdr) + rng.choice([1, 4, 32])
        padded = bytes([pad_len & 0xFF]) + base_hdr
        return "h2-evo-overpad", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, padded, flags=0x0D, stream_id=1)
    if choice == 3:
        # Even client-initiated stream ID (RFC 9113 requires odd stream IDs from clients)
        sid = rng.choice([2, 4, 0])
        return "h2-evo-even-stream", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, base_hdr, flags=0x5, stream_id=sid)
    if choice == 4:
        # Interleaved PING / WINDOW_UPDATE between unclosed HEADERS and CONTINUATION (forbidden by RFC 9113)
        h0 = encode_h2_frame(0x1, base_hdr[:4], flags=0x0, stream_id=1)
        interloper = encode_h2_frame(0x6, b"\x00" * 8, flags=0x0, stream_id=0)
        c1 = encode_h2_frame(0x9, base_hdr[4:], flags=0x4, stream_id=1)
        return "h2-evo-interleaved-cont", H2_CLIENT_PREFACE + settings + h0 + interloper + c1
    if choice == 5:
        # Zero-increment WINDOW_UPDATE (protocol error) followed by valid HEADERS
        wu = encode_h2_frame(0x8, struct.pack(">I", 0), flags=0x0, stream_id=rng.choice([0, 1]))
        return "h2-evo-zero-window", H2_CLIENT_PREFACE + settings + wu + encode_h2_frame(0x1, base_hdr, flags=0x5, stream_id=1)
    if choice == 6:
        # Conflicting Content-Length + DATA body mismatch smuggling
        hdr_cl = base_hdr + _hpack_literal(b"content-length", b"0")
        h = encode_h2_frame(0x1, hdr_cl, flags=0x4, stream_id=1)
        d = encode_h2_frame(0x0, b'{"admin":true}', flags=0x1, stream_id=1)
        return "h2-evo-cl-data-desync", H2_CLIENT_PREFACE + settings + h + d
    # Mutate flags or stream bits on an existing frontier wire buffer after the 24-byte preface
    if len(wire) > 33:
        mut = bytearray(wire)
        pos = rng.randrange(24, len(mut))
        mut[pos] ^= 1 << rng.randrange(8)
        return "h2-evo-bitflip", bytes(mut)
    return "h2-evo-priority-self", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x2, struct.pack(">IB", 1, 16), flags=0, stream_id=1) + encode_h2_frame(0x1, base_hdr, flags=0x5, stream_id=1)


def probe_protocol_differentials(
    store: Any,
    kernel: ProofKernel,
    spec_ids: list[str],
    *,
    protocol: str = "ws",
    path: str = "/ws",
    payload: bytes = b'{"role":"user"}',
    evolve_seconds: float = 1.5,
    max_mutations: int = 24,
    seed: int = 0,
) -> dict[str, Any]:
    """Run feedback-guided evolutionary WebSocket or HTTP/2 frame-smuggling differential probes across 2+ targets."""
    if protocol not in {"ws", "h2"}:
        raise KernelError("protocol must be 'ws' or 'h2'")
    if len(spec_ids) < 2:
        raise KernelError("protocol differential requires at least two --spec-id targets")
    specs = [kernel.registry.get(sid) for sid in spec_ids]
    for s in specs:
        if s.kind != TargetKind.GIT_BUILD or s.ingress.kind not in {"http-server", "tcp-server"}:
            raise KernelError(f"{s.spec_id}: protocol differential requires git-build http-server or tcp-server targets")

    base_hdr = b"\x82\x86\x84\x41\x09127.0.0.1"
    if protocol == "ws":
        mask = b"\x11\x22\x33\x44"
        cases: list[tuple[str, Any]] = [
            ("ws-baseline", [encode_ws_frame(payload, mask=mask)]),
            ("ws-fragmented", encode_ws_fragments(payload, chunk_size=4, mask=mask)),
            ("ws-interleaved-ping", encode_ws_fragments(payload, chunk_size=4, mask=mask, interleave_ping=b"kr")),
            ("ws-rsv1-set", [encode_ws_frame(payload, mask=mask, rsv=0x4)]),
            ("ws-deflate-rsv1", [encode_ws_frame(_raw_deflate(payload), mask=mask, rsv=0x4)]),
            ("ws-unmasked-client", [encode_ws_frame(payload, mask=None)]),
            ("ws-orphan-continuation", [encode_ws_frame(payload, opcode=0x0, mask=mask, fin=True)]),
        ]
    else:
        settings = encode_h2_frame(0x4, b"", flags=0, stream_id=0)
        dup_path = base_hdr + _hpack_literal(b":path", b"/admin")
        overpad = bytes([len(base_hdr) + 8]) + base_hdr
        cases = [
            ("h2-baseline", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, base_hdr, flags=0x5, stream_id=1)),
            ("h2-continuation-split", H2_CLIENT_PREFACE + settings + encode_h2_continuation_split(base_hdr, stream_id=1, chunk_size=4)),
            ("h2-stream0-headers", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, base_hdr, flags=0x5, stream_id=0)),
            ("h2-unclosed-continuation", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, base_hdr[:4], flags=0x0, stream_id=1) + encode_h2_frame(0x9, base_hdr[4:], flags=0x0, stream_id=1)),
            ("h2-dup-pseudo-path", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, dup_path, flags=0x5, stream_id=1)),
            ("h2-invalid-padding", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, overpad, flags=0x0D, stream_id=1)),
            ("h2-even-client-stream", H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, base_hdr, flags=0x5, stream_id=2)),
        ]

    rng = random.Random(seed)
    disagreements: list[dict[str, Any]] = []
    seen_disagreement_keys: set[tuple[str, tuple[str, ...]]] = set()
    signatures: set[tuple[tuple[str, str], ...]] = set()
    frontier: list[Any] = []
    evolved_probes = 0
    total_probed = 0

    with tempfile.TemporaryDirectory(prefix="krineon-proto-diff-") as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        servers = []
        for idx, spec in enumerate(specs):
            src, out = root / f"src{idx}", root / f"out{idx}"
            kernel._materialize_source(spec, src)
            binary = kernel._run_build(spec, src, out)
            req = ExecutionRequest(spec, src, binary, b"{}", hashlib.sha256(spec.spec_id.encode()).hexdigest()[:32])
            srv = None
            last_err = ""
            for attempt in range(4):
                attempt_stack = contextlib.ExitStack()
                candidate = attempt_stack.enter_context(running_server(req))
                deadline = time.monotonic() + 15.0
                ready = False
                while time.monotonic() < deadline and candidate.alive():
                    try:
                        s = candidate.connect(0.3)
                        s.close()
                        ready = True
                        break
                    except OSError:
                        time.sleep(0.05)
                if ready:
                    stack.push(attempt_stack.pop_all())
                    srv = candidate
                    break
                last_err = candidate.log().decode("utf-8", "replace")[-300:]
                attempt_stack.close()
                if "Address already in use" not in last_err or attempt + 1 >= 4:
                    raise SandboxUnavailableError(f"protocol differential target {spec.spec_id} did not start: {last_err}")
                time.sleep(0.05)
            assert srv is not None
            servers.append(srv)

        def _probe_case(case_name: str, wire: Any) -> None:
            nonlocal total_probed
            total_probed += 1
            outcomes = [
                _ws_probe_raw(srv.connect, path, wire) if protocol == "ws" else _h2_probe_raw(srv.connect, wire)
                for srv in servers
            ]
            statuses = [st for st, _ in outcomes]
            bodies = [bd for _, bd in outcomes]
            sig = tuple((st, hashlib.sha256(bd[:128]).hexdigest()[:8]) for st, bd in outcomes)
            if sig not in signatures:
                signatures.add(sig)
                frontier.append(wire)
            if len(set(statuses)) > 1 or (len(set(bodies)) > 1 and all(st == "accept" for st in statuses)):
                dkey = (case_name, tuple(statuses))
                if dkey in seen_disagreement_keys:
                    return
                seen_disagreement_keys.add(dkey)
                rule_id = "ws-frame-differential" if protocol == "ws" else "h2-frame-differential"
                summary = f"{case_name}: targets disagree ({', '.join(f'{s.spec_id}={st}' for s, st in zip(specs, statuses))})"
                blob = b"".join(wire) if isinstance(wire, list) else wire
                node_id = _record_lead(
                    store,
                    rule_id,
                    f"{':'.join(spec_ids)}:{case_name}",
                    {
                        "ruleId": rule_id,
                        "case": case_name,
                        "protocol": protocol,
                        "specIds": list(spec_ids),
                        "outcomes": {
                            s.spec_id: {"status": st, "payload": bd.decode("utf-8", "replace")[:200]}
                            for s, (st, bd) in zip(specs, outcomes)
                        },
                        "summary": summary,
                        "priority": 80,
                    },
                    blob,
                )
                disagreements.append(
                    {
                        "nodeId": node_id,
                        "ruleId": rule_id,
                        "case": case_name,
                        "outcomes": {s.spec_id: st for s, st in zip(specs, statuses)},
                        "summary": summary,
                    }
                )

        for case_name, wire in cases:
            _probe_case(case_name, wire)

        # Response-signature-guided evolutionary mutation loop over frontier inputs
        if evolve_seconds > 0 and max_mutations > 0 and frontier:
            evo_deadline = time.monotonic() + float(evolve_seconds)
            while evolved_probes < max_mutations and time.monotonic() < evo_deadline:
                parent = frontier[rng.randrange(len(frontier))]
                if protocol == "ws":
                    mname, mwire = _mutate_ws_frames(parent, rng, payload)
                else:
                    mname, mwire = _mutate_h2_wire(parent, rng, base_hdr)
                evolved_probes += 1
                _probe_case(mname, mwire)

    return {
        "stage": "differential",
        "protocol": protocol,
        "specIds": list(spec_ids),
        "casesProbed": total_probed,
        "evolvedProbes": evolved_probes,
        "uniqueSignatures": len(signatures),
        "disagreements": disagreements,
    }
