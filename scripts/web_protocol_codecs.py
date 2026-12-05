#!/usr/bin/env python3
"""Bounded codecs used by authorized WebSocket, RSC, GraphQL, and gRPC-Web lanes."""

from __future__ import annotations

import base64
import json
import os
import struct
from typing import Any


class ProtocolCodecError(ValueError):
    pass


def websocket_frame(payload: bytes, *, opcode: int = 1, mask: bytes | None = None) -> bytes:
    if len(payload) > 1024 * 1024:
        raise ProtocolCodecError("WebSocket payload exceeds 1 MiB")
    if opcode not in {1, 2, 8, 9, 10}:
        raise ProtocolCodecError("unsupported WebSocket opcode")
    key = mask or os.urandom(4)
    if len(key) != 4:
        raise ProtocolCodecError("WebSocket mask must be four bytes")
    if len(payload) < 126:
        header = bytes((0x80 | opcode, 0x80 | len(payload)))
    elif len(payload) <= 0xFFFF:
        header = bytes((0x80 | opcode, 0xFE)) + struct.pack("!H", len(payload))
    else:
        header = bytes((0x80 | opcode, 0xFF)) + struct.pack("!Q", len(payload))
    masked = bytes(value ^ key[index % 4] for index, value in enumerate(payload))
    return header + key + masked


def parse_websocket_frame(frame: bytes) -> dict[str, Any]:
    if len(frame) < 2:
        raise ProtocolCodecError("truncated WebSocket frame")
    first, second = frame[0], frame[1]
    offset = 2
    length = second & 0x7F
    if length == 126:
        if len(frame) < 4:
            raise ProtocolCodecError("truncated WebSocket length")
        length, offset = struct.unpack("!H", frame[2:4])[0], 4
    elif length == 127:
        if len(frame) < 10:
            raise ProtocolCodecError("truncated WebSocket length")
        length, offset = struct.unpack("!Q", frame[2:10])[0], 10
    masked = bool(second & 0x80)
    key = b""
    if masked:
        if len(frame) < offset + 4:
            raise ProtocolCodecError("truncated WebSocket mask")
        key, offset = frame[offset : offset + 4], offset + 4
    if length > 1024 * 1024 or len(frame) != offset + length:
        raise ProtocolCodecError("invalid or oversized WebSocket payload")
    payload = frame[offset:]
    if masked:
        payload = bytes(value ^ key[index % 4] for index, value in enumerate(payload))
    return {"fin": bool(first & 0x80), "opcode": first & 0x0F, "payload": payload}


def parse_rsc_rows(payload: bytes, *, maximum_rows: int = 4096) -> list[dict[str, Any]]:
    """Parse bounded newline-delimited React Flight rows without evaluating values."""
    if len(payload) > 16 * 1024 * 1024:
        raise ProtocolCodecError("RSC payload exceeds 16 MiB")
    rows: list[dict[str, Any]] = []
    for raw in payload.splitlines():
        if not raw:
            continue
        if len(rows) >= maximum_rows:
            raise ProtocolCodecError("RSC row count exceeds limit")
        if b":" not in raw:
            raise ProtocolCodecError("RSC row lacks an identifier separator")
        identifier, value = raw.split(b":", 1)
        try:
            row_id = int(identifier, 16)
        except ValueError as exc:
            raise ProtocolCodecError("RSC row identifier is not hexadecimal") from exc
        rows.append(
            {
                "id": row_id,
                "tag": chr(value[0]) if value and 0x20 <= value[0] <= 0x7E else "",
                "value": value,
            }
        )
    return rows


def graphql_request(
    query: str,
    *,
    variables: dict[str, Any] | None = None,
    operation_name: str | None = None,
    extensions: dict[str, Any] | None = None,
) -> bytes:
    if len(query.encode()) > 256 * 1024:
        raise ProtocolCodecError("GraphQL query exceeds 256 KiB")
    value: dict[str, Any] = {"query": query, "variables": variables or {}}
    if operation_name:
        value["operationName"] = operation_name
    if extensions:
        value["extensions"] = extensions
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def graphql_alias_variant(query: str, field: str, aliases: int) -> str:
    if not 1 <= aliases <= 8:
        raise ProtocolCodecError("GraphQL aliases must be 1..8")
    marker = field.strip()
    if not marker or any(ch in marker for ch in "{}()\n\r"):
        raise ProtocolCodecError("GraphQL field must be one simple field name")
    return "query KrineonAliasDiff{" + " ".join(f"k{index}:{marker}" for index in range(aliases)) + "}"


def grpc_web_frame(payload: bytes, *, trailer: bool = False, text: bool = False) -> bytes:
    if len(payload) > 4 * 1024 * 1024:
        raise ProtocolCodecError("gRPC-Web message exceeds 4 MiB")
    raw = bytes((0x80 if trailer else 0,)) + struct.pack("!I", len(payload)) + payload
    return base64.b64encode(raw) if text else raw


def parse_grpc_web_frames(payload: bytes, *, text: bool = False) -> list[dict[str, Any]]:
    raw = base64.b64decode(payload, validate=True) if text else payload
    frames: list[dict[str, Any]] = []
    offset = 0
    while offset < len(raw):
        if len(raw) - offset < 5:
            raise ProtocolCodecError("truncated gRPC-Web frame")
        flag, length = raw[offset], struct.unpack("!I", raw[offset + 1 : offset + 5])[0]
        offset += 5
        if length > 4 * 1024 * 1024 or offset + length > len(raw):
            raise ProtocolCodecError("invalid gRPC-Web frame length")
        frames.append({"trailer": bool(flag & 0x80), "compressed": bool(flag & 1), "payload": raw[offset : offset + length]})
        offset += length
    return frames
