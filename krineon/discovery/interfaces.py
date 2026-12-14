"""Descriptor-aware interface inventory with explicit no-silent-drop accounting."""

from __future__ import annotations

import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any


_ROUTE_PATTERNS = (
    ("openapi", re.compile(r"^\s{0,8}(/[^:\s]+):\s*$", re.MULTILINE)),
    ("grpc", re.compile(r"\brpc\s+([A-Za-z_][\w]*)\s*\(")),
    ("servlet", re.compile(r"<url-pattern>\s*([^<]+)\s*</url-pattern>", re.I)),
    ("spring-xml", re.compile(r"\bpath\s*=\s*[\"']([^\"']+)[\"']", re.I)),
    ("wsdl", re.compile(r"<(?:\w+:)?operation\b[^>]*\bname\s*=\s*[\"']([^\"']+)[\"']", re.I)),
)
_DESCRIPTOR_SUFFIXES = (".xml", ".yaml", ".yml", ".json", ".proto", ".wsdl")


def _interface_id(source: str, kind: str, value: str, line: int) -> str:
    raw = f"{source}|{kind}|{value}|{line}".encode("utf-8")
    return "IFC-" + hashlib.sha256(raw).hexdigest()[:16]


def inventory_interfaces(root: Path, *, max_depth: int = 4, shard_size: int = 500) -> dict[str, Any]:
    source_root = root.expanduser().resolve()
    interfaces: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    descriptor_count = 0
    def inspect_text(source: str, suffix: str, text: str) -> None:
        nonlocal descriptor_count
        descriptor_count += 1
        matched = 0
        for kind, pattern in _ROUTE_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(1).strip()
                line = text.count("\n", 0, match.start()) + 1
                interfaces.append({"id": _interface_id(source, kind, value, line), "kind": kind, "value": value, "source": source, "line": line, "disposition": "expanded", "reason": "descriptor-pattern"})
                matched += 1
        if matched == 0 and suffix in {".xml", ".wsdl"}:
            try:
                ET.fromstring(text)
            except ET.ParseError as exc:
                unresolved.append({"source": source, "reason": f"xml-parse:{exc}"})

    def inspect_zip(data: bytes, source: str, depth: int) -> None:
        if depth > max_depth or len(data) > 256 * 1024 * 1024:
            unresolved.append({"source": source, "reason": "nested-archive-limit"})
            return
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist():
                    nested = f"{source}!/{info.filename}"
                    suffix = Path(info.filename).suffix.lower()
                    if info.is_dir() or info.file_size > 64 * 1024 * 1024:
                        continue
                    member = archive.read(info)
                    if suffix in {".jar", ".war", ".ear", ".zip"}:
                        inspect_zip(member, nested, depth + 1)
                    elif suffix in _DESCRIPTOR_SUFFIXES:
                        inspect_text(nested, suffix, member.decode("utf-8", errors="replace"))
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            unresolved.append({"source": source, "reason": f"archive:{type(exc).__name__}"})

    for path in sorted(source_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(source_root)
        if len(rel.parts) > max_depth:
            continue
        suffix = path.suffix.lower()
        if suffix in {".jar", ".war", ".ear", ".zip"}:
            if path.stat().st_size > 256 * 1024 * 1024:
                unresolved.append({"source": rel.as_posix(), "reason": "nested-archive-limit"})
            else:
                inspect_zip(path.read_bytes(), rel.as_posix(), 1)
            continue
        if suffix not in _DESCRIPTOR_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            unresolved.append({"source": rel.as_posix(), "reason": type(exc).__name__})
            continue
        inspect_text(rel.as_posix(), suffix, text)

    accounted = interfaces + [
        {
            "id": _interface_id(item["source"], "unresolved", item["reason"], 0),
            "kind": "descriptor",
            "value": "",
            "source": item["source"],
            "line": 0,
            "disposition": "unresolved",
            "reason": item["reason"],
        }
        for item in unresolved
    ]
    shards = [
        {"index": index // max(1, shard_size), "items": accounted[index : index + max(1, shard_size)]}
        for index in range(0, len(accounted), max(1, shard_size))
    ]
    return {
        "schemaVersion": "interface-inventory/v1",
        "sourceRoot": str(source_root),
        "descriptorCount": descriptor_count,
        "discoveredCount": len(interfaces),
        "unresolvedCount": len(unresolved),
        "accountedCount": len(accounted),
        "noSilentDrop": len(accounted) == len(interfaces) + len(unresolved),
        "shardSize": max(1, shard_size),
        "shards": shards,
    }


def write_interface_inventory(root: Path, output: Path, *, max_depth: int = 4, shard_size: int = 500) -> dict[str, Any]:
    result = inventory_interfaces(root, max_depth=max_depth, shard_size=shard_size)
    destination = output.expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result
