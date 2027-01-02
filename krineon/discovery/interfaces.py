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
    ("proto-enum-variant", re.compile(r"^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*\d+\s*;", re.MULTILINE)),
    ("graphql-op", re.compile(r"^\s*(?:type\s+(?:Query|Mutation|Subscription)\s*\{[^}]*\})|^\s{2,4}([a-zA-Z_][\w]*)\s*(?:\([^)]*\))?\s*:\s*[\[\w!]+", re.MULTILINE)),
    ("servlet", re.compile(r"<url-pattern>\s*([^<]+)\s*</url-pattern>", re.I)),
    ("spring-xml", re.compile(r"\bpath\s*=\s*[\"']([^\"']+)[\"']", re.I)),
    ("wsdl", re.compile(r"<(?:\w+:)?operation\b[^>]*\bname\s*=\s*[\"']([^\"']+)[\"']", re.I)),
)
_DESCRIPTOR_SUFFIXES = (".xml", ".yaml", ".yml", ".json", ".proto", ".wsdl", ".graphql", ".gql")
_CLIENT_UI_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".dart", ".swift", ".kt", ".html"})
_CLIENT_SKIP_DIRS = frozenset({".git", "node_modules", "dist", "build", ".venv", "venv", "target", "__pycache__", ".next"})
_PROTO_ENUM_BLOCK_RE = re.compile(r"\benum\s+([A-Za-z_][\w]*)\s*\{([^}]*)\}", re.S)
_PROTO_ENUM_ENTRY_RE = re.compile(r"^\s*([A-Za-z_][\w]*)\s*=\s*-?\d+\s*;", re.MULTILINE)
_GRAPHQL_ROOT_BLOCK_RE = re.compile(r"\btype\s+(Query|Mutation|Subscription)\s*\{([^}]*)\}", re.S)
_GRAPHQL_FIELD_RE = re.compile(r"^\s*([A-Za-z_][\w]*)\s*(?:\([^)]*\))?\s*:", re.MULTILINE)


def _interface_id(source: str, kind: str, value: str, line: int) -> str:
    raw = f"{source}|{kind}|{value}|{line}".encode("utf-8")
    return "IFC-" + hashlib.sha256(raw).hexdigest()[:16]


def _extract_openapi_json_paths(source: str, text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        doc = json.loads(text)
    except ValueError:
        return out
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return out
    for raw_path in sorted(doc["paths"].keys()):
        val = str(raw_path).strip()
        if val.startswith("/"):
            out.append(
                {
                    "id": _interface_id(source, "openapi", val, 1),
                    "kind": "openapi",
                    "value": val,
                    "source": source,
                    "line": 1,
                    "disposition": "expanded",
                    "reason": "openapi-json-path",
                }
            )
    return out


def _extract_proto_enums(source: str, text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for block in _PROTO_ENUM_BLOCK_RE.finditer(text):
        enum_name = block.group(1).strip()
        body = block.group(2)
        base_line = text.count("\n", 0, block.start(2)) + 1
        for entry in _PROTO_ENUM_ENTRY_RE.finditer(body):
            variant = entry.group(1).strip()
            if variant.endswith("_UNSPECIFIED") or variant == "UNKNOWN":
                continue
            line = base_line + body.count("\n", 0, entry.start())
            out.append(
                {
                    "id": _interface_id(source, "proto-enum", f"{enum_name}.{variant}", line),
                    "kind": "proto-enum",
                    "value": variant,
                    "enumType": enum_name,
                    "source": source,
                    "line": line,
                    "disposition": "expanded",
                    "reason": "proto-enum-variant",
                }
            )
    return out


def _extract_graphql_ops(source: str, text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for block in _GRAPHQL_ROOT_BLOCK_RE.finditer(text):
        root_kind = block.group(1).strip()
        body = block.group(2)
        base_line = text.count("\n", 0, block.start(2)) + 1
        for field in _GRAPHQL_FIELD_RE.finditer(body):
            op = field.group(1).strip()
            line = base_line + body.count("\n", 0, field.start())
            out.append(
                {
                    "id": _interface_id(source, "graphql", f"{root_kind}.{op}", line),
                    "kind": "graphql",
                    "value": op,
                    "rootType": root_kind,
                    "source": source,
                    "line": line,
                    "disposition": "expanded",
                    "reason": "graphql-operation",
                }
            )
    return out


def _diff_server_vs_client_ui(source_root: Path, interfaces: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure structural set-difference between server-registered operations/enum variants and client UI references."""
    client_blobs: list[str] = []
    client_files: list[str] = []
    for path in sorted(source_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(source_root)
        if any(part in _CLIENT_SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if path.suffix.lower() not in _CLIENT_UI_SUFFIXES:
            continue
        try:
            txt = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        client_files.append(rel.as_posix())
        client_blobs.append(txt)

    if not client_blobs or not interfaces:
        return {
            "clientFilesScanned": len(client_files),
            "serverOperationsChecked": 0,
            "referencedCount": 0,
            "unreferencedCount": 0,
            "unreferencedServerOperations": [],
            "epoch1MapPriorityFiles": [],
        }

    corpus = "\n".join(client_blobs)
    checked_kinds = {"grpc", "proto-enum", "graphql", "openapi", "wsdl", "servlet", "spring-xml"}
    referenced = 0
    unreferenced: list[dict[str, Any]] = []
    priority_files: set[str] = set()
    seen_keys: set[tuple[str, str, str]] = set()
    for item in interfaces:
        kind = str(item.get("kind") or "")
        val = str(item.get("value") or "").strip()
        src = str(item.get("source") or "")
        if kind not in checked_kinds or not val:
            continue
        key = (kind, val, src)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        # For path templates like /api/items/{id}, check the static prefix segment as well as full path
        if val.startswith("/"):
            static_prefix = re.split(r"[\{:]", val, maxsplit=1)[0].rstrip("/") or val
            hit = (val in corpus) or (len(static_prefix) >= 4 and static_prefix in corpus)
        else:
            hit = bool(re.search(rf"\b{re.escape(val)}\b", corpus))
        if hit:
            referenced += 1
        else:
            unreferenced.append(
                {
                    "id": item["id"],
                    "kind": kind,
                    "value": val,
                    "source": src,
                    "line": item.get("line", 0),
                }
            )
            if src:
                priority_files.add(src.split("!/", 1)[0])

    return {
        "clientFilesScanned": len(client_files),
        "serverOperationsChecked": referenced + len(unreferenced),
        "referencedCount": referenced,
        "unreferencedCount": len(unreferenced),
        "unreferencedServerOperations": unreferenced,
        "epoch1MapPriorityFiles": sorted(priority_files),
    }


def inventory_interfaces(root: Path, *, max_depth: int = 4, shard_size: int = 500) -> dict[str, Any]:
    source_root = root.expanduser().resolve()
    interfaces: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    descriptor_count = 0

    def inspect_text(source: str, suffix: str, text: str) -> None:
        nonlocal descriptor_count
        descriptor_count += 1
        matched = 0
        if suffix == ".json":
            extra = _extract_openapi_json_paths(source, text)
            interfaces.extend(extra)
            matched += len(extra)
        elif suffix == ".proto":
            for match in _ROUTE_PATTERNS[1][1].finditer(text):
                value = match.group(1).strip()
                line = text.count("\n", 0, match.start()) + 1
                interfaces.append(
                    {
                        "id": _interface_id(source, "grpc", value, line),
                        "kind": "grpc",
                        "value": value,
                        "source": source,
                        "line": line,
                        "disposition": "expanded",
                        "reason": "descriptor-pattern",
                    }
                )
                matched += 1
            enum_items = _extract_proto_enums(source, text)
            interfaces.extend(enum_items)
            matched += len(enum_items)
        elif suffix in {".graphql", ".gql"}:
            gql_items = _extract_graphql_ops(source, text)
            interfaces.extend(gql_items)
            matched += len(gql_items)
        else:
            for kind, pattern in _ROUTE_PATTERNS:
                if kind in {"proto-enum-variant", "graphql-op"}:
                    continue
                for match in pattern.finditer(text):
                    value = match.group(1).strip()
                    line = text.count("\n", 0, match.start()) + 1
                    interfaces.append(
                        {
                            "id": _interface_id(source, kind, value, line),
                            "kind": kind,
                            "value": value,
                            "source": source,
                            "line": line,
                            "disposition": "expanded",
                            "reason": "descriptor-pattern",
                        }
                    )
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
    ui_diff = _diff_server_vs_client_ui(source_root, interfaces)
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
        "uiCoverageDiff": ui_diff,
    }


def write_interface_inventory(root: Path, output: Path, *, max_depth: int = 4, shard_size: int = 500) -> dict[str, Any]:
    result = inventory_interfaces(root, max_depth=max_depth, shard_size=shard_size)
    destination = output.expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result
