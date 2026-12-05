#!/usr/bin/env python3
"""Produce offline, build-bound binary and allocator layout evidence.

This helper maps symbols, sections, vtables, short return-terminated instruction
windows, and reviewed struct layouts.  Offsets are always relative to the
hashed artifact/build ID; the output is evidence for a verified primitive, not
an exploitability conclusion or a guessed runtime address.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


class BinaryLayoutError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_tool(arguments: list[str], timeout: int = 120) -> dict[str, Any]:
    executable = shutil.which(arguments[0])
    if executable is None:
        return {"available": False, "argv": arguments, "returnCode": None, "stdout": "", "stderr": "tool unavailable"}
    completed = subprocess.run(
        [executable, *arguments[1:]], check=False, capture_output=True, text=True,
        timeout=timeout, env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"},
    )
    return {
        "available": True,
        "binary": executable,
        "binarySha256": sha256_file(Path(executable)),
        "argv": arguments,
        "returnCode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr[-4000:],
    }


def file_kind(path: Path) -> str:
    with path.open("rb") as handle:
        prefix = handle.read(8)
    if prefix.startswith(b"\x7fELF"):
        return "ELF"
    if prefix[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}:
        return "Mach-O"
    raise BinaryLayoutError("artifact is neither ELF nor Mach-O")


def parse_symbols(text: str) -> list[dict[str, Any]]:
    symbols = []
    pattern = re.compile(r"^(?P<address>[0-9a-fA-F]+|\s+)\s+(?P<kind>[A-Za-z?])\s+(?P<name>.+)$")
    for line in text.splitlines():
        match = pattern.match(line.strip())
        if not match or not match.group("address").strip():
            continue
        symbols.append({
            "offset": int(match.group("address"), 16),
            "kind": match.group("kind"),
            "name": match.group("name").strip(),
        })
    return symbols[:250_000]


def parse_build_id(text: str) -> str | None:
    match = re.search(r"Build ID:\s*([0-9a-fA-F]+)", text)
    return match.group(1).lower() if match else None


def parse_return_windows(disassembly: str, *, maximum: int = 20_000) -> list[dict[str, Any]]:
    """Map bounded instruction windows ending in a return-like instruction."""
    instruction = re.compile(
        r"^\s*(?P<address>[0-9a-fA-F]+):\s+"
        r"(?:(?:[0-9a-fA-F]{2}\s+)+)?(?P<asm>[A-Za-z.][^\r\n]*)$"
    )
    current: list[tuple[int, str]] = []
    windows = []
    for line in disassembly.splitlines():
        match = instruction.match(line)
        if not match:
            if line.strip().endswith("<"):
                current = []
            continue
        address = int(match.group("address"), 16)
        assembly = match.group("asm").strip()
        current.append((address, assembly))
        current = current[-6:]
        mnemonic = assembly.split(None, 1)[0].lower()
        if mnemonic in {"ret", "retq", "br", "blr"}:
            windows.append({
                "offset": address,
                "instructions": [{"offset": item[0], "assembly": item[1]} for item in current],
                "classification": "return-terminated-window",
            })
            if len(windows) >= maximum:
                break
    return windows


def align(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        raise BinaryLayoutError("field alignment must be a positive power of two")
    return (value + alignment - 1) & ~(alignment - 1)


def calculate_layouts(spec: dict[str, Any]) -> list[dict[str, Any]]:
    structures = spec.get("structs", [])
    if not isinstance(structures, list):
        raise BinaryLayoutError("layout.structs must be an array")
    common_caches = [8, 16, 32, 64, 96, 128, 192, 256, 512, 1024, 2048, 4096, 8192, 16384]
    results = []
    for structure in structures:
        if not isinstance(structure, dict):
            raise BinaryLayoutError("each struct layout must be an object")
        name = str(structure.get("name") or "")
        fields = structure.get("fields")
        if not name or not isinstance(fields, list):
            raise BinaryLayoutError("each struct needs a name and fields")
        offset = 0
        maximum_alignment = 1
        rendered = []
        for field in fields:
            if not isinstance(field, dict):
                raise BinaryLayoutError(f"{name} has an invalid field")
            size = int(field.get("size") or 0)
            if not 1 <= size <= 1 << 30:
                raise BinaryLayoutError(f"{name}.{field.get('name')} has an invalid size")
            default_alignment = 1 << (min(size, 16).bit_length() - 1)
            alignment = int(field.get("alignment") or default_alignment)
            offset = align(offset, alignment)
            rendered.append({"name": str(field.get("name") or "unnamed"), "offset": offset, "size": size, "alignment": alignment})
            offset += size
            maximum_alignment = max(maximum_alignment, alignment)
        total = align(offset, int(structure.get("alignment") or maximum_alignment))
        cache = next((value for value in common_caches if value >= total), None)
        results.append({
            "name": name, "size": total, "alignment": int(structure.get("alignment") or maximum_alignment),
            "fields": rendered, "commonSlabClass": cache,
            "provenance": str(structure.get("provenance") or "reviewed-layout-spec"),
        })
    return results


def analyze(binary: Path, layout: dict[str, Any] | None = None) -> dict[str, Any]:
    kind = file_kind(binary)
    tools: dict[str, Any] = {}
    if kind == "ELF":
        tools["notes"] = run_tool(["readelf", "-n", str(binary)])
        tools["sections"] = run_tool(["readelf", "-SW", str(binary)])
        tools["symbols"] = run_tool(["nm", "-anC", str(binary)])
        tools["relocations"] = run_tool(["readelf", "-Wr", str(binary)])
        tools["disassembly"] = run_tool(["objdump", "-d", "--no-show-raw-insn", str(binary)], timeout=300)
        build_id = parse_build_id(tools["notes"]["stdout"])
    else:
        tools["headers"] = run_tool(["otool", "-hv", str(binary)])
        tools["symbols"] = run_tool(["nm", "-an", str(binary)])
        tools["loadCommands"] = run_tool(["otool", "-l", str(binary)])
        tools["disassembly"] = run_tool(["otool", "-tvV", str(binary)], timeout=300)
        uuid = re.search(r"uuid\s+([0-9A-Fa-f-]+)", tools["loadCommands"]["stdout"])
        build_id = uuid.group(1).lower() if uuid else None
    symbols = parse_symbols(tools["symbols"]["stdout"])
    vtables = [symbol for symbol in symbols if "vtable for " in symbol["name"] or symbol["name"].startswith("_ZTV")]
    return_windows = parse_return_windows(tools["disassembly"]["stdout"])
    tool_summary = {
        name: {key: value for key, value in record.items() if key != "stdout"}
        for name, record in tools.items()
    }
    return {
        "schemaVersion": 1,
        "producer": "krineon-binary-layout-analysis",
        "artifact": {"path": str(binary), "sha256": sha256_file(binary), "size": binary.stat().st_size, "format": kind, "buildId": build_id},
        "symbols": symbols,
        "vtables": vtables,
        "returnTerminatedWindows": return_windows,
        "structLayouts": calculate_layouts(layout or {"structs": []}),
        "toolRuns": tool_summary,
        "coordinateSystem": "file-relative-offsets-bound-to-artifact-sha256-and-build-id",
        "runtimeAddressClaimed": False,
        "promotionAuthorized": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--layout", type=Path)
    args = parser.parse_args(argv)
    try:
        binary = args.binary.expanduser().resolve()
        if not binary.is_file():
            raise BinaryLayoutError("binary is not a file")
        layout = json.loads(args.layout.read_text(encoding="utf-8")) if args.layout else None
        if layout is not None and not isinstance(layout, dict):
            raise BinaryLayoutError("layout must be a JSON object")
        result = analyze(binary, layout)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(args.output)
        return 0
    except (OSError, ValueError, json.JSONDecodeError, BinaryLayoutError, subprocess.TimeoutExpired) as exc:
        print(f"binary-layout-analysis: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
