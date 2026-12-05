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


def score_mitigations(mitigations: dict[str, Any]) -> dict[str, Any]:
    """Compute a defensive 0..100 compiler-hardening scorecard and remediation flags."""
    score = 0
    missing: list[str] = []
    recommendations: list[str] = []

    if mitigations.get("nx") is True:
        score += 20
    else:
        missing.append("nx-non-executable-stack")
        recommendations.append("-Wl,-z,noexecstack")

    if mitigations.get("pie") is True:
        score += 20
    else:
        missing.append("pie-aslr")
        recommendations.append("-fPIE -pie")

    relro = str(mitigations.get("relro") or "none")
    if relro == "full":
        score += 20
    elif relro == "partial":
        score += 10
        missing.append("full-relro")
        recommendations.append("-Wl,-z,relro,-z,now")
    else:
        missing.append("relro")
        recommendations.append("-Wl,-z,relro,-z,now")

    if mitigations.get("stackCanary") is True:
        score += 20
    else:
        missing.append("stack-canary")
        recommendations.append("-fstack-protector-strong")

    if mitigations.get("fortifySource") is True:
        score += 10
    else:
        missing.append("fortify-source")
        recommendations.append("-D_FORTIFY_SOURCE=2 -O2")

    if any(
        mitigations.get(k) is True
        for k in ("cetIbt", "cetShstk", "armBti", "armPac", "clangCfi")
    ):
        score += 10
    else:
        missing.append("hardware-or-compiler-cfi")
        recommendations.append("-fcf-protection=full")

    if mitigations.get("insecureRpath") is True:
        score = max(0, score - 10)
        missing.append("clean-rpath-runpath")

    return {
        "hardeningScore": score,
        "maxScore": 100,
        "missingMitigations": missing,
        "recommendedCompilerFlags": recommendations,
    }


def _detect_sanitizers(symbol_names: set[str]) -> list[str]:
    detected: list[str] = []
    if any("__asan_init" in s or "__asan_report" in s for s in symbol_names):
        detected.append("asan")
    if any("__ubsan_handle" in s for s in symbol_names):
        detected.append("ubsan")
    if any("__tsan_init" in s for s in symbol_names):
        detected.append("tsan")
    if any("__msan_init" in s for s in symbol_names):
        detected.append("msan")
    if any("LLVMFuzzerRunDriver" in s or "LLVMFuzzerTestOneInput" in s for s in symbol_names):
        detected.append("libfuzzer")
    return detected


def _parse_elf_mitigations(
    *,
    header_text: str,
    phdr_text: str,
    dynamic_text: str,
    notes_text: str,
    sections_text: str,
    dynsym_text: str,
    symbols: list[dict[str, Any]],
) -> dict[str, Any]:
    elf_type_m = re.search(r"^\s*Type:\s*(\S+)", header_text, re.MULTILINE)
    elf_type = elf_type_m.group(1) if elf_type_m else "UNKNOWN"
    has_interp = bool(re.search(r"^\s*INTERP\b", phdr_text, re.MULTILINE))
    has_df1_pie = bool(re.search(r"\(FLAGS_1\).*\bPIE\b", dynamic_text))
    pie = elf_type == "DYN" and (has_df1_pie or has_interp)
    is_shared_lib = elf_type == "DYN" and not has_interp and not has_df1_pie

    stack_line = re.search(r"^\s*GNU_STACK\b.*$", phdr_text, re.MULTILINE)
    if stack_line:
        # Columns end with flags like `RW `, `RWE`, `R E` before alignment
        nx = not bool(re.search(r"\bR?W?E\b", stack_line.group(0)))
    else:
        nx = False

    has_relro = bool(re.search(r"^\s*GNU_RELRO\b", phdr_text, re.MULTILINE))
    has_bind_now = bool(
        re.search(r"\(BIND_NOW\)", dynamic_text)
        or re.search(r"\(FLAGS\).*\bBIND_NOW\b", dynamic_text)
        or re.search(r"\(FLAGS_1\).*\bNOW\b", dynamic_text)
    )
    relro = "full" if (has_relro and has_bind_now) else ("partial" if has_relro else "none")

    all_sym_names = {s["name"] for s in symbols}
    for line in dynsym_text.splitlines():
        parts = line.split()
        # `readelf --dyn-syms -W` format: `Num: Value Size Type Bind Vis Ndx Name [(ver)]`
        if len(parts) >= 8 and parts[0].endswith(":"):
            sym_tok = parts[7].split("@")[0]
            if sym_tok:
                all_sym_names.add(sym_tok)

    stack_canary = any(
        sym in {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local"}
        or sym.startswith("__stack_chk_fail")
        for sym in all_sym_names
    )

    fortified = sorted(
        {
            s.split("@")[0]
            for s in all_sym_names
            if re.fullmatch(r"__[A-Za-z0-9_]+_chk", s.split("@")[0])
            and not s.startswith("__stack_chk")
        }
    )

    cet_ibt = bool(re.search(r"x86 feature:.*\bIBT\b", notes_text))
    cet_shstk = bool(re.search(r"x86 feature:.*\bSHSTK\b", notes_text))
    arm_bti = bool(re.search(r"AArch64 feature:.*\bBTI\b", notes_text))
    arm_pac = bool(re.search(r"AArch64 feature:.*\bPAC\b", notes_text))
    clang_cfi = any("__cfi_check" in s or "__cfi_slowpath" in s for s in all_sym_names)

    needed = sorted(set(re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dynamic_text)))
    rpaths = re.findall(r"\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath):\s+\[([^\]]+)\]", dynamic_text)
    insecure_rpath = any(
        tok in {".", "", "./"} or not tok.startswith(("/", "$ORIGIN"))
        for entry in rpaths
        for tok in entry.split(":")
    )

    stripped = ".symtab" not in sections_text
    debug_info = ".debug_info" in sections_text or ".debug_line" in sections_text

    return {
        "format": "ELF",
        "elfType": elf_type,
        "isSharedLibrary": is_shared_lib,
        "pie": pie,
        "nx": nx,
        "relro": relro,
        "stackCanary": stack_canary,
        "fortifySource": bool(fortified),
        "fortifiedSymbols": fortified[:32],
        "cetIbt": cet_ibt,
        "cetShstk": cet_shstk,
        "armBti": arm_bti,
        "armPac": arm_pac,
        "clangCfi": clang_cfi,
        "sanitizers": _detect_sanitizers(all_sym_names),
        "stripped": stripped,
        "debugInfoPresent": debug_info,
        "sharedLibraries": needed,
        "rpathEntries": rpaths,
        "insecureRpath": insecure_rpath,
    }


def _parse_macho_mitigations(
    *,
    header_text: str,
    load_cmds_text: str,
    symbols: list[dict[str, Any]],
) -> dict[str, Any]:
    all_sym_names = {s["name"] for s in symbols}
    pie = "PIE" in header_text
    nx = "ALLOW_STACK_EXECUTION" not in header_text
    stack_canary = any("__stack_chk_fail" in s or "__stack_chk_guard" in s for s in all_sym_names)
    fortified = sorted(
        {s for s in all_sym_names if re.search(r"__[A-Za-z0-9_]+_chk$", s) and "stack_chk" not in s}
    )
    needed = sorted(set(re.findall(r"name\s+(\S+)\s+\(offset", load_cmds_text)))
    return {
        "format": "Mach-O",
        "pie": pie,
        "nx": nx,
        "relro": "full" if pie else "partial",
        "stackCanary": stack_canary,
        "fortifySource": bool(fortified),
        "fortifiedSymbols": fortified[:32],
        "cetIbt": False,
        "cetShstk": False,
        "armBti": False,
        "armPac": "arm64e" in header_text.lower(),
        "clangCfi": any("__cfi_check" in s for s in all_sym_names),
        "sanitizers": _detect_sanitizers(all_sym_names),
        "stripped": len(symbols) == 0,
        "debugInfoPresent": False,
        "sharedLibraries": needed,
        "rpathEntries": [],
        "insecureRpath": False,
    }


def audit_mitigations(binary: Path) -> dict[str, Any]:
    """Fast defensive audit of ELF/Mach-O compiler mitigations, sanitizers, and dependencies."""
    resolved = binary.expanduser().resolve()
    kind = file_kind(resolved)
    if kind == "ELF":
        hdr = run_tool(["readelf", "-hW", str(resolved)])
        phdr = run_tool(["readelf", "-lW", str(resolved)])
        dyn = run_tool(["readelf", "-dW", str(resolved)])
        notes = run_tool(["readelf", "-n", str(resolved)])
        secs = run_tool(["readelf", "-SW", str(resolved)])
        dynsym = run_tool(["readelf", "--dyn-syms", "-W", str(resolved)])
        syms_run = run_tool(["nm", "-anC", str(resolved)])
        symbols = parse_symbols(syms_run["stdout"])
        build_id = parse_build_id(notes["stdout"])
        mitigations = _parse_elf_mitigations(
            header_text=hdr["stdout"],
            phdr_text=phdr["stdout"],
            dynamic_text=dyn["stdout"],
            notes_text=notes["stdout"],
            sections_text=secs["stdout"],
            dynsym_text=dynsym["stdout"],
            symbols=symbols,
        )
    else:
        hdr = run_tool(["otool", "-hv", str(resolved)])
        lcs = run_tool(["otool", "-l", str(resolved)])
        syms_run = run_tool(["nm", "-an", str(resolved)])
        symbols = parse_symbols(syms_run["stdout"])
        uuid = re.search(r"uuid\s+([0-9A-Fa-f-]+)", lcs["stdout"])
        build_id = uuid.group(1).lower() if uuid else None
        mitigations = _parse_macho_mitigations(
            header_text=hdr["stdout"],
            load_cmds_text=lcs["stdout"],
            symbols=symbols,
        )
    scorecard = score_mitigations(mitigations)
    return {
        "schemaVersion": 1,
        "producer": "krineon-binary-hardening-audit",
        "artifact": {
            "path": str(resolved),
            "sha256": sha256_file(resolved),
            "size": resolved.stat().st_size,
            "format": kind,
            "buildId": build_id,
        },
        "mitigations": mitigations,
        "hardeningAudit": scorecard,
    }


def analyze(binary: Path, layout: dict[str, Any] | None = None) -> dict[str, Any]:
    kind = file_kind(binary)
    tools: dict[str, Any] = {}
    if kind == "ELF":
        tools["headers"] = run_tool(["readelf", "-hW", str(binary)])
        tools["programHeaders"] = run_tool(["readelf", "-lW", str(binary)])
        tools["dynamic"] = run_tool(["readelf", "-dW", str(binary)])
        tools["notes"] = run_tool(["readelf", "-n", str(binary)])
        tools["sections"] = run_tool(["readelf", "-SW", str(binary)])
        tools["dynsyms"] = run_tool(["readelf", "--dyn-syms", "-W", str(binary)])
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
    if kind == "ELF":
        mitigations = _parse_elf_mitigations(
            header_text=tools["headers"]["stdout"],
            phdr_text=tools["programHeaders"]["stdout"],
            dynamic_text=tools["dynamic"]["stdout"],
            notes_text=tools["notes"]["stdout"],
            sections_text=tools["sections"]["stdout"],
            dynsym_text=tools["dynsyms"]["stdout"],
            symbols=symbols,
        )
    else:
        mitigations = _parse_macho_mitigations(
            header_text=tools["headers"]["stdout"],
            load_cmds_text=tools["loadCommands"]["stdout"],
            symbols=symbols,
        )
    hardening_audit = score_mitigations(mitigations)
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
        "mitigations": mitigations,
        "hardeningAudit": hardening_audit,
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
    parser.add_argument(
        "--mitigations-only",
        action="store_true",
        help="run fast ELF/Mach-O compiler hardening & sanitizer audit without full disassembly",
    )
    args = parser.parse_args(argv)
    try:
        binary = args.binary.expanduser().resolve()
        if not binary.is_file():
            raise BinaryLayoutError("binary is not a file")
        if args.mitigations_only:
            result = audit_mitigations(binary)
        else:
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
