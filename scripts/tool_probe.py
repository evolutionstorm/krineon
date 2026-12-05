#!/usr/bin/env python3
"""Inventory local analysis tools without installing or modifying anything."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    from platform_support import host_platform
except ModuleNotFoundError:
    from scripts.platform_support import host_platform


COMMANDS: dict[str, list[list[str]]] = {
    "trailmark": [["trailmark", "--version"]],
    "rea": [["rea", "--version"]],
    "tree-sitter": [["tree-sitter", "--version"]],
    "joern": [["joern", "--version"]],
    "joern-parse": [["joern-parse", "--help"]],
    "joern-scan": [["joern-scan", "--help"]],
    "cpg-neo4j": [["cpg-neo4j", "--schema-json"], ["cpg-neo4j", "--help"]],
    "wpa": [["wpa", "--help"]],
    "phasar-cli": [["phasar-cli", "--help"]],
    "pyre": [["pyre", "--version"]],
    "infer": [["infer", "--version"]],
    "callgraph": [["callgraph", "--help"]],
    "z3": [["z3", "-version"], ["z3", "--version"]],
    "cppcheck": [["cppcheck", "--version"]],
    "ripgrep": [["rg", "--version"]],
    "semgrep": [["semgrep", "--version"]],
    "opengrep": [["opengrep", "--version"]],
    "codeql": [["codeql", "version"]],
    "clang": [["clang", "--version"]],
    "llvm-symbolizer": [["llvm-symbolizer", "--version"]],
    "gn": [["gn", "--version"]],
    "ninja": [["ninja", "--version"]],
    "autoninja": [["autoninja", "--version"]],
    "gclient": [["gclient", "--version"]],
    "swift": [["swift", "--version"]],
    "minidump_stackwalk": [["minidump_stackwalk", "--version"]],
    "cargo": [["cargo", "--version"]],
    "go": [["go", "version"]],
    "node": [["node", "--version"]],
    "chromium": [
        ["chromium", "--version"],
        ["/Applications/Chromium.app/Contents/MacOS/Chromium", "--version"],
    ],
    "google-chrome": [
        ["google-chrome", "--version"],
        ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--version"],
        ["/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary", "--version"],
    ],
    "afl-fuzz": [["afl-fuzz", "-h"]],
    "afl-showmap": [["afl-showmap", "-h"]],
    "llvm-profdata": [["llvm-profdata", "--version"]],
    "llvm-cov": [["llvm-cov", "--version"]],
    "gdb": [["gdb", "--version"]],
    "qemu-system-x86_64": [["qemu-system-x86_64", "--version"]],
    "qemu-img": [["qemu-img", "--version"]],
    "bpftrace": [["bpftrace", "--version"]],
    "trace-cmd": [["trace-cmd", "--version"]],
    "syz-manager": [["syz-manager", "-help"]],
    "readelf": [["readelf", "--version"]],
    "objdump": [["objdump", "--version"]],
    "nm": [["nm", "--version"]],
    "FuzzilliCli": [["FuzzilliCli", "--help"]],
    "xcrun": [["xcrun", "--find", "clang"]],
    "lldb": [["lldb", "--version"]],
    "atos": [["xcrun", "--find", "atos"], ["atos", "-h"]],
    "codesign": [["xcrun", "--find", "codesign"], ["codesign", "--help"]],
    "lipo": [["xcrun", "--find", "lipo"], ["lipo", "-version"]],
    "otool": [["xcrun", "--find", "otool"], ["otool", "-h"]],
    "dwarfdump": [
        ["xcrun", "--find", "dwarfdump"],
        ["dwarfdump", "--version"],
    ],
}

PYTHON_MODULES = (
    "tree_sitter",
    "tree_sitter_language_pack",
    "z3",
    "playwright",
)


def compact(value: str) -> str:
    return " ".join(value.strip().split())[:500]


def version_label(name: str, output: str, executable: str) -> str:
    match = re.search(r"\bVersion:\s*`?([^`\s]+)", output)
    if match:
        return f"{name} {match.group(1)}"
    return output.splitlines()[0] if output else executable


def command_probe(name: str, variants: list[list[str]]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "installed": False,
        "available": False,
        "path": None,
        "version": None,
    }
    last_error = ""
    for command in variants:
        executable = shutil.which(command[0])
        if executable is None:
            continue
        result["installed"] = True
        result["path"] = executable
        resolved_command = [executable, *command[1:]]
        try:
            completed = subprocess.run(
                resolved_command,
                check=False,
                capture_output=True,
                text=True,
                timeout=30 if name.startswith("joern") or name == "cpg-neo4j" else 8,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_error = str(exc)
            continue
        output = compact("\n".join((completed.stdout, completed.stderr)))
        banner_success = (
            name in {"afl-fuzz", "afl-showmap"}
            and completed.returncode in {0, 1}
            and bool(re.search(r"\b(?:afl-fuzz|afl-showmap|AFL\+\+)\b", output, re.I))
        )
        picocli_success = (
            name == "cpg-neo4j"
            and completed.returncode in {0, 1, 2}
            and bool(re.search(r"(?:cpg-neo4j|Usage:|schema)", output, re.I))
        )
        syzkaller_success = (
            name == "syz-manager"
            and completed.returncode in {0, 1, 2}
            and bool(re.search(r"(?:Usage of|syz-manager|manager config)", output, re.I))
        )
        if completed.returncode == 0 or banner_success or picocli_success or syzkaller_success:
            result["available"] = True
            result["version"] = version_label(name, output, executable)
            result["probeExitCode"] = completed.returncode
            result["probeCommand"] = resolved_command
            return result
        last_error = f"exit {completed.returncode}: {output or 'without output'}"
    if not result["installed"]:
        return result
    result["probeError"] = last_error
    return result


def build_inventory() -> dict[str, Any]:
    return {
        "platform": host_platform(),
        "commands": {name: command_probe(name, variants) for name, variants in COMMANDS.items()},
        "pythonModules": {
            name: {"available": importlib.util.find_spec(name) is not None}
            for name in PYTHON_MODULES
        },
        "guidance": {
            "staticPipeline": "Run scripts/static_analysis_pipeline.py; it retains raw outputs and creates provenance-bound validation tasks.",
            "treeSitter": "Use Tree-sitter only to nominate exact producer/consumer pairs; syntax hits do not enter the queue.",
            "joern": "The static pipeline builds a target CPG whenever Joern is available and the source language is supported. CPG hits do not enter the queue without runtime validation.",
            "aisecCpg": "The static pipeline runs Fraunhofer AISEC cpg-neo4j for compatible source languages, retains the immutable JSON graph, and normalizes DFG/EOG/CFG/CDG/call facts. Inferred unresolved-call edges and experimental TypeScript results remain hypotheses until runtime validation.",
            "svf": "For one exact LLVM module, the static pipeline can run SVF whole-program pointer analysis and retain value-flow artifacts. LLVM build provenance and runtime confirmation remain required.",
            "phasar": "For one exact LLVM module, the static pipeline can run a selected PhASAR IFDS/IDE analysis with an optional reviewed source/sink configuration.",
            "pysa": "For Python targets with a reviewed .pyre_configuration, the static pipeline can run Pysa and retain model and search-path coverage gaps.",
            "infer": "For compatible native or Java targets, supply a reviewed argv-only build recipe so Infer can capture the real build and retain Pulse diagnostics as hypotheses.",
            "goCallgraph": "For Go modules, the static pipeline can run golang.org/x/tools/cmd/callgraph and retain the selected algorithm plus unresolved coverage limitations.",
            "differential": "scripts/differential_witness.py runs two pinned consumers on one hashed input and requires an equal control before retaining a disagreement.",
            "z3": "The static pipeline exercises an available Z3 installation on every run. Source-bound specifications may generate inputs, but a model is not runtime proof.",
            "trailmark": "The static pipeline infers the dominant supported language and invokes single-revision structure and entrypoint analysis; diff modes are prohibited.",
            "rea": "Use scripts/rea_adapter.py only for a shipped artifact, generated bundle, package, or runtime fact that source analysis cannot establish. Retain REA Evidence, limitations, coverage, and residual unknowns; never treat decompiler output as a finding.",
            "cppcheck": "The static pipeline invokes cppcheck for C/C++ targets when it is available and records an explicit not-applicable result for other source languages.",
            "chromeV8": "For chrome-v8 campaigns, record GN, Ninja, Clang, symbolizer, Swift/Fuzzilli, and minidump availability without installing them.",
            "darwinArm64": "On Apple Silicon, retain arm64 Mach-O architecture evidence, Xcode tool versions, and Darwin Seatbelt checks for browser promotion.",
            "browserReplay": "scripts/chrome_v8_harness.py browser-replay uses direct CDP and does not require Playwright; register an exact sandboxed-chrome binary first.",
            "externalFuzzing": "scripts/fuzzer_orchestrator.py operates pinned AFL++, libFuzzer, and Fuzzilli targets with verified instrumentation, native parallelism, corpus sync, crash forwarding, and coverage rebuilds.",
            "harnessSynthesis": "scripts/harness_synthesizer.py emits source-bound harness scaffolds and compile-gates them through the offline runtime plane; target ABI adapters remain review-required.",
            "debuggerIntrospection": "scripts/debugger_introspection.py renders coordinator-signed GDB/LLDB recipes and parses explicitly mapped V8 range observations.",
            "kernelSandbox": "The kernel-sandbox profile requires exact QEMU/qemu-img identities, KVM, disposable overlays, serial readiness, no guest network, and bounded observer or syzkaller runs.",
            "binaryLayout": "scripts/binary_layout_analysis.py records build-bound ELF/Mach-O symbols, vtables, return windows, and reviewed struct/slab layouts without guessing runtime addresses.",
            "authority": "Source semantics and controlled runtime evidence decide the security claim.",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--output", type=Path, help="write the JSON inventory to this path")
    args = parser.parse_args(argv)
    inventory = build_inventory()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
        if not args.json:
            print(f"wrote tool inventory: {args.output}")
            return 0
    if args.json:
        print(json.dumps(inventory, indent=2))
        return 0
    print(f"platform: {inventory['platform']['system']} {inventory['platform']['release']} ({inventory['platform']['machine']})")
    print(f"python:   {inventory['platform']['python']}")
    print()
    print(f"{'TOOL':<18} {'AVAILABLE':<10} VERSION OR PATH")
    print("-" * 78)
    for name, details in inventory["commands"].items():
        available = "yes" if details["available"] else "no"
        value = details.get("version") or details.get("path") or "-"
        print(f"{name:<18} {available:<10} {value}")
    for name, details in inventory["pythonModules"].items():
        available = "yes" if details["available"] else "no"
        print(f"python:{name:<11} {available:<10} module")
    return 0


if __name__ == "__main__":
    sys.exit(main())
