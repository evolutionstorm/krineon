#!/usr/bin/env python3
"""Build an evidence-backed CMPLOG/DGF/concolic backend plan from frozen LLVM IR."""

from __future__ import annotations

import collections
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any


DEFINE = re.compile(r"^define\b.*@(?:\"([^\"]+)\"|([^\s(]+))\(")
CALL = re.compile(r"\bcall\b[^@]*@(?:\"([^\"]+)\"|([^\s(]+))\(")


def _name(match: re.Match[str]) -> str:
    return match.group(1) or match.group(2) or ""


def call_graph(bitcode: Path, *, timeout: int = 60) -> dict[str, set[str]]:
    llvm_dis = shutil.which("llvm-dis")
    if llvm_dis is None:
        return {}
    completed = subprocess.run(
        [llvm_dis, str(bitcode), "-o", "-"],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if completed.returncode != 0:
        return {}
    graph: dict[str, set[str]] = collections.defaultdict(set)
    current = ""
    for line in completed.stdout.splitlines():
        definition = DEFINE.match(line)
        if definition:
            current = _name(definition)
            graph.setdefault(current, set())
            continue
        if current and line.strip() == "}":
            current = ""
            continue
        if current:
            for called in CALL.finditer(line):
                graph[current].add(_name(called))
    return dict(graph)


def function_distances(graph: dict[str, set[str]], targets: list[str]) -> dict[str, int]:
    selected = {
        function
        for function in graph
        if any(target == function or target in function for target in targets)
    }
    reverse: dict[str, set[str]] = collections.defaultdict(set)
    for caller, callees in graph.items():
        for callee in callees:
            reverse[callee].add(caller)
    distances = {function: 0 for function in selected}
    queue = collections.deque(selected)
    while queue:
        callee = queue.popleft()
        for caller in reverse.get(callee, ()):
            candidate = distances[callee] + 1
            if caller not in distances or candidate < distances[caller]:
                distances[caller] = candidate
                queue.append(caller)
    return distances


def backend_plan(bitcode: Path | None, targets: list[str]) -> dict[str, Any]:
    graph = call_graph(bitcode) if bitcode and bitcode.is_file() else {}
    distances = function_distances(graph, targets) if graph else {}
    backends = {
        "aflCmpLog": {
            "available": bool(shutil.which("afl-fuzz") and shutil.which("afl-clang-fast++")),
            "environment": {"AFL_LLVM_CMPLOG": "1", "AFL_LLVM_LAF_ALL": "1"},
        },
        "symcc": {
            "available": bool(shutil.which("symcc") or shutil.which("sym++")),
            "compiler": shutil.which("sym++") or shutil.which("symcc"),
        },
        "symqemu": {
            "available": bool(shutil.which("symqemu-x86_64") or shutil.which("symqemu")),
            "runner": shutil.which("symqemu-x86_64") or shutil.which("symqemu"),
        },
    }
    return {
        "schemaVersion": 1,
        "producer": "krineon-directed-fuzzing",
        "bitcode": str(bitcode) if bitcode else None,
        "targets": targets,
        "callGraphFunctions": len(graph),
        "distances": dict(sorted(distances.items(), key=lambda item: (item[1], item[0]))[:5000]),
        "backends": backends,
        "ready": bool(distances) and any(value["available"] for value in backends.values()),
    }


def write_plan(output: Path, bitcode: Path | None, targets: list[str]) -> dict[str, Any]:
    value = backend_plan(bitcode, targets)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return value
