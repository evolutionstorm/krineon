#!/usr/bin/env python3
"""Run language-specific analyzers and retain provenance-bound static evidence.

The adapter never promotes an analyzer warning to a vulnerability. It preserves
the exact command, target identity, raw output, coverage gaps, and a compact
semantic summary that a later runtime experiment can test.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

try:
    from aisec_cpg_adapter import executable_identity, sha256_file, source_manifest
except ModuleNotFoundError:  # imported as scripts.language_analysis_adapter
    from scripts.aisec_cpg_adapter import executable_identity, sha256_file, source_manifest


TOOLS = ("svf", "phasar", "pysa", "infer", "go-callgraph")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError(f"expected JSON object: {path}")
    return value


def compact(value: str, limit: int = 500) -> str:
    return " ".join(value.strip().split())[:limit]


def capability_command(tool: str, executable: Path) -> list[str]:
    if tool in {"svf", "phasar", "go-callgraph"}:
        return [str(executable), "--help"]
    return [str(executable), "--version"]


def run_capture(
    command: list[str], *, cwd: Path, timeout: int
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"analysis timed out after {timeout}s") from exc


def safe_relative_workdir(source: Path, requested: str | None) -> Path:
    if source.is_file():
        base = source.parent
    else:
        base = source
    if not requested:
        return base
    candidate = (base / requested).resolve()
    try:
        candidate.relative_to(base.resolve())
    except ValueError as exc:
        raise RuntimeError("build workingDirectory must remain inside the source tree") from exc
    if not candidate.is_dir():
        raise RuntimeError(f"build workingDirectory is not a directory: {candidate}")
    return candidate


def require_module(args: argparse.Namespace) -> Path:
    if args.module is None:
        raise RuntimeError(f"{args.tool} requires --module with pinned LLVM IR or bitcode")
    module = args.module.expanduser().resolve()
    if not module.is_file() or module.suffix.lower() not in {".ll", ".bc"}:
        raise RuntimeError(f"LLVM module is not a .ll or .bc file: {module}")
    return module


def command_for_tool(
    args: argparse.Namespace, source: Path, output_dir: Path
) -> tuple[list[str], Path, dict[str, Any]]:
    executable = args.executable.expanduser().resolve()
    details: dict[str, Any] = {}
    if args.tool == "svf":
        module = require_module(args)
        details["llvmModule"] = {
            "path": str(module),
            "sha256": sha256_file(module),
        }
        return (
            [str(executable), f"-{args.svf_analysis}", "-stat=false", "-dump-pag", "-dump-vfg", str(module)],
            output_dir,
            details,
        )
    if args.tool == "phasar":
        module = require_module(args)
        details["llvmModule"] = {
            "path": str(module),
            "sha256": sha256_file(module),
        }
        result_path = output_dir / "phasar-results.sarif"
        command = [
            str(executable),
            "-m",
            str(module),
            "--emit-sarif",
            str(result_path),
        ]
        details["resultArtifact"] = str(result_path)
        if args.phasar_analysis:
            command.extend(["-D", args.phasar_analysis])
        if args.analysis_config:
            config = args.analysis_config.expanduser().resolve()
            if not config.is_file():
                raise RuntimeError(f"PhASAR analysis config does not exist: {config}")
            command.extend(["--analysis-config", str(config)])
            details["analysisConfig"] = {
                "path": str(config),
                "sha256": sha256_file(config),
            }
        return command, output_dir, details
    if args.tool == "pysa":
        configuration = source / ".pyre_configuration" if source.is_dir() else source.parent / ".pyre_configuration"
        if not configuration.is_file():
            raise RuntimeError("Pysa requires a checked-in or reviewed .pyre_configuration")
        results = output_dir / "pysa-results"
        details["configuration"] = {
            "path": str(configuration),
            "sha256": sha256_file(configuration),
        }
        command = [
            str(executable),
            "analyze",
            "--save-results-to",
            str(results),
        ]
        if args.pysa_no_verify:
            command.append("--no-verify")
            details["modelVerificationDisabled"] = True
        return command, source if source.is_dir() else source.parent, details
    if args.tool == "infer":
        if args.build_spec is None:
            raise RuntimeError("Infer requires --build-spec with a reviewed argv build command")
        spec_path = args.build_spec.expanduser().resolve()
        spec = read_object(spec_path)
        build_command = spec.get("command")
        if (
            not isinstance(build_command, list)
            or not build_command
            or not all(isinstance(item, str) and item for item in build_command)
        ):
            raise RuntimeError("Infer build spec command must be a non-empty argv array")
        working_directory = safe_relative_workdir(source, spec.get("workingDirectory"))
        results = output_dir / "infer-out"
        details["buildSpec"] = {
            "path": str(spec_path),
            "sha256": sha256_file(spec_path),
            "command": build_command,
            "workingDirectory": str(working_directory),
        }
        return (
            [str(executable), "run", "--results-dir", str(results), "--", *build_command],
            working_directory,
            details,
        )
    if args.tool == "go-callgraph":
        details["algorithm"] = args.go_algorithm
        details["pattern"] = args.go_pattern
        command = [
            str(executable),
            f"-algo={args.go_algorithm}",
            "-format={{.Caller}}\t{{.Callee}}",
            args.go_pattern,
        ]
        return command, source if source.is_dir() else source.parent, details
    raise RuntimeError(f"unsupported tool: {args.tool}")


def walk_json(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for nested in value.values():
            yield from walk_json(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from walk_json(nested)


def load_json_records(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = []
        for line in text.splitlines():
            try:
                value.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return list(walk_json(value))


def artifact_inventory(output_dir: Path, excluded: set[Path]) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    for path in sorted(output_dir.rglob("*")):
        resolved = path.resolve()
        if not path.is_file() or resolved in excluded:
            continue
        artifacts.append(
            {
                "path": path.relative_to(output_dir).as_posix(),
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return artifacts


def _alias_fact(value: dict[str, Any]) -> dict[str, Any] | None:
    pointer_a = value.get("pointer_a", value.get("pointerA", value.get("left")))
    pointer_b = value.get("pointer_b", value.get("pointerB", value.get("right")))
    if pointer_a is None or pointer_b is None:
        return None
    may_alias = value.get("may_alias", value.get("mayAlias", True))
    return {
        "pointerA": str(pointer_a),
        "pointerB": str(pointer_b),
        "allocationSite": str(value.get("allocation_site", value.get("allocationSite", "unknown"))),
        "mayAlias": bool(may_alias),
        "confidence": str(value.get("confidence") or "tool-reported"),
        "crossBoundary": bool(value.get("cross_boundary", value.get("crossBoundary", False))),
    }


def parse_svf_facts(combined: str, output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize SVF JSON plus common points-to/PAG/VFG dump forms."""
    aliases: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []
    dump_text = combined
    for path in sorted(output_dir.rglob("*")):
        if path.is_file() and path.suffix.lower() in {".dot", ".pag", ".vfg", ".txt"}:
            dump_text += "\n" + path.read_text(encoding="utf-8", errors="replace")
        if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".sarif"}:
            continue
        for record in load_json_records(path):
            fact = _alias_fact(record)
            if fact:
                fact["evidenceArtifact"] = path.relative_to(output_dir).as_posix()
                aliases.append(fact)
            if all(key in record for key in ("source", "sink")):
                flows.append({
                    "source": str(record["source"]), "sink": str(record["sink"]),
                    "allocationSite": str(record.get("allocationSite") or "unknown"),
                    "confidence": str(record.get("confidence") or "tool-reported"),
                    "crossBoundary": bool(record.get("crossBoundary", False)),
                    "kind": str(record.get("kind") or "interprocedural-value-flow"),
                    "evidenceArtifact": path.relative_to(output_dir).as_posix(),
                })
            locations = _sarif_thread_locations(record)
            if len(locations) >= 2:
                text = json.dumps(record, sort_keys=True).lower()
                flows.append({
                    "source": locations[0],
                    "sink": locations[-1],
                    "path": locations,
                    "ruleId": str(record.get("ruleId") or ""),
                    "message": str((record.get("message") or {}).get("text") or "")
                    if isinstance(record.get("message"), dict)
                    else "",
                    "allocationSite": str(record.get("allocationSite") or "unknown"),
                    "confidence": "svf-sarif-codeflow",
                    "crossBoundary": any(
                        word in text for word in ("host", "kernel", "guest", "sandbox", "network")
                    ),
                    "evidenceArtifact": path.relative_to(output_dir).as_posix(),
                })
    points_to: dict[str, set[str]] = {}
    for line in dump_text.splitlines():
        direct = re.search(
            r"(?:Alias|alias)\s*[\[(]\s*([^,\])]+)\s*,\s*([^\])]+)[\])]"
            r".*?(NoAlias|MayAlias|MustAlias)?(?:.*?(?:alloc(?:ation)?(?:Site)?)[=: ]+([^\s,]+))?",
            line,
        )
        if direct:
            aliases.append({
                "pointerA": direct.group(1).strip(), "pointerB": direct.group(2).strip(),
                "allocationSite": direct.group(4) or "unknown",
                "mayAlias": direct.group(3) != "NoAlias", "confidence": "svf-text",
                "crossBoundary": "cross-boundary" in line.lower(),
            })
        pts = re.search(r"(?:Ptr|pointer)?\s*([^:=\s]+).*?(?:Points?-?To|pts)\s*[:=]\s*\{([^}]*)\}", line, re.I)
        if pts:
            points_to.setdefault(pts.group(1), set()).update(
                value.strip() for value in pts.group(2).split(",") if value.strip()
            )
        edge = re.search(r'"?([^"\s]+)"?\s*->\s*"?([^"\s;\[]+)', line)
        if edge:
            lowered = line.lower()
            flows.append({
                "source": edge.group(1), "sink": edge.group(2),
                "allocationSite": "unknown", "confidence": "svf-pag-vfg-edge",
                "crossBoundary": "cross-boundary" in lowered or (
                    any(word in edge.group(1).lower() for word in ("guest", "user", "sandbox"))
                    and any(word in edge.group(2).lower() for word in ("host", "kernel"))
                ),
            })
    pointers = sorted(points_to)
    for index, pointer_a in enumerate(pointers):
        for pointer_b in pointers[index + 1:]:
            shared = sorted(points_to[pointer_a].intersection(points_to[pointer_b]))
            if shared:
                aliases.append({
                    "pointerA": pointer_a, "pointerB": pointer_b,
                    "allocationSite": ",".join(shared), "mayAlias": True,
                    "confidence": "svf-points-to-intersection", "crossBoundary": False,
                })
    unique = {(fact["pointerA"], fact["pointerB"], fact["allocationSite"]): fact for fact in aliases}
    return list(unique.values()), flows


def _sarif_thread_locations(record: dict[str, Any]) -> list[str]:
    locations: list[str] = []
    for code_flow in record.get("codeFlows", []) if isinstance(record.get("codeFlows"), list) else []:
        if not isinstance(code_flow, dict):
            continue
        for thread_flow in code_flow.get("threadFlows", []) if isinstance(code_flow.get("threadFlows"), list) else []:
            if not isinstance(thread_flow, dict):
                continue
            for location in thread_flow.get("locations", []) if isinstance(thread_flow.get("locations"), list) else []:
                if not isinstance(location, dict):
                    continue
                physical = location.get("location", {}).get("physicalLocation", {})
                artifact = physical.get("artifactLocation", {}).get("uri")
                line = physical.get("region", {}).get("startLine")
                if artifact:
                    locations.append(f"{artifact}:{line or '?'}")
    if not locations and isinstance(record.get("locations"), list):
        for loc in record["locations"]:
            if not isinstance(loc, dict):
                continue
            physical = loc.get("physicalLocation", {})
            artifact = physical.get("artifactLocation", {}).get("uri")
            line = physical.get("region", {}).get("startLine")
            if artifact and line:
                locations.append(f"{artifact}:{line}")
    return locations


def parse_phasar_facts(output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    aliases: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []
    for path in sorted(output_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".sarif"}:
            continue
        for record in load_json_records(path):
            fact = _alias_fact(record)
            if fact:
                fact["evidenceArtifact"] = path.relative_to(output_dir).as_posix()
                aliases.append(fact)
            if all(key in record for key in ("source", "sink")):
                flows.append({
                    "source": str(record["source"]),
                    "sink": str(record["sink"]),
                    "allocationSite": str(record.get("allocationSite") or "unknown"),
                    "confidence": str(record.get("confidence") or "tool-reported"),
                    "crossBoundary": bool(record.get("crossBoundary", False)),
                    "evidenceArtifact": path.relative_to(output_dir).as_posix(),
                })
            locations = _sarif_thread_locations(record)
            if len(locations) >= 2:
                text = json.dumps(record, sort_keys=True).lower()
                cross_boundary = any(word in text for word in ("host", "kernel", "guest", "sandbox", "network"))
                flows.append({
                    "source": locations[0], "sink": locations[-1], "path": locations,
                    "ruleId": str(record.get("ruleId") or ""),
                    "message": str((record.get("message") or {}).get("text") or "")
                    if isinstance(record.get("message"), dict)
                    else "",
                    "allocationSite": str(record.get("allocationSite") or "unknown"),
                    "confidence": "phasar-sarif-codeflow",
                    "crossBoundary": cross_boundary,
                    "evidenceArtifact": path.relative_to(output_dir).as_posix(),
                })
            elif len(locations) == 1 and record.get("ruleId"):
                flows.append({
                    "source": locations[0], "sink": locations[0], "path": locations,
                    "ruleId": str(record.get("ruleId") or ""),
                    "message": str((record.get("message") or {}).get("text") or "")
                    if isinstance(record.get("message"), dict)
                    else "",
                    "allocationSite": str(record.get("allocationSite") or "unknown"),
                    "confidence": "phasar-sarif-finding",
                    "crossBoundary": False,
                    "evidenceArtifact": path.relative_to(output_dir).as_posix(),
                })
    return aliases, flows


INFER_SECURITY_SPECS: dict[str, tuple[str, str, int]] = {
    "USE_AFTER_FREE": ("use-after-free", "memory-lifetime", 93),
    "USE_AFTER_LIFETIME": ("use-after-lifetime", "memory-lifetime", 92),
    "USE_AFTER_DELETE": ("use-after-delete", "memory-lifetime", 93),
    "DOUBLE_FREE": ("double-free", "memory-lifetime", 91),
    "VECTOR_INVALIDATION": ("iterator-invalidation", "memory-lifetime", 89),
    "RETAIN_CYCLE": ("memory-lifetime-hazard", "memory-lifetime", 78),
    "BUFFER_OVERRUN_L1": ("buffer-overrun", "representation-parser", 92),
    "BUFFER_OVERRUN_L2": ("buffer-overrun", "representation-parser", 89),
    "BUFFER_OVERRUN_L3": ("buffer-overrun", "representation-parser", 85),
    "BUFFER_OVERRUN_S2": ("symbolic-buffer-overrun", "representation-parser", 87),
    "BUFFER_OVERRUN_U5": ("tainted-buffer-overrun", "representation-parser", 86),
    "INFERBO_ALLOC_MAY_BE_BIG": ("unchecked-allocation-size", "representation-parser", 86),
    "INFERBO_ALLOC_MAY_BE_NEGATIVE": ("negative-allocation-size", "representation-parser", 88),
    "INTEGER_OVERFLOW_L1": ("integer-overflow", "representation-parser", 90),
    "INTEGER_OVERFLOW_L2": ("integer-overflow", "representation-parser", 87),
    "INTEGER_OVERFLOW_U5": ("tainted-integer-overflow", "representation-parser", 86),
    "NULL_DEREFERENCE": ("null-dereference", "memory-lifetime", 83),
    "NULLPTR_DEREFERENCE": ("null-dereference", "memory-lifetime", 84),
    "UNINITIALIZED_VALUE": ("uninitialized-read", "memory-lifetime", 84),
    "PULSE_UNINITIALIZED_VALUE": ("uninitialized-read", "memory-lifetime", 85),
    "TAINT_ERROR": ("taint-flow", "ingress-authority", 90),
    "QUANDARY_TAINT_ERROR": ("taint-flow", "ingress-authority", 90),
    "ARBITRARY_CODE_EXECUTION_UNDER_LOCK": ("code-execution-sink", "execution-sink-backtrace", 92),
    "SHELL_INJECTION": ("command-injection", "execution-sink-backtrace", 92),
    "SHELL_INJECTION_RISK": ("command-injection", "execution-sink-backtrace", 89),
    "SQL_INJECTION": ("sql-injection", "execution-sink-backtrace", 90),
    "SQL_INJECTION_RISK": ("sql-injection", "execution-sink-backtrace", 88),
    "DATA_RACE": ("data-race", "memory-lifetime", 86),
    "LOCKLESS_VIOLATION": ("concurrency-violation", "memory-lifetime", 84),
}


def infer_lead_candidates(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for row in issues:
        if not isinstance(row, dict):
            continue
        bug_type = str(row.get("bug_type") or row.get("bug_type_hum") or "").strip().upper().replace(" ", "_")
        if not bug_type:
            continue
        raw_line = row.get("line")
        line = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else 0
        raw_trace = row.get("bug_trace")
        trace_steps: list[dict[str, Any]] = []
        if isinstance(raw_trace, list):
            for step in raw_trace:
                if not isinstance(step, dict):
                    continue
                step_file = str(step.get("filename") or row.get("file") or "")
                step_line = step.get("line_number")
                if step_file and isinstance(step_line, int) and step_line > 0:
                    trace_steps.append({
                        "file": step_file,
                        "line": step_line,
                        "description": str(step.get("description") or ""),
                        "level": int(step.get("level") or 0),
                    })
        # Require concrete line or trace provenance before emitting a queue candidate
        if line <= 0 and not trace_steps:
            continue
        spec = INFER_SECURITY_SPECS.get(bug_type)
        if spec is None:
            if any(tok in bug_type for tok in ("FREE", "LIFETIME", "DANGLING")):
                spec = ("memory-lifetime-bug", "memory-lifetime", 88)
            elif any(tok in bug_type for tok in ("OVERRUN", "OVERFLOW", "OUT_OF_BOUNDS")):
                spec = ("bounds-or-overflow", "representation-parser", 87)
            elif "TAINT" in bug_type or "INJECTION" in bug_type:
                spec = ("taint-flow", "ingress-authority", 88)
            else:
                continue
        kind, family, score = spec
        file_path = str(row.get("file") or (trace_steps[-1]["file"] if trace_steps else "unknown"))
        loc_line = line if line > 0 else (trace_steps[-1]["line"] if trace_steps else 0)
        location = f"{file_path}:{loc_line}" if loc_line > 0 else file_path
        procedure = str(row.get("procedure") or "")
        qualifier = str(row.get("qualifier") or f"Infer {bug_type} in {procedure or file_path}").strip()
        candidates.append({
            "tool": "infer",
            "kind": kind,
            "bugType": bug_type,
            "title": qualifier[:180],
            "location": location,
            "procedure": procedure,
            "approachFamily": family,
            "priorityScore": score,
            "runtimeValidated": False,
            "trace": trace_steps,
            "issueHash": str(row.get("hash") or ""),
        })
    return candidates


def _unwrap_pysa_issue(row: dict[str, Any]) -> dict[str, Any]:
    if row.get("kind") == "issue" and isinstance(row.get("data"), dict):
        return row["data"]
    return row


def pysa_lead_candidates(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for raw in records:
        if not isinstance(raw, dict):
            continue
        if raw.get("kind") == "model":
            continue
        # `load_json_records` walks nested dicts; skip SAPP outer wrapper so inner `data` is not counted twice.
        if raw.get("kind") == "issue" and isinstance(raw.get("data"), dict):
            continue
        row = raw
        callable_name = str(row.get("callable") or row.get("define") or "")
        rule_code = row.get("code") if row.get("code") is not None else row.get("rule_code")
        rule_name = str(row.get("name") or row.get("rule") or "")
        filename = str(row.get("filename") or row.get("path") or "")
        raw_line = row.get("line")
        line = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else 0
        traces = row.get("traces") if isinstance(row.get("traces"), list) else row.get("trace")
        non_empty_trace = isinstance(traces, list) and len(traces) > 0
        if not callable_name and rule_code is None and not rule_name:
            continue
        if not ((filename and line > 0) or non_empty_trace):
            continue
        location = f"{filename}:{line}" if filename and line > 0 else (callable_name or "unknown")
        message = str(row.get("message") or rule_name or f"Pysa rule {rule_code} in {callable_name}").strip()
        dedup_key = (location, callable_name, str(rule_code), message)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        family = (
            "execution-sink-backtrace"
            if any(tok in f"{rule_name} {message}".lower() for tok in ("exec", "command", "sql", "deserial", "code", "eval", "ssrf"))
            else "ingress-authority"
        )
        candidates.append({
            "tool": "pysa",
            "kind": "taint-flow",
            "ruleCode": rule_code,
            "ruleName": rule_name,
            "callable": callable_name,
            "title": message[:180],
            "location": location,
            "approachFamily": family,
            "priorityScore": 88,
            "runtimeValidated": False,
            "trace": traces if isinstance(traces, list) else [],
        })
    return candidates


def static_lead_candidates(tool: str, aliases: list[dict[str, Any]], flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    structured_confidences = {
        "phasar-sarif-codeflow",
        "phasar-sarif-finding",
        "svf-sarif-codeflow",
        "tool-reported",
    }
    for flow in flows:
        confidence = str(flow.get("confidence") or "")
        if confidence in {"", "low"}:
            continue
        is_cross = flow.get("crossBoundary") is True
        is_structured = confidence in structured_confidences or bool(flow.get("evidenceArtifact"))
        if not is_cross and not is_structured:
            continue
        if is_cross:
            kind = "cross-boundary-value-flow"
            family = "sandbox-capability"
            score = 90
            title = f"{tool.upper()} reports a cross-boundary value flow"
        else:
            kind = str(flow.get("kind") or "interprocedural-value-flow")
            family = "execution-sink-backtrace"
            score = 85
            rule = str(flow.get("ruleId") or "").strip()
            msg = str(flow.get("message") or "").strip()
            title = (
                msg[:160]
                if msg
                else f"{tool.upper()} reports {rule or kind} from {flow.get('source')} to {flow.get('sink')}"
            )
        candidates.append({
            "tool": tool,
            "kind": kind,
            "title": title,
            "location": str(flow.get("sink") or "unknown"),
            "approachFamily": family,
            "priorityScore": score,
            "runtimeValidated": False,
            "flow": flow,
        })
    for fact in aliases:
        if fact.get("mayAlias") is not True:
            continue
        is_cross = fact.get("crossBoundary") is True
        is_structured = bool(fact.get("evidenceArtifact")) or fact.get("lifetimeHazard") is True
        if not is_cross and not is_structured:
            continue
        candidates.append({
            "tool": tool,
            "kind": "cross-boundary-alias" if is_cross else "aliasing-lifetime-hazard",
            "title": (
                f"{tool.upper()} reports a cross-boundary alias pair"
                if is_cross
                else f"{tool.upper()} reports aliasing pointers ({fact.get('pointerA')}, {fact.get('pointerB')}) on {fact.get('allocationSite')}"
            ),
            "location": str(fact.get("allocationSite") or "unknown"),
            "approachFamily": "memory-lifetime",
            "priorityScore": 88 if is_cross else 84,
            "runtimeValidated": False,
            "aliasFact": fact,
        })
    return candidates


def normalize_output(
    *,
    tool: str,
    stdout: str,
    stderr: str,
    output_dir: Path,
    details: dict[str, Any],
) -> dict[str, Any]:
    combined = "\n".join((stdout, stderr))
    locations = sorted(
        set(re.findall(r"(?:[A-Za-z]:)?[^\s:()]+\.(?:c|cc|cpp|h|java|py|go|ll):(\d+)", combined))
    )
    summary: dict[str, Any] = {
        "lineCount": len(combined.splitlines()),
        "nonEmptyLineCount": sum(1 for line in combined.splitlines() if line.strip()),
        "sourceLineReferences": len(locations),
    }
    coverage_gaps: list[str] = []
    tool_candidates: list[dict[str, Any]] = []
    if tool == "go-callgraph":
        edges = []
        for line in stdout.splitlines():
            if "\t" not in line:
                continue
            caller, callee = line.split("\t", 1)
            if caller.strip() and callee.strip():
                edges.append((caller.strip(), callee.strip()))
        summary.update(
            {
                "callGraphEdgeCount": len(set(edges)),
                "callGraphNodeCount": len({node for edge in edges for node in edge}),
            }
        )
        coverage_gaps.append("built-in calls are not represented by golang.org/x/tools call graphs")
    elif tool == "infer":
        report = output_dir / "infer-out" / "report.json"
        issues = load_json_records(report) if report.is_file() else []
        issue_rows = [
            row for row in issues if row.get("bug_type") or row.get("bug_type_hum")
        ]
        summary.update(
            {
                "issueCount": len(issue_rows),
                "issueTypes": dict(
                    sorted(
                        Counter(
                            str(row.get("bug_type") or row.get("bug_type_hum"))
                            for row in issue_rows
                        ).items()
                    )
                ),
            }
        )
        tool_candidates.extend(infer_lead_candidates(issue_rows))
        if not report.is_file():
            coverage_gaps.append("Infer completed without infer-out/report.json")
    elif tool == "pysa":
        json_files = sorted((output_dir / "pysa-results").rglob("*.json")) if (output_dir / "pysa-results").is_dir() else []
        records = [row for path in json_files for row in load_json_records(path)]
        issue_rows = [
            row
            for row in records
            if isinstance(row, dict)
            and not (row.get("kind") == "issue" and isinstance(row.get("data"), dict))
            and any(key in row for key in ("rule", "rule_code", "code", "callable"))
        ]
        summary.update(
            {
                "jsonArtifactCount": len(json_files),
                "candidateRecordCount": len(issue_rows),
                "callableCount": len({str(row.get("callable")) for row in issue_rows if row.get("callable")}),
            }
        )
        tool_candidates.extend(pysa_lead_candidates(records))
        coverage_gaps.extend(
            [
                "unmodelled dependencies and framework APIs can hide flows",
                "model verification status and search_path coverage must be reviewed",
            ]
        )
        if details.get("modelVerificationDisabled"):
            coverage_gaps.append("Pysa model verification was explicitly disabled")
    alias_facts: list[dict[str, Any]] = []
    flow_facts: list[dict[str, Any]] = []
    if tool == "svf":
        alias_facts, flow_facts = parse_svf_facts(combined, output_dir)
        summary.update(
            {
                "pointsToMentions": len(re.findall(r"points?-to|pts", combined, re.I)),
                "callGraphMentions": len(re.findall(r"call\s*graph|callgraph", combined, re.I)),
                "aliasFactCount": len(alias_facts),
                "flowFactCount": len(flow_facts),
            }
        )
        coverage_gaps.append("SVF results overapproximate or underapproximate according to the selected analysis")
    elif tool == "phasar":
        alias_facts, flow_facts = parse_phasar_facts(output_dir)
        summary.update(
            {
                "taintMentions": len(re.findall(r"taint|leak|sink", combined, re.I)),
                "uninitializedMentions": len(re.findall(r"uninitial", combined, re.I)),
                "aliasFactCount": len(alias_facts),
                "flowFactCount": len(flow_facts),
            }
        )
        if not details.get("analysisConfig"):
            coverage_gaps.append("no target-specific source/sink analysis configuration was supplied")
    candidates = [*tool_candidates, *static_lead_candidates(tool, alias_facts, flow_facts)]
    return {
        "schemaVersion": 1,
        "producer": "krineon-language-analysis-adapter",
        "createdAt": utc_now(),
        "tool": tool,
        "details": details,
        "summary": summary,
        "aliasFacts": alias_facts,
        "flowFacts": flow_facts,
        "staticLeadCandidates": candidates,
        "coverageGaps": coverage_gaps,
        "claimBoundary": "static-source-support-runtime-confirmation-required",
        "promotion": {
            "createsFinding": False,
            "createsQueueLead": bool(candidates),
            "requiredNextEvidence": [
                "exact source path with every conditional resolved",
                "a target-specific executable security oracle",
                "baseline and enforcing negative controls",
                "coordinator execution and independent replay",
            ],
        },
    }


def run_adapter(args: argparse.Namespace) -> int:
    source = args.source.expanduser().resolve()
    executable = args.executable.expanduser().resolve()
    output_dir = args.output_dir.expanduser().resolve()
    if not source.exists():
        raise RuntimeError(f"source does not exist: {source}")
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise RuntimeError(f"analyzer executable is not executable: {executable}")
    source_before = source_manifest(source)
    output_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = output_dir / f"{args.tool}.stdout"
    stderr_path = output_dir / f"{args.tool}.stderr"
    capability_stdout = output_dir / f"{args.tool}-capability.stdout"
    capability_stderr = output_dir / f"{args.tool}-capability.stderr"

    capability_argv = capability_command(args.tool, executable)
    capability = run_capture(
        capability_argv, cwd=source if source.is_dir() else source.parent, timeout=min(args.timeout, 30)
    )
    capability_stdout.write_text(capability.stdout, encoding="utf-8")
    capability_stderr.write_text(capability.stderr, encoding="utf-8")

    command, cwd, details = command_for_tool(args, source, output_dir)
    if args.llvm_provenance:
        manifest = args.llvm_provenance.expanduser().resolve()
        details["llvmProvenance"] = {
            "path": str(manifest),
            "sha256": sha256_file(manifest),
            "complete": True,
        }
    elif args.tool in {"svf", "phasar"}:
        details["llvmProvenance"] = {"complete": False}

    started = utc_now()
    completed = run_capture(command, cwd=cwd, timeout=args.timeout)
    stdout_path.write_text(completed.stdout, encoding="utf-8")
    stderr_path.write_text(completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(
            f"{args.tool} failed with exit {completed.returncode}: {compact(completed.stderr)}"
        )

    semantic = normalize_output(
        tool=args.tool,
        stdout=completed.stdout,
        stderr=completed.stderr,
        output_dir=output_dir,
        details=details,
    )
    semantic_path = output_dir / f"{args.tool}-semantic.json"
    write_json(semantic_path, semantic)
    excluded = {
        semantic_path.resolve(),
        (output_dir / f"{args.tool}-run.json").resolve(),
    }
    artifacts = artifact_inventory(output_dir, excluded)
    record = {
        "schemaVersion": 1,
        "producer": "krineon-language-analysis-adapter",
        "createdAt": utc_now(),
        "startedAt": started,
        "finishedAt": utc_now(),
        "tool": args.tool,
        "source": str(source),
        "sourceManifest": source_before,
        "sourceManifestAfter": source_manifest(source),
        "executable": executable_identity(executable),
        "capability": {
            "command": capability_argv,
            "exitCode": capability.returncode,
            "stdout": capability_stdout.name,
            "stderr": capability_stderr.name,
            "firstLine": compact(capability.stdout or capability.stderr),
        },
        "command": command,
        "workingDirectory": str(cwd),
        "exitCode": completed.returncode,
        "stdout": stdout_path.name,
        "stderr": stderr_path.name,
        "semanticArtifact": {
            "path": semantic_path.name,
            "sha256": sha256_file(semantic_path),
        },
        "artifacts": artifacts,
        "promotion": semantic["promotion"],
    }
    record["sourceUnchanged"] = record["sourceManifest"] == record["sourceManifestAfter"]
    record_path = output_dir / f"{args.tool}-run.json"
    write_json(record_path, record)
    print(record_path)
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    root.add_argument("--tool", required=True, choices=TOOLS)
    root.add_argument("--source", required=True, type=Path)
    root.add_argument("--executable", required=True, type=Path)
    root.add_argument("--output-dir", required=True, type=Path)
    root.add_argument("--module", type=Path)
    root.add_argument("--llvm-provenance", type=Path)
    root.add_argument("--analysis-config", type=Path)
    root.add_argument("--build-spec", type=Path)
    root.add_argument("--svf-analysis", choices=("ander", "fspta"), default="ander")
    root.add_argument("--phasar-analysis")
    root.add_argument("--pysa-no-verify", action="store_true")
    root.add_argument(
        "--go-algorithm", choices=("static", "cha", "rta", "vta"), default="cha"
    )
    root.add_argument("--go-pattern", default="./...")
    root.add_argument("--timeout", type=int, default=900)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.timeout < 1:
        raise SystemExit("timeout must be positive")
    try:
        return run_adapter(args)
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
