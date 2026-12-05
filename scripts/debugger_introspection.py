#!/usr/bin/env python3
"""Prepare, sign, execute, and compare bounded debugger observations.

Recipes are declarative: workers choose breakpoints and expressions, not raw
debugger commands.  The coordinator renders batch files, binds every input by
SHA-256, signs the recipe, and delegates execution to ``runtime_plane.py``.
The V8 trace parser similarly reports graph ranges and explicitly tagged
runtime values; it never invents a node-to-value correspondence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterator

try:
    from .experiment_control import (
        ExperimentControlError,
        authority_paths,
        ensure_authority,
        sign_file,
        verify_signed_record,
    )
except ImportError:
    from experiment_control import ExperimentControlError, authority_paths, ensure_authority, sign_file, verify_signed_record


class DebuggerIntrospectionError(RuntimeError):
    pass


IMAGE_DIGEST = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
BREAKPOINT = re.compile(r"^(?:[A-Za-z_~][A-Za-z0-9_:~<>(),*& .+-]{0,255}|[^\n:]+:\d+)$")
EXPRESSION = re.compile(r"^[A-Za-z0-9_$:.>,\-+*/%@=<>\[\]()& ]{1,256}$")
FORBIDDEN_DEBUGGER_CALL = re.compile(
    r"\b(?:shell|system|popen|python|source|eval|exec|call\s+system)\b", re.I
)
RUNTIME_VALUE = re.compile(
    r"KRINEON_RUNTIME_VALUE\s+node=(?P<node>[A-Za-z0-9_.:-]+)\s+value=(?P<value>[-+0-9.eE]+)"
)
OBJECT_BEGIN = re.compile(r"KRINEON_OBJECT_BEGIN\s+id=(?P<id>[A-Za-z0-9_.:-]+)")
RANGE = re.compile(
    r"Range\(\s*(?P<lower>(?:[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|[-+]?inf))\s*,\s*"
    r"(?P<upper>(?:[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|[-+]?inf))\s*\)",
    re.I,
)
V8_FLAGS = {
    "--trace-turbo",
    "--trace-turbo-graph",
    "--trace-maglev-graph",
    "--trace-deopt",
    "--trace-gc",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise DebuggerIntrospectionError(f"expected a JSON object: {path}")
    return value


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def campaign_relative(root: Path, value: Any, field: str, *, file: bool = True) -> Path:
    relative = Path(str(value or ""))
    if relative.is_absolute() or ".." in relative.parts or not str(relative):
        raise DebuggerIntrospectionError(f"{field} must be campaign-relative")
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise DebuggerIntrospectionError(f"{field} escapes the campaign") from exc
    if file and not path.is_file():
        raise DebuggerIntrospectionError(f"{field} is not a file: {relative}")
    return path


def _breakpoints(value: Any) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 64:
        raise DebuggerIntrospectionError("breakpoints must contain 1..64 entries")
    result = [str(item) for item in value]
    if not all(BREAKPOINT.fullmatch(item) for item in result):
        raise DebuggerIntrospectionError("a breakpoint is not a symbol or file:line")
    return result


def _observations(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 128:
        raise DebuggerIntrospectionError("observations must contain 1..128 entries")
    result: list[dict[str, str]] = []
    names: set[str] = set()
    for raw in value:
        if not isinstance(raw, dict):
            raise DebuggerIntrospectionError("each observation must be an object")
        name = str(raw.get("name") or "")
        expression = str(raw.get("expression") or "")
        kind = str(raw.get("kind") or "expression")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", name) or name in names:
            raise DebuggerIntrospectionError("observation names must be unique safe identifiers")
        if kind not in {"expression", "pointer", "generation", "allocation-size"}:
            raise DebuggerIntrospectionError(f"unsupported observation kind: {kind}")
        if not EXPRESSION.fullmatch(expression) or FORBIDDEN_DEBUGGER_CALL.search(expression):
            raise DebuggerIntrospectionError(f"unsafe debugger expression: {expression!r}")
        names.add(name)
        result.append({"name": name, "expression": expression, "kind": kind})
    return result


def render_gdb(breakpoints: list[str], observations: list[dict[str, str]], stdin: str | None) -> str:
    lines = ["set pagination off", "set confirm off", "set print elements 64"]
    for breakpoint in breakpoints:
        lines.extend([f"break {breakpoint}", "commands", "silent", f'printf "KRINEON_BREAK {breakpoint}\\n"'])
        for observation in observations:
            lines.extend(
                [
                    f'printf "KRINEON_OBSERVE {observation["name"]} "',
                    f"print {observation['expression']}",
                ]
            )
        lines.extend(["bt 16", "continue", "end"])
    lines.append("run" + (f" < /workspace/{stdin}" if stdin else ""))
    lines.extend(["info registers", "quit"])
    return "\n".join(lines) + "\n"


def render_lldb(breakpoints: list[str], observations: list[dict[str, str]]) -> str:
    lines = ["settings set auto-confirm true"]
    for breakpoint in breakpoints:
        if ":" in breakpoint and breakpoint.rsplit(":", 1)[-1].isdigit():
            filename, line = breakpoint.rsplit(":", 1)
            lines.append(f"breakpoint set --file {filename} --line {line}")
        else:
            lines.append(f"breakpoint set --name {breakpoint}")
        lines.extend(["breakpoint command add", f'script print("KRINEON_BREAK {breakpoint}")'])
        for observation in observations:
            lines.append(f'script print("KRINEON_OBSERVE {observation["name"]} ")')
            lines.append(f"expression -- {observation['expression']}")
        lines.extend(["bt 16", "continue", "DONE"])
    lines.extend(["run", "register read", "quit"])
    return "\n".join(lines) + "\n"


def prepare_debugger(root: Path, spec: dict[str, Any], output: Path) -> dict[str, Any]:
    if spec.get("schemaVersion") != 1:
        raise DebuggerIntrospectionError("schemaVersion must be 1")
    debugger = str(spec.get("debugger") or "")
    if debugger not in {"gdb", "lldb"}:
        raise DebuggerIntrospectionError("debugger must be gdb or lldb")
    image = str(spec.get("image") or "")
    if not IMAGE_DIGEST.fullmatch(image):
        raise DebuggerIntrospectionError("image must be digest-pinned")
    workspace = campaign_relative(root, spec.get("workspace"), "workspace", file=False)
    if not workspace.is_dir():
        raise DebuggerIntrospectionError("workspace must be a directory")
    target = campaign_relative(root, spec.get("target"), "target")
    try:
        target_relative = target.relative_to(workspace).as_posix()
    except ValueError as exc:
        raise DebuggerIntrospectionError("target must be inside workspace") from exc
    breakpoints = _breakpoints(spec.get("breakpoints"))
    observations = _observations(spec.get("observations"))
    cases = spec.get("cases")
    if not isinstance(cases, list) or not 2 <= len(cases) <= 8:
        raise DebuggerIntrospectionError("cases must contain 2..8 baseline/mutated cases")
    try:
        output.relative_to(workspace)
    except ValueError as exc:
        raise DebuggerIntrospectionError("output must be inside the read-only runtime workspace") from exc
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise DebuggerIntrospectionError("output must be a new or empty directory")
    output.mkdir(parents=True, exist_ok=True)
    prepared_cases: list[dict[str, Any]] = []
    command_name = f"krineon-observe.{debugger}"
    stdin_for_commands: str | None = None
    for case in cases:
        if not isinstance(case, dict):
            raise DebuggerIntrospectionError("each case must be an object")
        name = str(case.get("name") or "")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", name):
            raise DebuggerIntrospectionError("case.name is invalid")
        argv = case.get("argv", [])
        if not isinstance(argv, list) or not all(isinstance(item, str) and "\x00" not in item for item in argv):
            raise DebuggerIntrospectionError(f"case {name} argv must be a string array")
        stdin_relative = case.get("stdin")
        stdin_path = None
        if stdin_relative:
            if debugger == "lldb":
                raise DebuggerIntrospectionError(
                    "LLDB stdin redirection is not modeled; use an argv/file fixture or GDB"
                )
            stdin_path = campaign_relative(root, stdin_relative, f"case {name} stdin")
            try:
                stdin_for_commands = stdin_path.relative_to(workspace).as_posix()
            except ValueError as exc:
                raise DebuggerIntrospectionError("case stdin must be inside workspace") from exc
        prepared_cases.append(
            {
                "name": name,
                "argv": argv,
                "stdin": stdin_for_commands if stdin_path else None,
                "stdinSha256": sha256_file(stdin_path) if stdin_path else None,
            }
        )
    # GDB supports per-case redirection in the generated file.  Each case gets
    # its own command file to avoid accidentally reusing baseline stdin.
    runtime_recipes: list[str] = []
    target_hash = sha256_file(target)
    output_relative = output.relative_to(root).as_posix()
    workspace_relative = workspace.relative_to(root).as_posix()
    for case in prepared_cases:
        command_file = output / f"{case['name']}.{command_name}"
        rendered = (
            render_gdb(breakpoints, observations, case.get("stdin"))
            if debugger == "gdb"
            else render_lldb(breakpoints, observations)
        )
        command_file.write_text(rendered, encoding="utf-8")
        command_relative = command_file.relative_to(workspace).as_posix()
        command = (
            ["gdb", "--batch", "-x", f"/workspace/{command_relative}", "--args", f"/workspace/{target_relative}", *case["argv"]]
            if debugger == "gdb"
            else ["lldb", "--batch", "-s", f"/workspace/{command_relative}", "--", f"/workspace/{target_relative}", *case["argv"]]
        )
        hashes = {target_relative: target_hash, command_relative: sha256_file(command_file)}
        if case.get("stdin"):
            hashes[str(case["stdin"])] = str(case["stdinSha256"])
        recipe = {
            "schemaVersion": 1,
            "tier": "explore",
            "recipeId": f"debug-{case['name']}-{target_hash[:12]}",
            "taskId": str(spec.get("taskId") or "debugger-introspection"),
            "workerId": str(spec.get("workerId") or "coordinator"),
            "sessionId": str(spec.get("sessionId") or "debugger-introspection"),
            "workspace": workspace_relative,
            "command": command,
            "environment": {},
            "sandbox": {
                "mode": "docker-offline",
                "image": image,
                "timeoutSeconds": int(spec.get("timeoutSeconds") or 300),
                "memoryMb": int(spec.get("memoryMb") or 2048),
                "cpus": float(spec.get("cpus") or 2),
                "pids": int(spec.get("pids") or 256),
                "observerProfile": "debugger",
            },
            "network": {"mode": "none"},
            "targetHashes": hashes,
            "assertions": {"exitCode": int(case.get("exitCode", 0))},
            "alternateObserver": None,
        }
        recipe_path = output / f"runtime-{case['name']}.json"
        write_json(recipe_path, recipe)
        runtime_recipes.append(recipe_path.relative_to(root).as_posix())
    record = {
        "schemaVersion": 1,
        "producer": "krineon-debugger-introspection",
        "debugger": debugger,
        "workspace": workspace_relative,
        "target": {"path": target.relative_to(root).as_posix(), "sha256": target_hash},
        "breakpoints": breakpoints,
        "observations": observations,
        "cases": prepared_cases,
        "runtimeRecipes": runtime_recipes,
        "network": "none",
        "sourceModified": False,
        "output": output_relative,
    }
    recipe_path = output / "debugger-recipe.json"
    write_json(recipe_path, record)
    authority = ensure_authority(root)
    campaign = read_object(root / "campaign.json")
    configured = campaign.get("experimentAuthority")
    if not isinstance(configured, dict):
        campaign["experimentAuthority"] = {
            key: authority[key] for key in ("algorithm", "publicKey", "publicKeySha256")
        }
        write_json(root / "campaign.json", campaign)
    private, _ = authority_paths(root)
    signature = output / "debugger-recipe.sig"
    sign_file(private, recipe_path, signature)
    return {"record": record, "recipe": str(recipe_path), "signature": str(signature)}


def parse_debugger_stdout(text: str) -> dict[str, Any]:
    breakpoints_hit: list[str] = []
    observations: list[dict[str, str]] = []
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        if line.startswith("KRINEON_BREAK"):
            bp = line[len("KRINEON_BREAK"):].strip()
            breakpoints_hit.append(bp or "unnamed")
        elif line.startswith("KRINEON_OBSERVE "):
            rest = line[len("KRINEON_OBSERVE "):]
            parts = rest.split(" ", 1)
            name = parts[0]
            value = parts[1].strip() if len(parts) > 1 and parts[1].strip() else ""
            if not value and idx + 1 < len(lines):
                idx += 1
                value = lines[idx].strip()
            observations.append({"name": name, "value": value})
        idx += 1
    return {"breakpointsHit": breakpoints_hit, "observations": observations}


def run_debugger(root: Path, recipe: Path, signature: Path) -> dict[str, Any]:
    passed, errors, record = verify_signed_record(
        root, recipe, signature, producer="krineon-debugger-introspection"
    )
    if not passed:
        raise DebuggerIntrospectionError("signed recipe rejected: " + ", ".join(errors))
    runtime = Path(__file__).with_name("runtime_plane.py")
    results = []
    for runtime_recipe in record.get("runtimeRecipes", []):
        recipe_obj = read_object(root / runtime_recipe)
        subprocess.run(
            [
                sys.executable,
                str(runtime),
                "session-create",
                str(root),
                "--session",
                str(recipe_obj.get("sessionId") or "debugger-introspection"),
                "--task",
                str(recipe_obj.get("taskId") or "debugger-introspection"),
                "--worker",
                str(recipe_obj.get("workerId") or "coordinator"),
                "--agent",
                f"debugger:{recipe_obj.get('workerId') or 'coordinator'}",
                "--provider",
                "local",
                "--model",
                "debugger-introspection",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        completed = subprocess.run(
            [sys.executable, str(runtime), "run", str(root), str(runtime_recipe)],
            check=False,
            capture_output=True,
            text=True,
            timeout=7500,
        )
        result = json.loads(completed.stdout) if completed.stdout.strip() else {}
        parsed = {"breakpointsHit": [], "observations": []}
        stdout_rel = (result.get("stdout") or {}).get("relative_path") if isinstance(result, dict) else None
        if isinstance(stdout_rel, str) and (root / stdout_rel).is_file():
            parsed = parse_debugger_stdout((root / stdout_rel).read_text(encoding="utf-8", errors="replace"))
        results.append(
            {
                "recipe": runtime_recipe,
                "returnCode": completed.returncode,
                "runtime": result,
                "parsed": parsed,
                "stderrTail": completed.stderr[-2000:],
            }
        )
    comparison = {
        "schemaVersion": 1,
        "producer": "krineon-debugger-introspection",
        "recipeSha256": sha256_file(recipe),
        "runs": results,
        "allPassed": bool(results) and all(
            row["returnCode"] == 0 and row["runtime"].get("state") == "passed" for row in results
        ),
        "claim": "observation-only",
    }
    output = recipe.parent / "debugger-comparison.json"
    write_json(output, comparison)
    return comparison


def _json_values(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _json_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_values(child)


def parse_v8_traces(trace_dir: Path, runtime_log: Path | None = None) -> dict[str, Any]:
    ranges: dict[str, dict[str, Any]] = {}
    artifacts = []
    for path in sorted(trace_dir.rglob("*")):
        if not path.is_file() or path.stat().st_size > 128 * 1024 * 1024:
            continue
        artifacts.append({"path": str(path.relative_to(trace_dir)), "sha256": sha256_file(path)})
        if path.suffix.lower() != ".json":
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue
        for node in _json_values(raw):
            node_id = node.get("id") or node.get("nodeId")
            text = " ".join(str(node.get(key) or "") for key in ("label", "title", "type", "properties"))
            match = RANGE.search(text)
            if node_id is None or match is None:
                continue
            lower = float(match.group("lower"))
            upper = float(match.group("upper"))
            ranges[str(node_id)] = {
                "node": str(node_id),
                "lower": lower if math.isfinite(lower) else match.group("lower").lower(),
                "upper": upper if math.isfinite(upper) else match.group("upper").lower(),
                "artifact": str(path.relative_to(trace_dir)),
            }
    values: dict[str, list[float]] = {}
    object_layouts: list[dict[str, Any]] = []
    trace_text = ""
    if runtime_log is not None:
        trace_text = runtime_log.read_text(encoding="utf-8", errors="replace")
        for match in RUNTIME_VALUE.finditer(trace_text):
            try:
                value = float(match.group("value"))
            except ValueError:
                continue
            if math.isfinite(value):
                values.setdefault(match.group("node"), []).append(value)
        active: dict[str, Any] | None = None
        for line in trace_text.splitlines():
            begin = OBJECT_BEGIN.search(line)
            if begin:
                active = {"id": begin.group("id"), "debugPrint": []}
                continue
            if active is not None and line.strip() == "KRINEON_OBJECT_END":
                object_layouts.append(active)
                active = None
                continue
            if active is not None:
                compact = line.strip()
                if compact.startswith(("DebugPrint:", "- map:", "- properties:", "- elements:", "- in-object properties:", "- ")):
                    active["debugPrint"].append(compact[:4096])
    discrepancies = []
    for node, observed in sorted(values.items()):
        inferred = ranges.get(node)
        if inferred is None:
            continue
        lower = float(inferred["lower"])
        upper = float(inferred["upper"])
        outside = [value for value in observed if value < lower or value > upper]
        if outside:
            discrepancies.append({"node": node, "inferredRange": inferred, "runtimeValues": observed, "outside": outside})
    return {
        "schemaVersion": 1,
        "producer": "krineon-v8-ir-adapter",
        "artifacts": artifacts,
        "rangeFacts": list(ranges.values()),
        "runtimeValues": values,
        "objectLayouts": object_layouts,
        "rangeDiscrepancies": discrepancies,
        "deoptEvents": trace_text.count("[deoptimizing") + trace_text.count("deopt"),
        "gcEvents": len(re.findall(r"\b(?:Scavenge|Mark-sweep|Mark-Compact)\b", trace_text)),
        "nodeMapping": "explicit-runtime-marker-only",
        "promotionAuthorized": False,
    }


def prepare_v8(root: Path, spec: dict[str, Any], output: Path) -> dict[str, Any]:
    image = str(spec.get("image") or "")
    if not IMAGE_DIGEST.fullmatch(image):
        raise DebuggerIntrospectionError("image must be digest-pinned")
    workspace = campaign_relative(root, spec.get("workspace"), "workspace", file=False)
    d8 = campaign_relative(root, spec.get("d8"), "d8")
    script = campaign_relative(root, spec.get("script"), "script")
    flags = spec.get("flags", [])
    if not isinstance(flags, list) or not set(flags).issubset(V8_FLAGS):
        raise DebuggerIntrospectionError("V8 flags must be from the trace-only allowlist")
    target_hashes = {}
    for path in (d8, script):
        try:
            relative = path.relative_to(workspace).as_posix()
        except ValueError as exc:
            raise DebuggerIntrospectionError("d8 and script must be inside workspace") from exc
        target_hashes[relative] = sha256_file(path)
    d8_relative = d8.relative_to(workspace).as_posix()
    script_relative = script.relative_to(workspace).as_posix()
    output.mkdir(parents=True, exist_ok=True)
    controlled_flags = list(flags)
    if any(flag.startswith("--trace-turbo") for flag in flags):
        controlled_flags.append("--trace-turbo-path=/evidence")
    command = [f"/workspace/{d8_relative}", *controlled_flags, f"/workspace/{script_relative}"]
    recipe = {
        "schemaVersion": 1,
        "recipeId": "v8-ir-" + sha256_file(script)[:16],
        "taskId": str(spec.get("taskId") or "v8-ir-observation"),
        "workerId": str(spec.get("workerId") or "coordinator"),
        "sessionId": str(spec.get("sessionId") or "v8-ir-observation"),
        "workspace": workspace.relative_to(root).as_posix(),
        "command": command,
        "environment": {"KRINEON_V8_TRACE_DIR": "/evidence"},
        "sandbox": {"mode": "docker-offline", "image": image, "timeoutSeconds": int(spec.get("timeoutSeconds") or 600), "memoryMb": int(spec.get("memoryMb") or 4096), "cpus": float(spec.get("cpus") or 2), "pids": int(spec.get("pids") or 256)},
        "network": {"mode": "none"},
        "targetHashes": target_hashes,
        "assertions": {"exitCode": int(spec.get("exitCode", 0))},
        "alternateObserver": {"command": command, "environment": {"KRINEON_V8_TRACE_DIR": "/evidence"}, "assertions": {"exitCode": int(spec.get("exitCode", 0))}},
    }
    path = output / "v8-runtime-recipe.json"
    write_json(path, recipe)
    return {"recipe": path.relative_to(root).as_posix(), "flags": controlled_flags, "targetHashes": target_hashes}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("campaign", type=Path)
    prepare.add_argument("spec", type=Path)
    prepare.add_argument("output", type=Path)
    run = commands.add_parser("run")
    run.add_argument("campaign", type=Path)
    run.add_argument("recipe", type=Path)
    run.add_argument("signature", type=Path)
    parse = commands.add_parser("parse-v8")
    parse.add_argument("trace_dir", type=Path)
    parse.add_argument("output", type=Path)
    parse.add_argument("--runtime-log", type=Path)
    v8 = commands.add_parser("prepare-v8")
    v8.add_argument("campaign", type=Path)
    v8.add_argument("spec", type=Path)
    v8.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            result = prepare_debugger(args.campaign.resolve(), read_object(args.spec.resolve()), args.output.resolve())
        elif args.command == "run":
            result = run_debugger(args.campaign.resolve(), args.recipe.resolve(), args.signature.resolve())
        elif args.command == "parse-v8":
            result = parse_v8_traces(args.trace_dir.resolve(), args.runtime_log.resolve() if args.runtime_log else None)
            write_json(args.output.resolve(), result)
        elif args.command == "prepare-v8":
            result = prepare_v8(args.campaign.resolve(), read_object(args.spec.resolve()), args.output.resolve())
        else:  # pragma: no cover
            raise DebuggerIntrospectionError("unsupported command")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, json.JSONDecodeError, DebuggerIntrospectionError, ExperimentControlError, subprocess.TimeoutExpired) as exc:
        print(f"debugger-introspection: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
