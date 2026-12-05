#!/usr/bin/env python3
"""Synthesize evidence-bound fuzz harnesses from reviewed target adapters.

The synthesizer deliberately does not guess C/C++ ABIs.  Static-analysis leads
select a harness family and source location; a small reviewed adapter supplies
the target headers and calls.  The result is deterministic, source-hashed, and
can only be compiled through Krineon's offline runtime plane.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


class HarnessSynthesisError(RuntimeError):
    pass


KINDS = {
    "libfuzzer",
    "libfuzzer-custom-mutator",
    "state-sequence",
    "fuzztest-protobuf",
    "fuzzilli-template",
}
IMAGE_DIGEST = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_:<>]*$")


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise HarnessSynthesisError(f"expected a JSON object: {path}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_relative(root: Path, value: Any, field: str) -> Path:
    relative = Path(str(value or ""))
    if not str(relative) or relative.is_absolute() or ".." in relative.parts:
        raise HarnessSynthesisError(f"{field} must be a source-root-relative path")
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise HarnessSynthesisError(f"{field} escapes the source root") from exc
    if not path.is_file():
        raise HarnessSynthesisError(f"{field} does not exist: {relative}")
    return path


def string_list(value: Any, field: str, *, maximum: int = 64) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise HarnessSynthesisError(f"{field} must be an array of at most {maximum} strings")
    if not all(isinstance(item, str) and "\x00" not in item for item in value):
        raise HarnessSynthesisError(f"{field} contains a non-string or NUL")
    return value


def include_lines(headers: list[str]) -> str:
    rendered = ["#include <cstddef>", "#include <cstdint>", "#include <cstdlib>"]
    for header in headers:
        if header.startswith("<") and header.endswith(">"):
            inner = header[1:-1]
            if not re.fullmatch(r"[A-Za-z0-9_./+-]+", inner):
                raise HarnessSynthesisError(f"unsafe header name: {header}")
            rendered.append(f"#include <{inner}>")
        else:
            if not re.fullmatch(r"[A-Za-z0-9_./+-]+", header):
                raise HarnessSynthesisError(f"unsafe header name: {header}")
            rendered.append(f'#include "{header}"')
    return "\n".join(rendered)


def libfuzzer_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    setup = string_list(adapter.get("setup", []), "adapter.setup")
    teardown = string_list(adapter.get("teardown", []), "adapter.teardown")
    call = str(adapter.get("call") or "").strip()
    if not call or len(call) > 8192:
        raise HarnessSynthesisError("adapter.call is required and bounded to 8192 characters")
    if "{data}" not in call and "{size}" not in call:
        raise HarnessSynthesisError("adapter.call must reference {data} or {size}")
    call = call.replace("{data}", "data").replace("{size}", "size")
    body = [*(f"  {line}" for line in setup), f"  {call}", *(f"  {line}" for line in teardown)]
    return (
        include_lines(headers)
        + "\n\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n"
        + "\n".join(body)
        + "\n  return 0;\n}\n"
    )


def libfuzzer_custom_mutator_source(adapter: dict[str, Any]) -> str:
    source = libfuzzer_source(adapter)
    tokens = adapter.get("dictionaryTokensHex")
    if not isinstance(tokens, list) or not 1 <= len(tokens) <= 256:
        raise HarnessSynthesisError("adapter.dictionaryTokensHex must contain 1..256 hex tokens")
    arrays = []
    entries = []
    for index, raw in enumerate(tokens):
        value = str(raw)
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,128}", value):
            raise HarnessSynthesisError(f"dictionary token {index} must be 1..128 bytes of hex")
        octets = ", ".join(f"0x{value[offset:offset + 2]}" for offset in range(0, len(value), 2))
        arrays.append(f"static const uint8_t kToken{index}[] = {{{octets}}};")
        entries.append(f"  {{kToken{index}, sizeof(kToken{index})}},")
    mutator = """

extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);
struct KrineonToken { const uint8_t* data; size_t size; };
%s
static const KrineonToken kKrineonTokens[] = {
%s
};

extern "C" size_t LLVMFuzzerCustomMutator(
    uint8_t* data, size_t size, size_t max_size, unsigned int seed) {
  size = LLVMFuzzerMutate(data, size, max_size);
  const KrineonToken& token = kKrineonTokens[seed %% (sizeof(kKrineonTokens) / sizeof(kKrineonTokens[0]))];
  if (token.size > max_size) return size;
  const size_t limit = size + token.size <= max_size ? size : max_size - token.size;
  const size_t offset = limit == 0 ? 0 : seed %% (limit + 1);
  if (offset + token.size > size) size = offset + token.size;
  for (size_t i = 0; i < token.size; ++i) data[offset + i] = token.data[i];
  return size;
}
""" % ("\n".join(arrays), "\n".join(entries))
    return source + mutator


def state_sequence_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    setup = string_list(adapter.get("setup", []), "adapter.setup")
    teardown = string_list(adapter.get("teardown", []), "adapter.teardown")
    transitions = adapter.get("transitions")
    if not isinstance(transitions, list) or not 1 <= len(transitions) <= 255:
        raise HarnessSynthesisError("adapter.transitions must contain 1..255 reviewed transitions")
    cases: list[str] = []
    names: list[str] = []
    for index, transition in enumerate(transitions):
        if not isinstance(transition, dict):
            raise HarnessSynthesisError("each transition must be an object")
        name = str(transition.get("name") or f"transition-{index}")
        code = str(transition.get("code") or "").strip()
        if not code or len(code) > 4096:
            raise HarnessSynthesisError(f"transition {name!r} needs bounded reviewed code")
        names.append(name)
        cases.append(f"      case {index}: {{ {code} break; }}")
    maximum = int(adapter.get("maxSteps") or 64)
    if not 1 <= maximum <= 4096:
        raise HarnessSynthesisError("adapter.maxSteps must be between 1 and 4096")
    source = include_lines(headers) + "\n\n"
    source += "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n"
    source += "\n".join(f"  {line}" for line in setup) + ("\n" if setup else "")
    source += f"  const size_t steps = size < {maximum} ? size : {maximum};\n"
    source += "  for (size_t i = 0; i < steps; ++i) {\n"
    source += f"    switch (data[i] % {len(cases)}) {{\n" + "\n".join(cases)
    source += "\n    }\n  }\n"
    source += "\n".join(f"  {line}" for line in teardown) + ("\n" if teardown else "")
    source += "  return 0;\n}\n"
    return source


def fuzztest_source(adapter: dict[str, Any]) -> str:
    headers = string_list(adapter.get("headers", []), "adapter.headers")
    message_type = str(adapter.get("messageType") or "")
    function = str(adapter.get("function") or "")
    if not IDENTIFIER.fullmatch(message_type) or not IDENTIFIER.fullmatch(function):
        raise HarnessSynthesisError("adapter.messageType and adapter.function must be identifiers")
    target = str(adapter.get("targetName") or "SequenceStateMachine")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", target):
        raise HarnessSynthesisError("adapter.targetName must be a C++ identifier")
    return (
        include_lines([*headers, "fuzztest/fuzztest.h"])
        + f"\n\nvoid {target}(const {message_type}& sequence) {{\n  {function}(sequence);\n}}\n\n"
        + f"FUZZ_TEST(KrineonStateSequence, {target});\n"
    )


def fuzzilli_template(adapter: dict[str, Any]) -> str:
    name = str(adapter.get("name") or "KrineonStateSequence")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise HarnessSynthesisError("adapter.name must be a Swift identifier")
    operations = string_list(adapter.get("operations", []), "adapter.operations", maximum=128)
    if not operations:
        raise HarnessSynthesisError("adapter.operations must not be empty")
    weights = adapter.get("weights", {})
    if not isinstance(weights, dict):
        raise HarnessSynthesisError("adapter.weights must be an object")
    statements = []
    for operation in operations:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", operation):
            raise HarnessSynthesisError(f"invalid operation name: {operation}")
        weight = int(weights.get(operation, 1))
        if not 1 <= weight <= 1000:
            raise HarnessSynthesisError(f"invalid operation weight for {operation}")
        statements.append(f'    ("{operation}", {weight}),')
    return (
        "// Generated registration fragment; bind operation names in the reviewed profile.\n"
        f"let {name} = ProgramTemplate(\n"
        f'  name: "{name}",\n'
        "  operations: [\n"
        + "\n".join(statements)
        + "\n  ]\n)\n"
    )


def synthesize(candidate: dict[str, Any], spec: dict[str, Any], source_root: Path) -> tuple[str, dict[str, Any]]:
    if candidate.get("schemaVersion") != 1 or spec.get("schemaVersion") != 1:
        raise HarnessSynthesisError("candidate and spec schemaVersion must be 1")
    source = candidate.get("source")
    if not isinstance(source, dict):
        raise HarnessSynthesisError("candidate.source is required")
    source_path = safe_relative(source_root, source.get("path"), "candidate.source.path")
    expected = str(source.get("sha256") or "")
    observed = sha256_file(source_path)
    if expected and expected != observed:
        raise HarnessSynthesisError("candidate source hash changed")
    kind = str(spec.get("kind") or "")
    if kind not in KINDS:
        raise HarnessSynthesisError(f"spec.kind must be one of {', '.join(sorted(KINDS))}")
    adapter = spec.get("adapter")
    if not isinstance(adapter, dict):
        raise HarnessSynthesisError("spec.adapter must be an object")
    renderers = {
        "libfuzzer": libfuzzer_source,
        "libfuzzer-custom-mutator": libfuzzer_custom_mutator_source,
        "state-sequence": state_sequence_source,
        "fuzztest-protobuf": fuzztest_source,
        "fuzzilli-template": fuzzilli_template,
    }
    rendered = renderers[kind](adapter)
    manifest = {
        "schemaVersion": 1,
        "producer": "krineon-harness-synthesizer",
        "candidateId": str(candidate.get("id") or "unidentified-candidate"),
        "kind": kind,
        "source": {
            "path": source_path.relative_to(source_root).as_posix(),
            "sha256": observed,
            "line": int(source.get("line") or 0),
        },
        "adapterSha256": sha256_text(json.dumps(adapter, sort_keys=True, separators=(",", ":"))),
        "harnessSha256": sha256_text(rendered),
        "abiInferred": False,
        "reviewRequired": True,
        "compileVerification": "separate-runtime-record-required",
    }
    return rendered, manifest


def compile_recipe(
    campaign: Path,
    output_dir: Path,
    spec: dict[str, Any],
    manifest: dict[str, Any],
    harness_name: str,
    source_root: Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    build = spec.get("build")
    if not isinstance(build, dict):
        raise HarnessSynthesisError("spec.build is required to prepare a compile recipe")
    image = str(build.get("image") or "")
    if not IMAGE_DIGEST.fullmatch(image):
        raise HarnessSynthesisError("spec.build.image must be digest-pinned")
    command = string_list(build.get("command"), "spec.build.command")
    if not command or not any("{harness}" in item for item in command):
        raise HarnessSynthesisError("spec.build.command must reference {harness}")
    campaign_resolved = campaign.resolve()
    output_resolved = output_dir.resolve()
    try:
        output_resolved.relative_to(campaign_resolved)
    except ValueError as exc:
        raise HarnessSynthesisError("output directory must be inside the campaign") from exc
    explicit_workspace = build.get("workspace")
    workspace_path = output_resolved
    if explicit_workspace:
        candidate_ws = (campaign_resolved / str(explicit_workspace)).resolve()
        try:
            candidate_ws.relative_to(campaign_resolved)
        except ValueError as exc:
            raise HarnessSynthesisError("spec.build.workspace must stay inside the campaign") from exc
        workspace_path = candidate_ws
    elif source_root is not None:
        source_resolved = source_root.resolve()
        try:
            source_resolved.relative_to(campaign_resolved)
            output_resolved.relative_to(source_resolved)
            workspace_path = source_resolved
        except ValueError:
            workspace_path = output_resolved
    workspace = workspace_path.relative_to(campaign_resolved).as_posix()
    harness_rel = (output_resolved / harness_name).relative_to(workspace_path).as_posix()
    manifest_rel = (output_resolved / "manifest.json").relative_to(workspace_path).as_posix()
    command = [item.replace("{harness}", f"/workspace/{harness_rel}") for item in command]
    recipe = {
        "schemaVersion": 1,
        "tier": "explore",
        "recipeId": "compile-" + manifest["harnessSha256"][:20],
        "taskId": str(build.get("taskId") or "harness-synthesis"),
        "workerId": str(build.get("workerId") or "coordinator"),
        "sessionId": str(build.get("sessionId") or "harness-synthesis"),
        "workspace": workspace,
        "command": command,
        "environment": build.get("environment", {}),
        "sandbox": {
            "mode": "docker-offline",
            "image": image,
            "timeoutSeconds": int(build.get("timeoutSeconds") or 600),
            "memoryMb": int(build.get("memoryMb") or 2048),
            "cpus": float(build.get("cpus") or 2),
            "pids": int(build.get("pids") or 256),
        },
        "network": {"mode": "none"},
        "targetHashes": {
            harness_rel: manifest["harnessSha256"],
            manifest_rel: sha256_file(output_dir / "manifest.json"),
        },
        "assertions": {"exitCode": 0},
        "alternateObserver": None,
    }
    path = output_dir / "compile-recipe.json"
    path.write_text(json.dumps(recipe, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path, recipe


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("spec", type=Path)
    parser.add_argument("source_root", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--campaign", type=Path)
    parser.add_argument("--prepare-compile", action="store_true")
    parser.add_argument("--run-compile", action="store_true")
    args = parser.parse_args(argv)
    try:
        candidate = read_object(args.candidate.resolve())
        spec = read_object(args.spec.resolve())
        output = args.output_dir.resolve()
        output.mkdir(parents=True, exist_ok=True)
        rendered, manifest = synthesize(candidate, spec, args.source_root.resolve())
        extension = ".swift" if spec.get("kind") == "fuzzilli-template" else ".cc"
        harness_name = "harness" + extension
        (output / harness_name).write_text(rendered, encoding="utf-8")
        (output / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        recipe_path = None
        if args.prepare_compile or args.run_compile:
            if args.campaign is None:
                raise HarnessSynthesisError("compile preparation requires --campaign")
            recipe_path, compiled_recipe = compile_recipe(
                args.campaign.resolve(),
                output,
                spec,
                manifest,
                harness_name,
                source_root=args.source_root.resolve(),
            )
        runtime_result = None
        compile_verified = False
        if args.run_compile:
            assert args.campaign is not None and recipe_path is not None
            runtime = Path(__file__).with_name("runtime_plane.py")
            subprocess.run(
                [
                    sys.executable,
                    str(runtime),
                    "session-create",
                    str(args.campaign.resolve()),
                    "--session",
                    str(compiled_recipe["sessionId"]),
                    "--task",
                    str(compiled_recipe["taskId"]),
                    "--worker",
                    str(compiled_recipe["workerId"]),
                    "--agent",
                    f"harness-synthesizer:{compiled_recipe['workerId']}",
                    "--provider",
                    "local",
                    "--model",
                    "harness-synthesizer",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            relative = recipe_path.relative_to(args.campaign.resolve())
            completed = subprocess.run(
                [sys.executable, str(runtime), "run", str(args.campaign.resolve()), str(relative)],
                check=False,
                capture_output=True,
                text=True,
                timeout=7500,
            )
            runtime_result = json.loads(completed.stdout) if completed.stdout.strip() else {
                "returnCode": completed.returncode,
                "stderr": completed.stderr[-2000:],
            }
            compile_verified = bool(
                completed.returncode == 0 and runtime_result.get("state") == "passed"
            )
            compile_record = {
                "schemaVersion": 1,
                "producer": "krineon-harness-synthesizer",
                "manifestSha256": sha256_file(output / "manifest.json"),
                "recipeSha256": sha256_file(recipe_path),
                "compileVerified": compile_verified,
                "runtime": runtime_result,
            }
            (output / "compile-result.json").write_text(
                json.dumps(compile_record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        print(json.dumps({"output": str(output), "manifest": manifest, "compileVerified": compile_verified if args.run_compile else None}, indent=2))
        return 0 if not args.run_compile or compile_verified else 1
    except (OSError, ValueError, json.JSONDecodeError, HarnessSynthesisError, subprocess.TimeoutExpired) as exc:
        print(f"harness-synthesizer: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
