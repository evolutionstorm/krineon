#!/usr/bin/env python3
"""Execute a baseline/control/positive recipe and retain recomputable evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import shlex
import signal
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from reality_evidence import (
    TRUSTED_SYSTEM_DEBUGGER_PREFIXES,
    _host_pinned_debugger_allowlist,
    evaluate_assertion,
    parse_debugger_observation,
    sha256_bytes,
    sha256_file,
    trusted_debugger_binary,
    validate_counterfactual_case_equivalence,
)


SAFE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,63}")


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def campaign_root(value: str) -> Path:
    root = Path(value).expanduser().resolve()
    campaign = root / "campaign.json"
    if not campaign.is_file():
        raise RuntimeError(f"not a Krineon campaign: {root}")
    record = json.loads(campaign.read_text(encoding="utf-8"))
    authorization = record.get("authorization") if isinstance(record, dict) else None
    if not isinstance(authorization, dict) or authorization.get("confirmed") is not True:
        raise RuntimeError("reality execution requires confirmed campaign authorization")
    return root


def safe_relative(root: Path, value: str) -> Path:
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError(f"path must be campaign-relative: {value}")
    path = (root / relative).resolve()
    path.relative_to(root)
    return path


def replace_tokens(value: str, challenge: str, case: str, repetition: int) -> str:
    return (
        value.replace("{challengeHex}", challenge)
        .replace("{case}", case)
        .replace("{repetition}", str(repetition))
    )


def artifact_manifest(root: Path, recipe: dict[str, Any]) -> list[dict[str, Any]]:
    values = recipe.get("targetArtifacts")
    if not isinstance(values, list) or not values:
        raise RuntimeError("recipe requires targetArtifacts")
    result: list[dict[str, Any]] = []
    for value in values:
        path = safe_relative(root, str(value))
        if not path.is_file():
            raise RuntimeError(f"target artifact is absent: {value}")
        result.append({
            "path": path.relative_to(root).as_posix(),
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
        })
    return result


def subject_binding(
    root: Path,
    recipe: dict[str, Any],
    target_paths: set[Path],
) -> tuple[Path, int]:
    value = recipe.get("subjectArtifact")
    subject = safe_relative(root, str(value or ""))
    if subject.resolve() not in target_paths:
        raise RuntimeError("subjectArtifact must name a declared target artifact")
    index = recipe.get("subjectArgvIndex")
    if not isinstance(index, int) or index < 0 or index > 32:
        raise RuntimeError("subjectArgvIndex must be an integer between 0 and 32")
    return subject.resolve(), index


def resolved_argument(root: Path, cwd: Path, value: str) -> Path | None:
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate.resolve()
    if "/" in value or "\\" in value:
        path = (cwd / candidate).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            return None
        return path
    return None


def controlled_pc_assertion(case: dict[str, Any]) -> bool:
    assertions = case.get("assertions")
    return isinstance(assertions, list) and any(
        isinstance(value, dict) and value.get("kind") == "controlled-pc"
        for value in assertions
    )


def debugger_output_assertion(case: dict[str, Any]) -> bool:
    assertions = case.get("assertions")
    return isinstance(assertions, list) and any(
        isinstance(value, dict)
        and str(value.get("kind") or "").startswith("debugger-output-")
        for value in assertions
    )


def debugger_observer(case: dict[str, Any]) -> bool:
    observer = case.get("observer")
    return isinstance(observer, dict) and observer.get("kind") == "debugger"


def debugger_commands(
    observer: dict[str, Any],
    *,
    kind: str,
    controlled_pc: bool,
    challenge: str,
    case_name: str,
    repetition: int,
) -> list[str]:
    """Return a bounded, observation-only debugger command sequence.

    Recipes are untrusted input.  In particular, debugger command languages
    contain assignment, process-control, scripting and formatted-output
    primitives that can manufacture the observation being verified.  Keep the
    accepted language deliberately small and reject challenge interpolation.
    """

    configured = observer.get("commands")
    if configured is None:
        if kind == "gdb":
            commands = ["set pagination off", "run", "info inferiors"]
            if controlled_pc:
                commands.append("info registers")
        else:
            commands = ["run", "process status"]
            if controlled_pc:
                commands.append("register read pc rip eip")
    else:
        if (
            not isinstance(configured, list)
            or not configured
            or len(configured) > 64
            or not all(
                isinstance(value, str)
                and value.strip()
                and len(value) <= 4096
                and not any(character in value for character in "\x00\r\n")
                for value in configured
            )
        ):
            raise RuntimeError(
                "observer.commands must contain 1..64 bounded single-line commands"
            )
        commands = list(configured)
    if any("{challengeHex}" in command for command in commands):
        raise RuntimeError("debugger commands may not interpolate the challenge")

    common_exact = {
        "run",
        "continue",
        "info inferiors",
        "info registers",
        "process status",
        "register read pc rip eip",
        "set pagination off",
    }
    safe_patterns = (
        re.compile(r"^(?:break|b) [A-Za-z_][A-Za-z0-9_:.@+-]{0,255}$"),
        re.compile(r"^frame function [A-Za-z_][A-Za-z0-9_:.@+-]{0,255}$"),
        re.compile(r"^x/(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-6])(?:b|h|w|g)?[xducs] (?:\$?[A-Za-z_][A-Za-z0-9_:.@+-]{0,255}|0x[0-9A-Fa-f]+)$"),
        re.compile(r"^memory read(?: --size (?:1|2|4|8))?(?: --count (?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-6]))? (?:\$?[A-Za-z_][A-Za-z0-9_:.@+-]{0,255}|0x[0-9A-Fa-f]+)$"),
    )
    for command in commands:
        stripped = command.strip()
        if stripped in common_exact or any(pattern.fullmatch(stripped) for pattern in safe_patterns):
            continue
        raise RuntimeError(
            "debugger observer command is not in the non-mutating allowlist: "
            + stripped
        )
    if sum(command.strip() == "run" for command in commands) != 1:
        raise RuntimeError(
            "debugger observer commands must contain exactly one literal run command"
        )
    return commands


def execute_with_debugger(
    *,
    root: Path,
    case: dict[str, Any],
    command: list[str],
    cwd: Path,
    environment: dict[str, str],
    timeout: float,
    stdin: bytes,
    run_dir: Path,
    challenge: str,
) -> tuple[
    int | None,
    int,
    int,
    bool,
    bytes,
    bytes,
    bytes,
    dict[str, Any] | None,
    dict[str, Any],
]:
    """Run a case under a hash-bound GDB or LLDB observer."""

    observer = case.get("observer")
    if not isinstance(observer, dict) or observer.get("kind") != "debugger":
        raise RuntimeError("debugger assertions require observer.kind=debugger")
    kind = str(observer.get("tool") or "")
    if observer.get("path") is not None:
        raise RuntimeError(
            "untrusted recipe may not specify observer.path; debugger discovery is host-controlled"
        )
    pinned = _host_pinned_debugger_allowlist(root).get(kind)
    debugger: Path | None = None
    if pinned is not None:
        debugger = Path(pinned["path"])
    else:
        for prefix in TRUSTED_SYSTEM_DEBUGGER_PREFIXES:
            candidate = prefix / kind
            if candidate.is_file():
                debugger = candidate.resolve()
                break
        if debugger is None:
            located = shutil.which(kind)
            if located is not None:
                debugger = Path(located).resolve()
    if debugger is None:
        raise RuntimeError(f"required installed debugger is unavailable: {kind}")
    trusted, reason = trusted_debugger_binary(root, debugger, kind)
    if not trusted:
        raise RuntimeError(f"untrusted debugger observer {debugger}: {reason}")
    version = subprocess.run(
        [str(debugger), "--version"],
        check=False,
        capture_output=True,
        timeout=10,
    )
    version_bytes = version.stdout + version.stderr
    if version.returncode != 0:
        raise RuntimeError("system debugger version probe failed")
    commands = debugger_commands(
        observer,
        kind=kind,
        controlled_pc=controlled_pc_assertion(case),
        challenge=challenge,
        case_name=environment["KRINEON_CASE"],
        repetition=int(environment["KRINEON_REPETITION"]),
    )
    requested_commands = list(commands)
    run_dir.mkdir(parents=True, exist_ok=True)
    inferior_stdin_path = run_dir / "inferior.stdin"
    inferior_stdout_path = run_dir / "inferior.stdout"
    inferior_stderr_path = run_dir / "inferior.stderr"
    inferior_stdin_path.write_bytes(stdin)
    stdin_argument = shlex.quote(str(inferior_stdin_path))
    stdout_argument = shlex.quote(str(inferior_stdout_path))
    stderr_argument = shlex.quote(str(inferior_stderr_path))
    if kind == "gdb":
        inferior_arguments = shlex.join(command[1:])
        launch_prefix = "run" + (
            f" {inferior_arguments}" if inferior_arguments else ""
        )
        commands = [
            (
                f"{launch_prefix} < {stdin_argument} > {stdout_argument} "
                f"2> {stderr_argument}"
                if value.strip() == "run"
                else value
            )
            for value in commands
        ]
        observer_command = [
            str(debugger),
            "-q",
            "-nx",
            "-batch",
            "--se=" + command[0],
        ]
        for value in commands:
            observer_command.extend(["-ex", value])
    else:
        commands = [
            (
                "process launch "
                f"-i {stdin_argument} -o {stdout_argument} -e {stderr_argument}"
                if value.strip() == "run"
                else value
            )
            for value in commands
        ]
        observer_command = [
            str(debugger),
            "--batch",
        ]
        for value in commands:
            observer_command.extend(["-o", value])
        observer_command.extend(["--", *command])
    process = subprocess.Popen(
        observer_command,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )
    timed_out = False
    try:
        debugger_stdout, debugger_stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        debugger_stdout, debugger_stderr = process.communicate()
    raw = debugger_stdout + b"\n--- STDERR ---\n" + debugger_stderr
    try:
        target_stdout = inferior_stdout_path.read_bytes()
    except OSError:
        target_stdout = b""
    try:
        target_stderr = inferior_stderr_path.read_bytes()
    except OSError:
        target_stderr = b""
    for temporary_path in (
        inferior_stdin_path,
        inferior_stdout_path,
        inferior_stderr_path,
    ):
        try:
            temporary_path.unlink()
        except OSError:
            pass
    observation = parse_debugger_observation(raw, kind)
    target_pid = int(observation.get("targetPid")) if observation else -1
    target_return_code = (
        int(observation["targetReturnCode"])
        if observation and "targetReturnCode" in observation
        else None
    )
    retained = {
        "source": "trusted-debugger",
        "kind": kind,
        "path": str(debugger),
        "sha256": sha256_file(debugger),
        "versionSha256": sha256_bytes(version_bytes),
        "observerPid": process.pid,
        "debuggerReturnCode": process.returncode,
        "command": observer_command,
        "configuredCommands": requested_commands,
        "executedCommands": commands,
        "ownerUid": debugger.stat().st_uid if os.name == "posix" else None,
        "trustReason": reason,
        "rawBytes": raw,
    }
    return (
        target_return_code,
        target_pid,
        process.pid,
        timed_out,
        target_stdout,
        target_stderr,
        raw,
        observation,
        retained,
    )


def execute_case(
    *,
    root: Path,
    output_dir: Path,
    case: dict[str, Any],
    challenge: str,
    repetition: int,
    timeout: float,
    target_paths: set[Path],
    subject_path: Path,
    subject_argv_index: int,
) -> dict[str, Any]:
    name = str(case["name"])
    command_value = case.get("command")
    if not isinstance(command_value, list) or not command_value or not all(
        isinstance(item, str) and item for item in command_value
    ):
        raise RuntimeError(f"case {name} requires an explicit command argv")
    command = [replace_tokens(item, challenge, name, repetition) for item in command_value]
    executable = Path(command[0])
    if executable.is_absolute():
        resolved_executable = executable.resolve()
    elif "/" in command[0]:
        resolved_executable = safe_relative(root, command[0])
    else:
        located = shutil.which(command[0])
        if located is None:
            raise RuntimeError(f"case {name} executable is unavailable: {command[0]}")
        resolved_executable = Path(located).resolve()
    command[0] = str(resolved_executable)
    cwd = safe_relative(root, str(case.get("cwd") or "."))
    if not cwd.is_dir():
        raise RuntimeError(f"case {name} working directory is absent")
    if subject_argv_index >= len(command):
        raise RuntimeError(
            f"case {name} command has no subject argument at index {subject_argv_index}"
        )
    invoked_subject = resolved_argument(
        root, cwd, command[subject_argv_index]
    )
    if invoked_subject != subject_path:
        raise RuntimeError(
            f"case {name} command does not invoke subjectArtifact at argv index "
            f"{subject_argv_index}"
        )
    if subject_argv_index == 0:
        if resolved_executable != subject_path:
            raise RuntimeError(
                f"case {name} must execute subjectArtifact directly at argv[0]"
            )
    elif subject_argv_index == 1:
        suffix = subject_path.suffix.lower()
        launcher = resolved_executable.name.lower()
        allowed_launcher = (
            (suffix == ".py" and launcher.startswith("python"))
            or (suffix in {".js", ".mjs", ".cjs"} and launcher in {"node", "nodejs"})
            or (suffix in {".sh", ".bash"} and launcher in {"sh", "bash", "dash"})
        )
        if not allowed_launcher:
            raise RuntimeError(
                f"case {name} uses an unsupported interpreter wrapper for subjectArtifact"
            )
    else:
        raise RuntimeError(
            f"case {name} may place subjectArtifact only at argv[0] or argv[1]"
        )
    has_controlled_pc = controlled_pc_assertion(case)
    has_debugger_assertion = debugger_output_assertion(case)
    has_debugger_observer = debugger_observer(case)
    if has_debugger_observer and any("{challengeHex}" in item for item in command_value):
        raise RuntimeError(
            f"case {name} debugger-observed command may not interpolate {{challengeHex}} in argv; "
            "deliver challenge payloads via stdinTemplate"
        )
    stdin_template = str(case.get("stdinTemplate") or "")
    stdin = replace_tokens(stdin_template, challenge, name, repetition).encode()
    run_dir = output_dir / name / f"{repetition:04d}"
    run_dir.mkdir(parents=True, exist_ok=True)
    asan_private_dir = run_dir / ".asan-private"
    asan_private_dir.mkdir(parents=True, exist_ok=True)
    try:
        asan_private_dir.chmod(0o700)
    except OSError:
        pass
    asan_log_prefix = asan_private_dir / "asan.log"
    environment = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LANG": "C",
        "LC_ALL": "C",
        "ASAN_OPTIONS": (
            f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={asan_log_prefix}"
        ),
        "KRINEON_CASE": name,
        "KRINEON_REPETITION": str(repetition),
    }
    started = time.time_ns()
    observer_record: dict[str, Any] | None = None
    trusted_observer: dict[str, Any] | None = None
    if (has_controlled_pc or has_debugger_assertion) and not has_debugger_observer:
        raise RuntimeError(
            f"case {name} debugger assertions require observer.kind=debugger"
        )
    if has_debugger_observer:
        (
            return_code,
            target_pid,
            observer_pid,
            timed_out,
            stdout,
            stderr,
            observer_raw,
            trusted_observer,
            observer_record,
        ) = execute_with_debugger(
            root=root,
            case=case,
            command=command,
            cwd=cwd,
            environment=environment,
            timeout=timeout,
            stdin=stdin,
            run_dir=run_dir,
            challenge=challenge,
        )
    else:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout, stderr = process.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                process.kill()
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
        return_code = process.returncode
        target_pid = process.pid
        observer_pid = process.pid
    finished = time.time_ns()
    asan_log = b""
    if target_pid > 0:
        exact_asan_file = asan_private_dir / f"asan.log.{target_pid}"
        if exact_asan_file.is_file() and not exact_asan_file.is_symlink():
            asan_log = exact_asan_file.read_bytes()
    shutil.rmtree(asan_private_dir, ignore_errors=True)
    stdout_path = run_dir / "stdout.bin"
    stderr_path = run_dir / "stderr.bin"
    stdout_path.write_bytes(stdout)
    stderr_path.write_bytes(stderr)
    raw_block: dict[str, Any] = {
        "stdoutPath": stdout_path.relative_to(root).as_posix(),
        "stdoutSha256": sha256_bytes(stdout),
        "stderrPath": stderr_path.relative_to(root).as_posix(),
        "stderrSha256": sha256_bytes(stderr),
    }
    if asan_log:
        asan_path = run_dir / "asan.bin"
        asan_path.write_bytes(asan_log)
        raw_block["asanLogPath"] = asan_path.relative_to(root).as_posix()
        raw_block["asanLogSha256"] = sha256_bytes(asan_log)
    retained_observer: dict[str, Any] | None = None
    if observer_record is not None:
        observer_path = run_dir / "debugger.bin"
        observer_path.write_bytes(observer_raw)
        retained_observer = {
            key: value for key, value in observer_record.items() if key != "rawBytes"
        }
        retained_observer.update(
            {
                "rawPath": observer_path.relative_to(root).as_posix(),
                "rawSha256": sha256_bytes(observer_raw),
            }
        )
    retained_assertions: list[dict[str, Any]] = []
    assertions = case.get("assertions")
    if not isinstance(assertions, list) or not assertions:
        raise RuntimeError(f"case {name} requires assertions")
    for assertion in assertions:
        if not isinstance(assertion, dict) or not assertion.get("id"):
            raise RuntimeError(f"case {name} contains an invalid assertion")
        matched, observed = evaluate_assertion(
            assertion,
            return_code=return_code,
            process_id=target_pid,
            challenge_hex=challenge,
            stdout=stdout,
            stderr=stderr,
            trusted_observer=trusted_observer,
            asan_log=asan_log,
        )
        retained_assertions.append({
            "id": str(assertion["id"]),
            "kind": str(assertion.get("kind") or ""),
            "matched": matched,
            "observed": observed,
        })
    return {
        "pid": target_pid,
        "observerPid": observer_pid,
        "freshProcess": True,
        "startedNs": started,
        "finishedNs": finished,
        "command": command,
        "executionBinding": {
            "subjectArtifact": subject_path.relative_to(root).as_posix(),
            "subjectArgvIndex": subject_argv_index,
            "launcher": str(resolved_executable),
            "launcherSha256": sha256_file(resolved_executable),
        },
        "cwd": cwd.relative_to(root).as_posix(),
        "challengeHex": challenge,
        "stdinSha256": sha256_bytes(stdin),
        "returnCode": return_code,
        "timedOut": timed_out,
        "raw": raw_block,
        "observer": retained_observer,
        "assertions": retained_assertions,
        "passed": not timed_out and all(item["matched"] for item in retained_assertions),
    }


def run(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    if not SAFE_NAME.fullmatch(args.finding_id):
        raise RuntimeError("finding ID is invalid")
    if not SAFE_NAME.fullmatch(args.worker_id):
        raise RuntimeError("worker ID is invalid")
    recipe_path = safe_relative(root, args.recipe)
    recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
    if not isinstance(recipe, dict) or recipe.get("schemaVersion") != 1:
        raise RuntimeError("recipe must be a schemaVersion 1 JSON object")
    if recipe.get("findingId") != args.finding_id:
        raise RuntimeError("recipe findingId does not match")
    cases = recipe.get("cases")
    if not isinstance(cases, list) or {str(item.get("name")) for item in cases if isinstance(item, dict)} != {
        "baseline", "negative", "positive"
    }:
        raise RuntimeError("recipe requires exactly baseline, negative, and positive cases")
    equiv_errors = validate_counterfactual_case_equivalence(root, recipe)
    if equiv_errors:
        raise RuntimeError(
            "recipe failed counterfactual invocation equivalence: " + ", ".join(equiv_errors)
        )
    artifacts = artifact_manifest(root, recipe)
    target_paths = {
        safe_relative(root, str(artifact["path"])).resolve() for artifact in artifacts
    }
    subject_path, subject_argv_index = subject_binding(root, recipe, target_paths)
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:10]
    output_dir = root / "evidence" / "machine-runs" / args.finding_id / run_id
    has_controlled_pc = any(controlled_pc_assertion(case) for case in cases)
    if has_controlled_pc and args.challenge_bytes != 8:
        raise RuntimeError("controlled-pc requires --challenge-bytes 8")
    challenges = [
        ("0000" + secrets.token_hex(6))
        if has_controlled_pc
        else secrets.token_hex(args.challenge_bytes)
        for _ in range(args.repetitions)
    ]
    retained_cases: dict[str, list[dict[str, Any]]] = {}
    for case in cases:
        name = str(case["name"])
        case_repetitions = int(case.get("repetitions", args.repetitions))
        if case_repetitions != args.repetitions:
            raise RuntimeError("all cases must use the same repetition count")
        retained_cases[name] = [
            execute_case(
                root=root,
                output_dir=output_dir,
                case=case,
                challenge=challenges[index],
                repetition=index,
                timeout=args.timeout,
                target_paths=target_paths,
                subject_path=subject_path,
                subject_argv_index=subject_argv_index,
            )
            for index in range(args.repetitions)
        ]
    pids = [item["pid"] for runs in retained_cases.values() for item in runs]
    passed = len(pids) == len(set(pids)) and all(
        item["passed"] for runs in retained_cases.values() for item in runs
    )
    attestation = {
        "schemaVersion": 1,
        "producer": "krineon-reality-runner",
        "runId": run_id,
        "findingId": args.finding_id,
        "workerId": args.worker_id,
        "role": args.role,
        "createdAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "status": "passed" if passed else "failed",
        "recipe": {
            "path": recipe_path.relative_to(root).as_posix(),
            "sha256": sha256_file(recipe_path),
        },
        "targetArtifacts": artifacts,
        "subjectArtifact": {
            "path": subject_path.relative_to(root).as_posix(),
            "sha256": sha256_file(subject_path),
            "argvIndex": subject_argv_index,
        },
        "challengeSha256s": [sha256_bytes(bytes.fromhex(value)) for value in challenges],
        "cases": retained_cases,
    }
    attestation_path = output_dir / "attestation.json"
    write_json(attestation_path, attestation)
    print(json.dumps({
        "passed": passed,
        "runId": run_id,
        "attestation": attestation_path.relative_to(root).as_posix(),
        "sha256": sha256_file(attestation_path),
    }, indent=2))
    return 0 if passed else 1


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("campaign_dir")
    value.add_argument("finding_id")
    value.add_argument("--recipe", required=True)
    value.add_argument("--worker-id", required=True)
    value.add_argument(
        "--role", choices=("originator", "reviewer", "coordinator"), required=True
    )
    value.add_argument("--repetitions", type=int, default=1)
    value.add_argument("--challenge-bytes", type=int, default=16)
    value.add_argument("--timeout", type=float, default=10.0)
    return value


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.repetitions < 1 or args.repetitions > 100:
        raise SystemExit("--repetitions must be between 1 and 100")
    if args.challenge_bytes < 8 or args.challenge_bytes > 64:
        raise SystemExit("--challenge-bytes must be between 8 and 64")
    try:
        return run(args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
