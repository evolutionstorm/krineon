#!/usr/bin/env python3
"""Operate pinned AFL++, libFuzzer, and Fuzzilli campaigns with durable evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterable

try:
    from .runtime_feedback import decide as decide_runtime_feedback
    from .runtime_feedback import llvm_cov_branch_barriers
    from .runtime_feedback import schedule as schedule_runtime_feedback
except ImportError:
    from runtime_feedback import decide as decide_runtime_feedback
    from runtime_feedback import llvm_cov_branch_barriers
    from runtime_feedback import schedule as schedule_runtime_feedback


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DYNAMIC_HARNESS = PROJECT_ROOT / "scripts" / "dynamic_harness.py"
RESEARCH_HARNESS = PROJECT_ROOT / "scripts" / "research_harness.py"
FRAMEWORK_GENERATOR = PROJECT_ROOT / "scripts" / "structured_input_generator.py"
ENGINES = ("aflpp", "libfuzzer", "fuzzilli", "cargo-fuzz", "go-fuzz", "atheris", "jazzer")
INSTRUMENTATION_KINDS = (
    "afl-clang-fast",
    "aflpp-qemu",
    "aflpp-frida",
    "libfuzzer-clang",
    "sanitizer-coverage",
    "fuzzilli-reprl",
    "cargo-fuzz-libfuzzer",
    "go-fuzz-native",
    "atheris-python",
    "jazzer-jvm",
)
ENGINE_INSTRUMENTATION = {
    "aflpp": {"afl-clang-fast", "sanitizer-coverage", "aflpp-qemu", "aflpp-frida"},
    "libfuzzer": {"libfuzzer-clang", "sanitizer-coverage"},
    "fuzzilli": {"fuzzilli-reprl"},
    "cargo-fuzz": {"cargo-fuzz-libfuzzer", "libfuzzer-clang"},
    "go-fuzz": {"go-fuzz-native"},
    "atheris": {"atheris-python"},
    "jazzer": {"jazzer-jvm"},
}
SELF_EXECUTING_ENGINES = {"libfuzzer", "cargo-fuzz"}
SAFE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")


class FuzzerError(Exception):
    """A fuzzer operation could not be executed safely or deterministically."""


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


def run_id() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + secrets.token_hex(5)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FuzzerError(f"missing required file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise FuzzerError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise FuzzerError(f"expected a JSON object in {path}")
    return value


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    data = (json.dumps(value, indent=2, sort_keys=False) + "\n").encode("utf-8")
    try:
        with temporary.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def append_jsonl(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(value, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def artifact(path: Path) -> dict[str, Any]:
    return {"path": str(path), "sha256": sha256_file(path), "size": path.stat().st_size}


def resolve_file(value: str, *, label: str, executable: bool = False) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        raise FuzzerError(f"{label} is not a file: {path}")
    if executable and not os.access(path, os.X_OK):
        raise FuzzerError(f"{label} is not executable: {path}")
    return path


def campaign_root(value: str) -> Path:
    return Path(value).expanduser().resolve()


def require_campaign(root: Path) -> dict[str, Any]:
    campaign = read_json(root / "campaign.json")
    authorization = campaign.get("authorization")
    if not isinstance(authorization, dict) or authorization.get("confirmed") is not True:
        raise FuzzerError("dynamic fuzzing requires authorization.confirmed: true")
    if not str(authorization.get("allowedEnvironment") or "").strip():
        raise FuzzerError("authorization.allowedEnvironment must name the owned test environment")
    if campaign.get("mode") not in {"source", "local-lab"}:
        raise FuzzerError("external fuzzing is limited to source or local-lab campaigns")
    return campaign


def profile_root(root: Path, name: str) -> Path:
    if not SAFE_NAME.fullmatch(name):
        raise FuzzerError("profile name must use letters, digits, dot, underscore, or dash")
    return root / "dynamic" / "fuzzers" / name


def profile_path(root: Path, name: str) -> Path:
    return profile_root(root, name) / "profile.json"


def require_profile(root: Path, name: str) -> dict[str, Any]:
    require_campaign(root)
    profile = read_json(profile_path(root, name))
    for record_name in ("target", "engineBinary"):
        record = profile.get(record_name)
        if record_name == "engineBinary" and profile.get("engine") in SELF_EXECUTING_ENGINES:
            continue
        if not isinstance(record, dict):
            raise FuzzerError(f"profile has no {record_name} artifact")
        path = Path(str(record.get("path") or ""))
        if not path.is_file() or sha256_file(path) != record.get("sha256"):
            raise FuzzerError(f"registered {record_name} artifact changed: {path}")
    target = profile.get("target")
    if not isinstance(target, dict):
        raise FuzzerError("profile has no target artifact")
    target_path = Path(str(target.get("path") or ""))
    if not target_path.is_file() or sha256_file(target_path) != target.get("sha256"):
        raise FuzzerError(f"registered target artifact changed: {target_path}")
    return profile


def parse_json_array(value: str, *, label: str) -> list[str]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise FuzzerError(f"{label} must be a JSON array: {exc}") from exc
    if not isinstance(parsed, list) or not parsed or not all(isinstance(item, str) for item in parsed):
        raise FuzzerError(f"{label} must be a non-empty JSON array of strings")
    return parsed


def parse_env(values: Iterable[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise FuzzerError(f"environment value must be KEY=VALUE: {value}")
        key, item = value.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise FuzzerError(f"invalid environment key: {key}")
        result[key] = item
    return result


def expand_tokens(command: list[str], values: dict[str, str]) -> list[str]:
    expanded: list[str] = []
    for item in command:
        value = item
        for key, replacement in values.items():
            value = value.replace("{" + key + "}", replacement)
        if re.search(r"\{[A-Za-z0-9_]+\}", value):
            raise FuzzerError(f"unresolved command token: {value}")
        expanded.append(value)
    return expanded


def terminate_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        process.wait(timeout=5)


def drain_stream(stream: Any, limit: int, destination: bytearray, state: dict[str, bool]) -> None:
    try:
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                break
            remaining = limit - len(destination)
            if remaining > 0:
                destination.extend(chunk[:remaining])
            if len(chunk) > max(remaining, 0):
                state["truncated"] = True
    finally:
        stream.close()


class ManagedProcess:
    def __init__(
        self,
        command: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        output_dir: Path,
        max_output_bytes: int,
    ):
        output_dir.mkdir(parents=True, exist_ok=True)
        self.command = command
        self.output_dir = output_dir
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.stdout_state = {"truncated": False}
        self.stderr_state = {"truncated": False}
        self.process = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        assert self.process.stdout is not None and self.process.stderr is not None
        self.stdout_thread = threading.Thread(
            target=drain_stream,
            args=(self.process.stdout, max_output_bytes, self.stdout, self.stdout_state),
            daemon=True,
        )
        self.stderr_thread = threading.Thread(
            target=drain_stream,
            args=(self.process.stderr, max_output_bytes, self.stderr, self.stderr_state),
            daemon=True,
        )
        self.stdout_thread.start()
        self.stderr_thread.start()
        self.started_at = utc_now()

    def finish(self) -> dict[str, Any]:
        terminate_process(self.process)
        self.stdout_thread.join(timeout=5)
        self.stderr_thread.join(timeout=5)
        stdout_path = self.output_dir / "stdout.log"
        stderr_path = self.output_dir / "stderr.log"
        stdout_path.write_bytes(bytes(self.stdout))
        stderr_path.write_bytes(bytes(self.stderr))
        return {
            "command": self.command,
            "pid": self.process.pid,
            "startedAt": self.started_at,
            "endedAt": utc_now(),
            "returnCode": self.process.returncode,
            "stdout": {**artifact(stdout_path), "truncated": self.stdout_state["truncated"]},
            "stderr": {**artifact(stderr_path), "truncated": self.stderr_state["truncated"]},
        }


def cmd_register(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    require_campaign(root)
    directory = profile_root(root, args.name)
    path = directory / "profile.json"
    if path.exists() and not args.replace:
        raise FuzzerError(f"fuzzer profile already exists: {args.name}; use --replace")
    target = resolve_file(args.target, label="target", executable=True)
    engine_binary: dict[str, Any] | None = None
    if args.engine in SELF_EXECUTING_ENGINES and not args.engine_binary:
        engine_binary = artifact(target)
    elif args.engine == "go-fuzz" and not args.engine_binary:
        go_bin = shutil.which("go")
        if not go_bin:
            raise FuzzerError("go executable is required for go-fuzz")
        engine_binary = artifact(resolve_file(go_bin, label="go binary", executable=True))
    elif args.engine == "atheris" and not args.engine_binary:
        engine_binary = artifact(resolve_file(sys.executable, label="python binary", executable=True))
    else:
        if not args.engine_binary:
            raise FuzzerError(f"--engine-binary is required for {args.engine}")
        engine_binary = artifact(
            resolve_file(args.engine_binary, label="engine binary", executable=True)
        )
    cwd = Path(args.cwd).expanduser().resolve() if args.cwd else target.parent
    if not cwd.is_dir():
        raise FuzzerError(f"working directory is not a directory: {cwd}")
    dictionary = None
    if args.dictionary:
        dictionary = artifact(resolve_file(args.dictionary, label="dictionary"))
    instrumentation = None
    if args.preinstrumented_kind:
        if args.preinstrumented_kind not in ENGINE_INSTRUMENTATION[args.engine]:
            raise FuzzerError(
                f"{args.preinstrumented_kind} is not compatible with {args.engine}"
            )
        if not args.instrumentation_evidence:
            raise FuzzerError(
                "--preinstrumented-kind requires at least one --instrumentation-evidence artifact"
            )
        evidence = [
            artifact(resolve_file(value, label="instrumentation evidence"))
            for value in args.instrumentation_evidence
        ]
        if args.preinstrumented_kind == "fuzzilli-reprl":
            evidence_text = "\n".join(
                Path(item["path"]).read_text(encoding="utf-8", errors="replace")
                for item in evidence
                if Path(item["path"]).stat().st_size <= 8 * 1024 * 1024
            ).lower()
            if "fuzzilli" not in evidence_text and "reprl" not in evidence_text:
                raise FuzzerError(
                    "Fuzzilli preinstrumentation evidence must identify the Fuzzilli/REPRL build switch"
                )
        instrumentation = {
            "kind": args.preinstrumented_kind,
            "record": "registered-preinstrumented-target",
            "verified": True,
            "at": utc_now(),
            "evidence": evidence,
        }
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "corpus").mkdir(exist_ok=True)
    profile = {
        "schemaVersion": 1,
        "name": args.name,
        "engine": args.engine,
        "revision": args.revision,
        "registeredAt": utc_now(),
        "target": artifact(target),
        "engineBinary": engine_binary,
        "cwd": str(cwd),
        "targetArgs": list(args.target_arg or []),
        "inputMode": (
            "stdin"
            if args.engine == "aflpp" and "@@" not in list(args.target_arg or [])
            else "file"
        ),
        "engineArgs": list(args.engine_arg or []),
        "corpusGlobs": list(args.corpus_glob or []),
        "crashGlobs": list(args.crash_glob or []),
        "dictionary": dictionary,
        "maxInputBytes": args.max_input_bytes,
        "instrumentation": instrumentation,
        "notes": args.note or "",
    }
    atomic_json(path, profile)
    print(f"registered {args.engine} profile: {args.name}")
    print(f"target sha256: {profile['target']['sha256']}")
    return 0


def instrumentation_environment(kind: str, extra: dict[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    if kind == "afl-clang-fast":
        result.update(
            {
                "CC": "afl-clang-fast",
                "CXX": "afl-clang-fast++",
                "AFL_USE_ASAN": "1",
                "AFL_LLVM_CMPLOG": "1",
            }
        )
    elif kind == "libfuzzer-clang":
        compile_flags = (
            "-fsanitize=fuzzer-no-link,address,undefined "
            "-fprofile-instr-generate -fcoverage-mapping "
            "-fno-omit-frame-pointer -gline-tables-only"
        )
        link_flags = (
            "-fsanitize=fuzzer,address,undefined "
            "-fprofile-instr-generate -fcoverage-mapping"
        )
        result.update(
            {
                "CC": "clang",
                "CXX": "clang++",
                "CFLAGS": compile_flags,
                "CXXFLAGS": compile_flags,
                "LDFLAGS": link_flags,
            }
        )
    elif kind == "sanitizer-coverage":
        flags = (
            "-fsanitize=address,undefined "
            "-fsanitize-coverage=trace-pc-guard,trace-cmp,indirect-calls,8bit-counters "
            "-fprofile-instr-generate -fcoverage-mapping "
            "-fno-omit-frame-pointer -gline-tables-only"
        )
        result.update(
            {
                "CC": "clang",
                "CXX": "clang++",
                "CFLAGS": flags,
                "CXXFLAGS": flags,
                "LDFLAGS": "-fsanitize=address,undefined -fprofile-instr-generate -fcoverage-mapping",
            }
        )
    elif kind == "fuzzilli-reprl":
        result["KRINEON_FUZZILLI_REPRL_BUILD"] = "1"
    result.update(extra)
    return result


def instrumentation_flags(kind: str) -> str:
    if kind == "afl-clang-fast":
        return "afl-clang-fast with ASan and CmpLog"
    if kind == "libfuzzer-clang":
        return "-fsanitize=fuzzer-no-link,address,undefined"
    if kind == "sanitizer-coverage":
        return "-fsanitize-coverage=trace-pc-guard,trace-cmp,indirect-calls,8bit-counters"
    return "v8_enable_fuzzilli=true"


def run_bounded_command(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int,
    output_dir: Path,
    max_output_bytes: int,
) -> dict[str, Any]:
    process = ManagedProcess(
        command,
        cwd=cwd,
        env=env,
        output_dir=output_dir,
        max_output_bytes=max_output_bytes,
    )
    timed_out = False
    try:
        process.process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
    result = process.finish()
    result["timedOut"] = timed_out
    return result


def cmd_instrument(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    if args.kind not in ENGINE_INSTRUMENTATION[str(profile["engine"])]:
        raise FuzzerError(f"{args.kind} is not compatible with {profile['engine']}")
    if args.kind == "fuzzilli-reprl" and (
        not args.verify_command_json or not args.verify_output_contains
    ):
        raise FuzzerError(
            "fuzzilli-reprl requires --verify-command-json and --verify-output-contains"
        )
    command = expand_tokens(
        parse_json_array(args.build_command_json, label="--build-command-json"),
        {"instrumentation_flags": instrumentation_flags(args.kind)},
    )
    cwd = Path(args.cwd).expanduser().resolve() if args.cwd else Path(profile["cwd"])
    if not cwd.is_dir():
        raise FuzzerError(f"instrumentation working directory is not a directory: {cwd}")
    target_path = Path(profile["target"]["path"])
    before = artifact(target_path) if target_path.is_file() else None
    injected = instrumentation_environment(args.kind, parse_env(args.env or []))
    env = os.environ.copy()
    env.update(injected)
    operation_id = run_id()
    operation_dir = profile_root(root, args.name) / "instrumentation" / operation_id
    operation_dir.mkdir(parents=True, exist_ok=False)
    result = run_bounded_command(
        command,
        cwd=cwd,
        env=env,
        timeout_seconds=args.timeout_seconds,
        output_dir=operation_dir / "build",
        max_output_bytes=args.max_output_bytes,
    )
    if result["timedOut"] or result["returnCode"] != 0:
        atomic_json(
            operation_dir / "instrumentation.json",
            {
                "schemaVersion": 1,
                "operationId": operation_id,
                "at": utc_now(),
                "kind": args.kind,
                "command": command,
                "cwd": str(cwd),
                "injectedEnvironment": injected,
                "before": before,
                "build": result,
                "verified": False,
                "error": "instrumented build command failed",
            },
        )
        raise FuzzerError("instrumented build command failed; retained output is in " + str(operation_dir))
    if not target_path.is_file():
        atomic_json(
            operation_dir / "instrumentation.json",
            {
                "schemaVersion": 1,
                "operationId": operation_id,
                "at": utc_now(),
                "kind": args.kind,
                "command": command,
                "injectedEnvironment": injected,
                "before": before,
                "build": result,
                "verified": False,
                "error": "registered target was not produced",
            },
        )
        raise FuzzerError("instrumented build did not produce the registered target")
    after = artifact(target_path)
    verification = None
    if args.verify_command_json:
        verify_command = expand_tokens(
            parse_json_array(args.verify_command_json, label="--verify-command-json"),
            {"instrumentation_flags": instrumentation_flags(args.kind)},
        )
        verification = run_bounded_command(
            verify_command,
            cwd=cwd,
            env=env,
            timeout_seconds=args.timeout_seconds,
            output_dir=operation_dir / "verify",
            max_output_bytes=args.max_output_bytes,
        )
        if verification["timedOut"] or verification["returnCode"] != 0:
            atomic_json(
                operation_dir / "instrumentation.json",
                {
                    "schemaVersion": 1,
                    "operationId": operation_id,
                    "at": utc_now(),
                    "kind": args.kind,
                    "command": command,
                    "injectedEnvironment": injected,
                    "before": before,
                    "after": after,
                    "build": result,
                    "verification": verification,
                    "verified": False,
                    "error": "instrumentation verification command failed",
                },
            )
            raise FuzzerError("instrumentation verification command failed")
        if args.verify_output_contains:
            output = "\n".join(
                Path(str(verification[key]["path"])).read_text(
                    encoding="utf-8", errors="replace"
                )
                for key in ("stdout", "stderr")
            )
            if args.verify_output_contains not in output:
                atomic_json(
                    operation_dir / "instrumentation.json",
                    {
                        "schemaVersion": 1,
                        "operationId": operation_id,
                        "at": utc_now(),
                        "kind": args.kind,
                        "command": command,
                        "injectedEnvironment": injected,
                        "before": before,
                        "after": after,
                        "build": result,
                        "verification": verification,
                        "verified": False,
                        "error": "verification output marker missing",
                    },
                )
                raise FuzzerError(
                    "instrumentation verification output did not contain the required marker"
                )
    changed = before is None or before["sha256"] != after["sha256"]
    if not changed and verification is None:
        atomic_json(
            operation_dir / "instrumentation.json",
            {
                "schemaVersion": 1,
                "operationId": operation_id,
                "at": utc_now(),
                "kind": args.kind,
                "command": command,
                "injectedEnvironment": injected,
                "before": before,
                "after": after,
                "build": result,
                "verified": False,
                "error": "target hash unchanged without independent verification",
            },
        )
        raise FuzzerError(
            "target hash did not change; provide --verify-command-json to prove existing instrumentation"
        )
    record = {
        "schemaVersion": 1,
        "operationId": operation_id,
        "at": utc_now(),
        "kind": args.kind,
        "command": command,
        "cwd": str(cwd),
        "injectedEnvironment": injected,
        "instrumentationFlags": instrumentation_flags(args.kind),
        "before": before,
        "after": after,
        "targetChanged": changed,
        "build": result,
        "verification": verification,
        "verified": changed or verification is not None,
        "limitation": (
            "A successful build proves the requested instrumentation path ran. Runtime coverage "
            "must still be rebuilt from the retained corpus."
        ),
    }
    atomic_json(operation_dir / "instrumentation.json", record)
    profile["target"] = after
    if profile.get("engine") == "libfuzzer":
        profile["engineBinary"] = after
    profile["instrumentation"] = {
        "kind": args.kind,
        "record": str((operation_dir / "instrumentation.json").relative_to(root)),
        "verified": record["verified"],
        "at": record["at"],
    }
    atomic_json(profile_path(root, args.name), profile)
    print(f"instrumentation: {operation_id}")
    print(f"target changed: {str(changed).lower()}")
    print(f"record: {(operation_dir / 'instrumentation.json').relative_to(root)}")
    return 0


def corpus_dir(root: Path, name: str) -> Path:
    return profile_root(root, name) / "corpus"


def corpus_snapshot(directory: Path) -> dict[str, Any]:
    rows = [artifact(path) for path in sorted(directory.iterdir()) if path.is_file()]
    normalized = json.dumps(
        [{"sha256": row["sha256"], "size": row["size"]} for row in rows],
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return {
        "inputs": len(rows),
        "bytes": sum(int(row["size"]) for row in rows),
        "digest": hashlib.sha256(normalized).hexdigest(),
        "files": rows,
    }


def add_to_corpus(
    root: Path,
    name: str,
    source: Path,
    *,
    max_input_bytes: int,
    provenance: dict[str, Any],
) -> tuple[str, bool]:
    size = source.stat().st_size
    if size > max_input_bytes:
        raise FuzzerError(f"seed exceeds max input size: {source}")
    digest = sha256_file(source)
    suffix = source.suffix[:16] if source.suffix else ".bin"
    destination = corpus_dir(root, name) / f"{digest}{suffix}"
    lock_path = profile_root(root, name) / ".corpus.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        existing = sorted(corpus_dir(root, name).glob(f"{digest}.*"))
        if existing:
            destination = existing[0]
        created = not destination.exists()
        if created:
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
            shutil.copyfile(source, temporary)
            os.replace(temporary, destination)
        append_jsonl(
            profile_root(root, name) / "corpus-provenance.jsonl",
            {
                "at": utc_now(),
                "sha256": digest,
                "size": size,
                "retained": str(destination.relative_to(root)),
                "created": created,
                **provenance,
            },
        )
    return digest, created


def iter_seed_files(sources: list[str], extensions: set[str], max_files: int) -> list[Path]:
    rows: list[Path] = []
    for value in sources:
        source = Path(value).expanduser().resolve()
        if source.is_symlink():
            raise FuzzerError(f"seed source is a symlink: {source}")
        candidates = [source] if source.is_file() else sorted(source.rglob("*")) if source.is_dir() else []
        if not candidates:
            raise FuzzerError(f"seed source does not exist or is empty: {source}")
        for candidate in candidates:
            if candidate.is_symlink():
                continue
            if candidate.is_file() and (not extensions or candidate.suffix.lower() in extensions):
                rows.append(candidate)
                if len(rows) > max_files:
                    raise FuzzerError("seed harvest exceeds --max-files")
    return rows


def cmd_seed_harvest(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    extensions = {
        value.lower() if value.startswith(".") else "." + value.lower()
        for value in (args.extension or [])
    }
    sources = iter_seed_files(args.source, extensions, args.max_files)
    total = 0
    added = 0
    skipped_large = 0
    for source in sources:
        size = source.stat().st_size
        total += size
        if total > args.max_total_bytes:
            raise FuzzerError("seed harvest exceeds --max-total-bytes")
        if size > profile["maxInputBytes"]:
            skipped_large += 1
            continue
        _, created = add_to_corpus(
            root,
            args.name,
            source,
            max_input_bytes=profile["maxInputBytes"],
            provenance={"kind": "harvest", "source": str(source)},
        )
        added += int(created)
    print(f"harvested: {len(sources)} files; new corpus inputs: {added}")
    print(f"skipped oversized: {skipped_large}")
    return 0


def cmd_structured_generate(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    template = parse_json_array(args.command_json, label="--command-json")
    generation_id = run_id()
    generation_dir = profile_root(root, args.name) / "generation" / generation_id
    output_dir = generation_dir / "outputs"
    output_dir.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    added = 0
    for index in range(args.count):
        output = output_dir / f"{index:08d}{args.suffix}"
        command = expand_tokens(
            template,
            {
                "output": str(output),
                "index": str(index),
                "seed": str(args.seed + index),
                "corpus": str(corpus_dir(root, args.name)),
            },
        )
        result = run_bounded_command(
            command,
            cwd=Path(args.cwd).expanduser().resolve() if args.cwd else Path(profile["cwd"]),
            env=os.environ.copy(),
            timeout_seconds=args.timeout_seconds,
            output_dir=generation_dir / "commands" / f"{index:08d}",
            max_output_bytes=args.max_output_bytes,
        )
        row = {"index": index, "command": command, "result": result, "output": str(output)}
        if result["timedOut"] or result["returnCode"] != 0:
            row["accepted"] = False
            records.append(row)
            continue
        if not output.is_file():
            row["accepted"] = False
            row["error"] = "generator did not create {output}"
            records.append(row)
            continue
        _, created = add_to_corpus(
            root,
            args.name,
            output,
            max_input_bytes=profile["maxInputBytes"],
            provenance={
                "kind": "structured-generator",
                "generationId": generation_id,
                "index": index,
                "command": command,
            },
        )
        row["accepted"] = True
        row["sha256"] = sha256_file(output)
        records.append(row)
        added += int(created)
    record = {
        "schemaVersion": 1,
        "generationId": generation_id,
        "at": utc_now(),
        "commandTemplate": template,
        "seed": args.seed,
        "count": args.count,
        "newCorpusInputs": added,
        "results": records,
    }
    atomic_json(generation_dir / "generation.json", record)
    print(f"generation: {generation_id}")
    print(f"accepted: {sum(row.get('accepted') is True for row in records)}/{len(records)}; new: {added}")
    return 0 if all(row.get("accepted") is True for row in records) else 1


def cmd_framework_generate(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    spec = resolve_file(args.spec, label="framework generator spec")
    generation_id = run_id()
    generation_dir = profile_root(root, args.name) / "generation" / generation_id
    output_dir = generation_dir / "outputs"
    result = run_bounded_command(
        [
            sys.executable,
            str(FRAMEWORK_GENERATOR),
            str(spec),
            str(output_dir),
            "--count",
            str(args.count),
            "--seed",
            str(args.seed),
        ],
        cwd=Path(profile["cwd"]),
        env=os.environ.copy(),
        timeout_seconds=args.timeout_seconds,
        output_dir=generation_dir / "command",
        max_output_bytes=args.max_output_bytes,
    )
    if result["timedOut"] or result["returnCode"] != 0:
        atomic_json(
            generation_dir / "generation.json",
            {
                "schemaVersion": 1,
                "generationId": generation_id,
                "at": utc_now(),
                "producer": "krineon-framework-generator-import",
                "spec": artifact(spec),
                "command": result,
                "status": "failed",
            },
        )
        raise FuzzerError("framework input generation failed")
    manifest_path = output_dir / "generation.json"
    manifest = read_json(manifest_path)
    if manifest.get("producer") != "krineon-structured-input-generator":
        raise FuzzerError("framework generator returned an unrecognized manifest")
    records: list[dict[str, Any]] = []
    added = 0
    for index, row in enumerate(manifest.get("outputs", [])):
        if not isinstance(row, dict):
            raise FuzzerError("framework generator output record is invalid")
        source = (output_dir / str(row.get("path") or "")).resolve()
        source.relative_to(output_dir)
        if not source.is_file() or sha256_file(source) != row.get("sha256"):
            raise FuzzerError("framework generator output hash mismatch")
        _, created = add_to_corpus(
            root,
            args.name,
            source,
            max_input_bytes=profile["maxInputBytes"],
            provenance={
                "kind": "framework-semantic-generator",
                "generationId": generation_id,
                "index": index,
                "generatorKind": manifest.get("kind"),
                "semanticGroupSha256": row.get("semanticGroupSha256"),
                "representation": row.get("representation"),
                "contentType": row.get("contentType"),
            },
        )
        added += int(created)
        records.append({**row, "accepted": True, "newCorpusInput": created})
    record = {
        "schemaVersion": 1,
        "generationId": generation_id,
        "at": utc_now(),
        "producer": "krineon-framework-generator-import",
        "spec": artifact(spec),
        "generator": artifact(FRAMEWORK_GENERATOR),
        "semanticGroupSha256": manifest.get("semanticGroupSha256"),
        "count": len(records),
        "newCorpusInputs": added,
        "outputs": records,
        "command": result,
        "status": "completed",
    }
    atomic_json(generation_dir / "generation.json", record)
    print(f"generation: {generation_id}")
    print(f"semantic variants: {len(records)}; new corpus inputs: {added}")
    return 0


def command_for_workers(
    profile: dict[str, Any],
    run_dir: Path,
    workers: int,
    duration: int,
) -> list[tuple[str, list[str], Path]]:
    engine = profile["engine"]
    target = str(profile["target"]["path"])
    engine_binary = str(profile["engineBinary"]["path"])
    target_args = [str(value) for value in profile.get("targetArgs", [])]
    engine_args = [str(value) for value in profile.get("engineArgs", [])]
    canonical = run_dir.parents[1] / "corpus"
    commands: list[tuple[str, list[str], Path]] = []
    if engine == "libfuzzer":
        crashes = run_dir / "libfuzzer-crashes"
        crashes.mkdir(parents=True, exist_ok=True)
        command = [
            target,
            str(canonical),
            f"-artifact_prefix={crashes}/",
            f"-max_total_time={duration}",
            f"-workers={workers}",
            f"-jobs={workers}",
            "-print_final_stats=1",
        ]
        dictionary = profile.get("dictionary")
        if isinstance(dictionary, dict):
            command.append(f"-dict={dictionary['path']}")
        command.extend(engine_args)
        commands.append(("native-workers", command, run_dir / "workers" / "native"))
    elif engine == "aflpp":
        sync = run_dir / "afl-sync"
        sync.mkdir(parents=True, exist_ok=True)
        dictionary = profile.get("dictionary")
        inst_kind = str((profile.get("instrumentation") or {}).get("kind") or "")
        for index in range(workers):
            worker_id = "main" if index == 0 else f"secondary-{index}"
            role = "-M" if index == 0 else "-S"
            command = [
                engine_binary,
                "-i",
                str(canonical),
                "-o",
                str(sync),
                role,
                worker_id,
                "-V",
                str(duration),
            ]
            if inst_kind == "aflpp-qemu":
                command.append("-Q")
            elif inst_kind == "aflpp-frida":
                command.append("-O")
            if isinstance(dictionary, dict):
                command.extend(["-x", str(dictionary["path"])])
            command.extend([*engine_args, "--", target, *target_args])
            commands.append((worker_id, command, run_dir / "workers" / worker_id))
    elif engine == "cargo-fuzz":
        crashes = run_dir / "cargo-fuzz-crashes"
        crashes.mkdir(parents=True, exist_ok=True)
        dictionary = profile.get("dictionary")
        if Path(engine_binary).name == "cargo":
            command = [
                engine_binary,
                "fuzz",
                "run",
                *target_args,
                str(canonical),
                "--",
                f"-artifact_prefix={crashes}/",
                f"-max_total_time={duration}",
                f"-workers={workers}",
                f"-jobs={workers}",
                "-print_final_stats=1",
            ]
        else:
            command = [
                target,
                str(canonical),
                f"-artifact_prefix={crashes}/",
                f"-max_total_time={duration}",
                f"-workers={workers}",
                f"-jobs={workers}",
                "-print_final_stats=1",
            ]
        if isinstance(dictionary, dict):
            command.append(f"-dict={dictionary['path']}")
        command.extend(engine_args)
        commands.append(("native-workers", command, run_dir / "workers" / "native"))
    elif engine == "go-fuzz":
        fuzz_name = target_args[0] if target_args else "Fuzz"
        command = [
            engine_binary,
            "test",
            f"-fuzz=^{fuzz_name}$",
            f"-fuzztime={duration}s",
            f"-parallel={workers}",
            *engine_args,
        ]
        commands.append(("go-fuzz", command, run_dir / "workers" / "go-fuzz"))
    elif engine == "atheris":
        crashes = run_dir / "atheris-crashes"
        crashes.mkdir(parents=True, exist_ok=True)
        command = [
            engine_binary,
            target,
            str(canonical),
            f"-artifact_prefix={crashes}/",
            f"-max_total_time={duration}",
            "-print_final_stats=1",
        ]
        dictionary = profile.get("dictionary")
        if isinstance(dictionary, dict):
            command.append(f"-dict={dictionary['path']}")
        command.extend(engine_args)
        commands.append(("atheris", command, run_dir / "workers" / "atheris"))
    elif engine == "jazzer":
        crashes = run_dir / "jazzer-crashes"
        crashes.mkdir(parents=True, exist_ok=True)
        command = [
            engine_binary,
            *target_args,
            str(canonical),
            f"-artifact_prefix={crashes}/",
            f"-max_total_time={duration}",
            "-print_final_stats=1",
        ]
        dictionary = profile.get("dictionary")
        if isinstance(dictionary, dict):
            command.append(f"-dict={dictionary['path']}")
        command.extend(engine_args)
        commands.append(("jazzer", command, run_dir / "workers" / "jazzer"))
    elif engine == "fuzzilli":
        storage = run_dir / "fuzzilli-storage"
        (storage / "corpus").mkdir(parents=True, exist_ok=True)
        for seed in canonical.iterdir():
            if seed.is_file():
                shutil.copy2(seed, storage / "corpus" / seed.name)
        command = [
            engine_binary,
            f"--jobs={workers}",
            f"--storagePath={storage}",
            "--resume",
            *engine_args,
            target,
            *target_args,
        ]
        commands.append(("native-jobs", command, run_dir / "workers" / "native"))
    return commands


def output_patterns(profile: dict[str, Any]) -> tuple[list[str], list[str]]:
    configured_corpus = profile.get("corpusGlobs")
    configured_crashes = profile.get("crashGlobs")
    if configured_corpus or configured_crashes:
        return (
            [str(value) for value in configured_corpus or []],
            [str(value) for value in configured_crashes or []],
        )
    engine = str(profile["engine"])
    if engine == "libfuzzer":
        return [], ["libfuzzer-crashes/*"]
    if engine == "cargo-fuzz":
        return [], ["cargo-fuzz-crashes/*", "artifacts/**/*"]
    if engine == "atheris":
        return [], ["atheris-crashes/*"]
    if engine == "jazzer":
        return [], ["jazzer-crashes/*"]
    if engine == "go-fuzz":
        return ["testdata/fuzz/**/*"], ["testdata/fuzz/**/*"]
    if engine == "aflpp":
        return ["afl-sync/*/queue/*"], ["afl-sync/*/crashes/*", "afl-sync/*/hangs/*"]
    return ["fuzzilli-storage/corpus/**/*"], ["fuzzilli-storage/crashes/**/*"]


def scan_globs(base: Path, patterns: list[str]) -> list[Path]:
    rows: dict[str, Path] = {}
    for pattern in patterns:
        for path in base.glob(pattern):
            if path.is_file() and not path.is_symlink() and not path.name.startswith("README"):
                rows[str(path.resolve())] = path
    return [rows[key] for key in sorted(rows)]


def sync_engine_corpus(root: Path, name: str, profile: dict[str, Any], run_dir: Path) -> int:
    patterns, _ = output_patterns(profile)
    added = 0
    scan_base = Path(profile["cwd"]) if profile["engine"] == "go-fuzz" else run_dir
    for path in scan_globs(scan_base, patterns):
        if path.stat().st_size > profile["maxInputBytes"]:
            continue
        _, created = add_to_corpus(
            root,
            name,
            path,
            max_input_bytes=profile["maxInputBytes"],
            provenance={
                "kind": "fuzzer-discovery",
                "engine": profile["engine"],
                "run": run_dir.name,
                "source": str(path.relative_to(scan_base)),
            },
        )
        added += int(created)
    return added


def external_crash_record(
    root: Path, name: str, profile: dict[str, Any], run_dir: Path, source: Path
) -> tuple[str, Path, bool]:
    input_digest = sha256_file(source)
    identity = (
        str(profile["target"]["sha256"]) + "\0" + input_digest
    ).encode("utf-8")
    digest = hashlib.sha256(identity).hexdigest()
    destination = root / "dynamic" / "external-crashes" / digest
    destination.mkdir(parents=True, exist_ok=True)
    input_path = destination / "input.bin"
    created = not input_path.exists()
    if created:
        shutil.copyfile(source, input_path)
        atomic_json(
            destination / "external.json",
            {
                "schemaVersion": 1,
                "externalCrashId": digest,
                "firstSeenAt": utc_now(),
                "profile": name,
                "engine": profile["engine"],
                "input": artifact(input_path),
                "inputSha256": input_digest,
                "targetSha256": profile["target"]["sha256"],
                "replay": None,
                "classification": "unconfirmed external-fuzzer artifact",
            },
        )
    try:
        source_label = str(source.relative_to(run_dir))
    except ValueError:
        source_label = str(source)
    append_jsonl(
        destination / "origins.jsonl",
        {
            "at": utc_now(),
            "profile": name,
            "engine": profile["engine"],
            "run": run_dir.name,
            "source": source_label,
        },
    )
    return digest, destination, created


def replay_template(profile: dict[str, Any]) -> list[str]:
    target = str(profile["target"]["path"])
    target_args = [str(value) for value in profile.get("targetArgs", [])]
    if profile["engine"] == "libfuzzer":
        return [target, "-runs=1", "{input}"]
    replaced = ["{input}" if value == "@@" else value for value in target_args]
    if profile.get("inputMode") != "stdin" and "{input}" not in replaced:
        replaced.append("{input}")
    return [target, *replaced]


def forward_crash(root: Path, name: str, profile: dict[str, Any], crash_dir: Path) -> dict[str, Any]:
    input_path = crash_dir / "input.bin"
    command = [
        sys.executable,
        str(DYNAMIC_HARNESS),
        "run",
        str(root),
        "--input-file",
        str(input_path),
        "--name",
        f"external-{name}",
        "--input-mode",
        str(profile.get("inputMode") or "file"),
        "--cwd",
        str(profile["cwd"]),
        "--timeout-ms",
        "5000",
        "--max-output-bytes",
        str(4 * 1024 * 1024),
        "--max-input-bytes",
        str(profile["maxInputBytes"]),
        "--target-artifact",
        str(profile["target"]["path"]),
        "--env",
        "ASAN_OPTIONS=detect_leaks=0:symbolize=0:abort_on_error=1",
        "--",
        *replay_template(profile),
    ]
    # The dynamic runner has a 5s target wall plus bounded cleanup, then may
    # spend up to two 10s symbolizer attempts producing the retained triage.
    completed = subprocess.run(command, check=False, capture_output=True, text=True, timeout=45)
    crash_id = None
    run_value = None
    for line in completed.stdout.splitlines():
        if line.startswith("crash: "):
            crash_id = line.split(": ", 1)[1].strip()
        elif line.startswith("run: "):
            run_value = line.split(": ", 1)[1].strip()
    result = {
        "at": utc_now(),
        "command": command,
        "exitCode": completed.returncode,
        "stdout": completed.stdout[-16384:],
        "stderr": completed.stderr[-16384:],
        "runId": run_value,
        "crashId": crash_id,
        "confirmed": crash_id is not None,
    }
    if crash_id and not profile.get("deferMinimization"):
        minimize_command = [
            sys.executable,
            str(DYNAMIC_HARNESS),
            "minimize",
            str(root),
            crash_id,
            "--max-tests",
            "1",
        ]
        minimized = subprocess.run(
            minimize_command, check=False, capture_output=True, text=True, timeout=120
        )
        result["minimization"] = {
            "command": minimize_command,
            "exitCode": minimized.returncode,
            "stdout": minimized.stdout[-16384:],
            "stderr": minimized.stderr[-16384:],
            "completed": minimized.returncode == 0,
        }
        if minimized.returncode == 0:
            triage_path = root / "dynamic" / "crashes" / crash_id / "triage.json"
            minimized_path = root / "dynamic" / "crashes" / crash_id / "minimized.bin"
            if triage_path.is_file() and minimized_path.is_file():
                triage = read_json(triage_path)
                cluster_id = str((triage.get("stack") or {}).get("clusterId") or "")
                result["clusterId"] = cluster_id
                result["minimized"] = artifact(minimized_path)
                queue_record = queue_unique_stack_cluster(
                    root, name, crash_id, cluster_id, triage_path, minimized_path
                )
                result["queue"] = queue_record
    elif crash_id:
        result["minimization"] = {
            "status": "deferred",
            "reason": "caller requested crash-first bounded forwarding",
        }
    record = read_json(crash_dir / "external.json")
    record["replay"] = result
    record["classification"] = (
        "replay-confirmed Krineon crash" if crash_id else "external artifact did not reproduce"
    )
    atomic_json(crash_dir / "external.json", record)
    return result


def queue_unique_stack_cluster(
    root: Path,
    profile_name: str,
    crash_id: str,
    cluster_id: str,
    triage_path: Path,
    minimized_path: Path,
) -> dict[str, Any]:
    if not cluster_id:
        return {"eligible": False, "reason": "triage produced no stack cluster"}
    registry_path = profile_root(root, profile_name) / "queued-stack-clusters.json"
    registry = (
        read_json(registry_path)
        if registry_path.is_file()
        else {"schemaVersion": 1, "clusters": {}}
    )
    clusters = registry.get("clusters")
    if not isinstance(clusters, dict):
        clusters = {}
    if cluster_id in clusters:
        return {
            "eligible": False,
            "reason": "duplicate normalized stack cluster",
            "representative": clusters[cluster_id],
        }
    task_id = "fuzz-" + cluster_id.removeprefix("SC-").lower()
    scheduled = False
    schedule_error = None
    if (root / "orchestration.db").is_file():
        command = [
            sys.executable,
            str(RESEARCH_HARNESS),
            "task-add",
            str(root),
            task_id,
            "--title",
            f"Validate minimized stack cluster {cluster_id}",
            "--lane",
            "minimized-stack-validation",
            "--objective",
            (
                f"Re-execute crash {crash_id} from minimized.bin, explain the first violated "
                "target invariant, and test whether it composes into a Critical/RCE chain."
            ),
            "--approach-family",
            "memory-lifetime",
            "--success-criterion",
            "Coordinator replay reproduces the minimized stack hash on the pinned target.",
            "--success-criterion",
            "Source reasoning names every condition from ingress to the first fault.",
            "--priority",
            "750",
            "--max-attempts",
            "2",
        ]
        scheduled_result = subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=30
        )
        scheduled = scheduled_result.returncode == 0 or "already" in scheduled_result.stderr.lower()
        if not scheduled:
            schedule_error = scheduled_result.stderr[-4000:]
    record = {
        "crashId": crash_id,
        "clusterId": cluster_id,
        "triage": str(triage_path.relative_to(root)),
        "minimized": {
            "path": str(minimized_path.relative_to(root)),
            "sha256": sha256_file(minimized_path),
            "size": minimized_path.stat().st_size,
        },
        "taskId": task_id if scheduled else None,
        "queuedAt": utc_now(),
    }
    clusters[cluster_id] = record
    registry["clusters"] = clusters
    atomic_json(registry_path, registry)
    return {
        "eligible": True,
        "uniqueCluster": True,
        "scheduled": scheduled,
        "taskId": task_id if scheduled else None,
        "scheduleError": schedule_error,
    }


def ingest_crashes(
    root: Path,
    name: str,
    profile: dict[str, Any],
    run_dir: Path,
    *,
    forward: bool,
) -> tuple[list[dict[str, Any]], int]:
    _, patterns = output_patterns(profile)
    rows: list[dict[str, Any]] = []
    new_count = 0
    scan_base = Path(profile["cwd"]) if profile["engine"] == "go-fuzz" else run_dir
    for source in scan_globs(scan_base, patterns):
        if source.stat().st_size > profile["maxInputBytes"]:
            continue
        external_id, destination, created = external_crash_record(
            root, name, profile, run_dir, source
        )
        replay = None
        if forward:
            existing = read_json(destination / "external.json").get("replay")
            replay = existing if isinstance(existing, dict) else forward_crash(
                root, name, profile, destination
            )
        rows.append(
            {
                "externalCrashId": external_id,
                "source": str(source.relative_to(run_dir)),
                "new": created,
                "forwarded": replay,
            }
        )
        new_count += int(created)
    return rows, new_count


def collect_engine_stats(engine: str, run_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    patterns = ["afl-sync/*/fuzzer_stats"] if engine == "aflpp" else []
    patterns += ["fuzzilli-storage/statistics*.json"] if engine == "fuzzilli" else []
    for path in scan_globs(run_dir, patterns):
        text = path.read_text(encoding="utf-8", errors="replace")
        parsed: Any = None
        if path.suffix == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
        else:
            values: dict[str, str] = {}
            for line in text.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    values[key.strip()] = value.strip()
            parsed = values
        records.append(
            {
                "path": str(path.relative_to(run_dir)),
                "sha256": sha256_file(path),
                "parsed": parsed,
            }
        )
    return records


def observed_edge_count(
    engine: str,
    run_dir: Path,
    processes: list[tuple[str, ManagedProcess]],
) -> int | None:
    """Extract a monotonic coverage count from native engine evidence."""

    values: list[int] = []
    for record in collect_engine_stats(engine, run_dir):
        parsed = record.get("parsed")
        if isinstance(parsed, dict):
            for key in ("edges_found", "paths_total", "corpus_found", "coverage"):
                raw = parsed.get(key)
                if isinstance(raw, (int, float)) or (
                    isinstance(raw, str) and raw.isdigit()
                ):
                    values.append(int(raw))
    if engine in {"libfuzzer", "cargo-fuzz", "atheris", "jazzer"}:
        for _, process in processes:
            text_value = (bytes(process.stdout) + b"\n" + bytes(process.stderr)).decode(
                "utf-8", "replace"
            )
            values.extend(
                int(value) for value in re.findall(r"\bcov:\s*(\d+)", text_value)
            )
    return max(values) if values else None


def coverage_timeline_sample(
    engine: str,
    run_dir: Path,
    processes: list[tuple[str, ManagedProcess]],
    started: float,
    corpus_inputs: int,
) -> dict[str, Any]:
    return {
        "at": utc_now(),
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "uniqueEdges": observed_edge_count(engine, run_dir, processes),
        "corpusInputs": corpus_inputs,
    }


def cmd_launch(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    instrumentation = profile.get("instrumentation")
    if not isinstance(instrumentation, dict) or instrumentation.get("verified") is not True:
        raise FuzzerError(
            "profile has no verified instrumentation; run instrument or register explicit preinstrumented evidence"
        )
    canonical = corpus_dir(root, args.name)
    if not canonical.is_dir() or not any(path.is_file() for path in canonical.iterdir()):
        raise FuzzerError("canonical corpus is empty; run seed-harvest or structured-generate")
    initial_corpus_inputs = sum(1 for path in canonical.iterdir() if path.is_file())
    initial_corpus = corpus_snapshot(canonical)
    launch_id = run_id()
    run_dir = profile_root(root, args.name) / "runs" / launch_id
    run_dir.mkdir(parents=True, exist_ok=False)
    commands = command_for_workers(profile, run_dir, args.workers, args.duration_seconds)
    env = os.environ.copy()
    env.update(parse_env(args.env or []))
    if profile["engine"] == "aflpp":
        env.setdefault("AFL_NO_UI", "1")
        env.setdefault("AFL_AUTORESUME", "1")
    processes: list[tuple[str, ManagedProcess]] = []
    record: dict[str, Any] = {
        "schemaVersion": 1,
        "launchId": launch_id,
        "profile": args.name,
        "engine": profile["engine"],
        "revision": profile["revision"],
        "createdAt": utc_now(),
        "status": "running",
        "workersRequested": args.workers,
        "parallelism": (
            "native jobs/workers" if profile["engine"] in {"libfuzzer", "fuzzilli"} else "AFL master/secondary sync"
        ),
        "commands": [{"worker": worker, "command": command} for worker, command, _ in commands],
        "syncIntervalSeconds": args.sync_interval_seconds,
        "forwardCrashes": args.forward_crashes,
        "target": profile["target"],
        "engineBinary": profile["engineBinary"],
        "instrumentation": profile.get("instrumentation"),
        "initialCorpus": initial_corpus,
    }
    atomic_json(run_dir / "run.json", record)
    started_monotonic = time.monotonic()
    coverage_timeline: list[dict[str, Any]] = []
    try:
        for worker, command, output_dir in commands:
            processes.append(
                (
                    worker,
                    ManagedProcess(
                        command,
                        cwd=Path(profile["cwd"]),
                        env=env,
                        output_dir=output_dir,
                        max_output_bytes=args.max_output_bytes,
                    ),
                )
            )
        deadline = time.monotonic() + args.duration_seconds
        corpus_added = 0
        while time.monotonic() < deadline:
            corpus_added += sync_engine_corpus(root, args.name, profile, run_dir)
            sample = coverage_timeline_sample(
                profile["engine"],
                run_dir,
                processes,
                started_monotonic,
                sum(1 for path in canonical.iterdir() if path.is_file()),
            )
            if (
                not coverage_timeline
                or sample["uniqueEdges"] != coverage_timeline[-1]["uniqueEdges"]
            ):
                coverage_timeline.append(sample)
            if all(process.process.poll() is not None for _, process in processes):
                break
            time.sleep(min(args.sync_interval_seconds, max(0.05, deadline - time.monotonic())))
        corpus_added += sync_engine_corpus(root, args.name, profile, run_dir)
        crashes, new_crashes = ingest_crashes(
            root,
            args.name,
            profile,
            run_dir,
            forward=args.forward_crashes,
        )
        workers = [
            {"worker": worker, **process.finish()} for worker, process in processes
        ]
        engine_stats = collect_engine_stats(profile["engine"], run_dir)
        final_corpus_inputs = sum(1 for path in canonical.iterdir() if path.is_file())
        final_corpus = corpus_snapshot(canonical)
        final_sample = coverage_timeline_sample(
            profile["engine"],
            run_dir,
            processes,
            started_monotonic,
            final_corpus_inputs,
        )
        final_sample["terminal"] = True
        if not coverage_timeline or final_sample != coverage_timeline[-1]:
            coverage_timeline.append(final_sample)
        edge_samples = [
            item
            for item in coverage_timeline
            if isinstance(item.get("uniqueEdges"), int)
        ]
        first_edges = int(edge_samples[0]["uniqueEdges"]) if edge_samples else 0
        last_edges = int(edge_samples[-1]["uniqueEdges"]) if edge_samples else 0
        elapsed_seconds = max(time.monotonic() - started_monotonic, 0.001)
        new_edges = max(0, last_edges - first_edges)
        last_edge_change = 0.0
        previous_edge_value: int | None = None
        for edge_sample in edge_samples:
            edge_value = int(edge_sample["uniqueEdges"])
            if previous_edge_value is None or edge_value != previous_edge_value:
                last_edge_change = float(edge_sample["elapsedSeconds"])
                previous_edge_value = edge_value
        record.update(
            {
                "status": "completed",
                "endedAt": utc_now(),
                "elapsedSeconds": round(elapsed_seconds, 3),
                "workers": workers,
                "engineStats": engine_stats,
                "coverageTimeline": coverage_timeline,
                "summary": {
                    "corpusInputs": final_corpus_inputs,
                    "newCorpusInputs": max(0, final_corpus_inputs - initial_corpus_inputs),
                    "corpusImportsFromWorkerOutputs": corpus_added,
                    "externalCrashes": len(crashes),
                    "newExternalCrashes": new_crashes,
                    "replayConfirmedCrashes": sum(
                        row.get("forwarded", {}).get("confirmed") is True for row in crashes
                    ),
                    "minimizedCrashes": sum(
                        row.get("forwarded", {})
                        .get("minimization", {})
                        .get("completed")
                        is True
                        for row in crashes
                    ),
                    "uniqueStackClustersQueued": sum(
                        row.get("forwarded", {}).get("queue", {}).get("eligible")
                        is True
                        for row in crashes
                    ),
                    "newEdges": new_edges,
                    "newEdgesPerHour": new_edges / (elapsed_seconds / 3600),
                    "plateau": {
                        "thresholdSeconds": args.plateau_seconds,
                        "secondsWithoutNewEdge": max(
                            0.0, elapsed_seconds - last_edge_change
                        ),
                        "reached": bool(edge_samples)
                        and elapsed_seconds - last_edge_change >= args.plateau_seconds,
                    },
                    "coverageRebuilt": False,
                    "crashClassification": (
                        "Only replay-confirmed crashes enter dynamic/crashes and automated triage."
                    ),
                },
                "crashes": crashes,
                "finalCorpus": final_corpus,
            }
        )
    except Exception as exc:
        for _, process in processes:
            terminate_process(process.process)
        record.update({"status": "failed", "endedAt": utc_now(), "error": str(exc)})
        atomic_json(run_dir / "run.json", record)
        raise
    if args.semantic_ir:
        semantic_ir_path = Path(args.semantic_ir).expanduser().resolve()
        try:
            semantic_ir_path.relative_to(root)
            semantic_ir = read_json(semantic_ir_path)
            feedback = decide_runtime_feedback(
                semantic_ir,
                coverage=record,
                crashes=record.get("crashes", []),
                observations=[],
            )
            scheduled_task = None
            if not args.no_feedback_ingest and (root / "orchestration.db").is_file():
                scheduled_task = schedule_runtime_feedback(root, feedback)
            feedback["scheduledTask"] = scheduled_task
            feedback_path = run_dir / "runtime-feedback.json"
            atomic_json(feedback_path, feedback)
            record["runtimeFeedback"] = artifact(feedback_path)
        except (OSError, ValueError, RuntimeError, KeyError) as error:
            record["runtimeFeedbackError"] = str(error)
    atomic_json(run_dir / "run.json", record)
    print(f"fuzzer run: {launch_id}")
    print(f"engine: {profile['engine']}; parallel workers: {args.workers}")
    print(
        f"corpus: {record['summary']['corpusInputs']}; "
        f"replay-confirmed crashes: {record['summary']['replayConfirmedCrashes']}"
    )
    print(f"record: {(run_dir / 'run.json').relative_to(root)}")
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    runs_root = profile_root(root, args.name) / "runs"
    run_dirs = (
        [runs_root / args.run_id]
        if args.run_id
        else sorted(path for path in runs_root.iterdir() if path.is_dir()) if runs_root.is_dir() else []
    )
    added = 0
    crashes = 0
    confirmed = 0
    for run_dir in run_dirs:
        if not run_dir.is_dir():
            raise FuzzerError(f"unknown fuzzer run: {run_dir.name}")
        added += sync_engine_corpus(root, args.name, profile, run_dir)
        rows, _ = ingest_crashes(
            root, args.name, profile, run_dir, forward=args.forward_crashes
        )
        crashes += len(rows)
        confirmed += sum(row.get("forwarded", {}).get("confirmed") is True for row in rows)
    print(f"runs synchronized: {len(run_dirs)}")
    print(f"new corpus inputs: {added}; crash artifacts: {crashes}; confirmed: {confirmed}")
    return 0


def replace_input_token(arguments: list[str], input_path: Path) -> list[str]:
    replaced = [str(input_path) if value in {"@@", "{input}"} else value for value in arguments]
    if str(input_path) not in replaced:
        replaced.append(str(input_path))
    return replaced


def coverage_target_command(profile: dict[str, Any], input_path: Path) -> list[str]:
    target = str(profile["target"]["path"])
    if profile["engine"] == "libfuzzer":
        return [target, "-runs=1", str(input_path)]
    return [
        target,
        *replace_input_token(
            [str(value) for value in profile.get("targetArgs", [])], input_path
        ),
    ]


def previous_coverage_record(root: Path, name: str) -> dict[str, Any] | None:
    profile = read_json(profile_path(root, name))
    rows = profile.get("coverageRebuilds")
    if not isinstance(rows, list) or not rows:
        return None
    path = root / str(rows[-1].get("record") or "")
    return read_json(path) if path.is_file() else None


def coverage_edge_ids_from_llvm(path: Path) -> set[str]:
    value = json.loads(path.read_text(encoding="utf-8"))
    result: set[str] = set()
    for data in value.get("data", []) if isinstance(value, dict) else []:
        if not isinstance(data, dict):
            continue
        for function in data.get("functions", []):
            if not isinstance(function, dict):
                continue
            name = str(function.get("name") or "")
            filenames = (
                function.get("filenames")
                if isinstance(function.get("filenames"), list)
                else []
            )
            for region in function.get("regions", []):
                if (
                    not isinstance(region, list)
                    or len(region) < 5
                    or int(region[4]) <= 0
                ):
                    continue
                result.add(
                    hashlib.sha256(
                        json.dumps(
                            [name, filenames, region[:4]], separators=(",", ":")
                        ).encode()
                    ).hexdigest()
                )
    return result


def finalize_coverage_metrics(
    root: Path,
    name: str,
    record: dict[str, Any],
    edge_ids: set[str],
    edge_path: Path,
) -> None:
    edge_path.write_text("\n".join(sorted(edge_ids)) + "\n", encoding="utf-8")
    previous = previous_coverage_record(root, name)
    previous_ids: set[str] = set()
    previous_at = None
    if previous:
        artifact_record = (previous.get("coverage") or {}).get("edgeIds")
        if isinstance(artifact_record, dict):
            path = Path(str(artifact_record.get("path") or ""))
            if path.is_file() and sha256_file(path) == artifact_record.get("sha256"):
                previous_ids = {
                    line.strip()
                    for line in path.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                    if line.strip()
                }
        previous_at = previous.get("endedAt")
    new_ids = edge_ids - previous_ids
    elapsed_hours = None
    if previous_at:
        try:
            elapsed_hours = max(
                (
                    dt.datetime.fromisoformat(record["endedAt"])
                    - dt.datetime.fromisoformat(previous_at)
                ).total_seconds()
                / 3600,
                1 / 3600,
            )
        except (TypeError, ValueError):
            elapsed_hours = None
    else:
        runs_root = profile_root(root, name) / "runs"
        run_paths = sorted(runs_root.glob("*/run.json")) if runs_root.is_dir() else []
        if run_paths:
            latest_run = read_json(run_paths[-1])
            elapsed = latest_run.get("elapsedSeconds")
            if isinstance(elapsed, (int, float)) and elapsed > 0:
                elapsed_hours = max(float(elapsed) / 3600, 1 / 3600)
    record.setdefault("coverage", {})["edgeIds"] = artifact(edge_path)
    record["metrics"] = {
        "uniqueEdges": len(edge_ids),
        "newEdges": len(new_ids),
        "elapsedHoursSincePrevious": elapsed_hours,
        "newEdgesPerHour": len(new_ids) / elapsed_hours if elapsed_hours else None,
    }


def record_coverage_holes(
    root: Path,
    profile_name: str,
    edge_ids: set[str],
    universe_value: str | None,
    output_dir: Path,
) -> dict[str, Any]:
    if not universe_value:
        return {
            "status": "unavailable",
            "reason": "no --edge-universe artifact supplied",
            "nextTask": None,
        }
    universe_path = resolve_file(universe_value, label="edge universe")
    universe = read_json(universe_path)
    raw_edges = universe.get("edges")
    if not isinstance(raw_edges, list) or not raw_edges:
        raise FuzzerError("edge universe requires a non-empty edges array")
    rows: list[dict[str, str]] = []
    for index, raw in enumerate(raw_edges):
        if not isinstance(raw, dict) or not str(raw.get("id") or "").strip():
            raise FuzzerError(f"edge universe entry {index} is invalid")
        rows.append(
            {
                "id": str(raw["id"]),
                "label": str(raw.get("label") or raw["id"]),
                "source": str(raw.get("source") or ""),
            }
        )
    holes = [row for row in rows if row["id"] not in edge_ids]
    holes_path = output_dir / "coverage-holes.json"
    atomic_json(
        holes_path,
        {
            "schemaVersion": 1,
            "universe": artifact(universe_path),
            "covered": len(rows) - len(holes),
            "uncovered": len(holes),
            "holes": holes,
        },
    )
    next_task = None
    schedule_error = None
    if holes and (root / "orchestration.db").is_file():
        hole = holes[0]
        task_id = "coverage-" + hashlib.sha256(hole["id"].encode()).hexdigest()[:16]
        command = [
            sys.executable,
            str(RESEARCH_HARNESS),
            "task-add",
            str(root),
            task_id,
            "--title",
            f"Reach uncovered edge: {hole['label']}",
            "--lane",
            "coverage-hole",
            "--objective",
            (
                f"Create a structured input that reaches uncovered edge {hole['id']} "
                f"({hole['label']}) in the pinned instrumented component."
            ),
            "--approach-family",
            "structured-generation",
            "--success-criterion",
            "Coverage rebuild records the target edge ID from a retained minimized input.",
            "--priority",
            "700",
            "--max-attempts",
            "2",
        ]
        scheduled = subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=30
        )
        if scheduled.returncode == 0 or "already" in scheduled.stderr.lower():
            next_task = task_id
        else:
            schedule_error = scheduled.stderr[-4000:]
    return {
        "status": "measured",
        "universe": artifact(universe_path),
        "artifact": artifact(holes_path),
        "uncovered": len(holes),
        "nextTask": next_task,
        "scheduleError": schedule_error,
    }


def cmd_coverage_rebuild(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    instrumentation = profile.get("instrumentation")
    if not isinstance(instrumentation, dict) or instrumentation.get("verified") is not True:
        raise FuzzerError("coverage rebuild requires a verified instrumented target")
    inputs = sorted(path for path in corpus_dir(root, args.name).iterdir() if path.is_file())
    if not inputs:
        raise FuzzerError("canonical corpus is empty")
    coverage_id = run_id()
    output_dir = profile_root(root, args.name) / "coverage" / coverage_id
    output_dir.mkdir(parents=True, exist_ok=False)
    target = Path(profile["target"]["path"])
    record: dict[str, Any] = {
        "schemaVersion": 1,
        "coverageId": coverage_id,
        "mode": args.mode,
        "createdAt": utc_now(),
        "profile": args.name,
        "target": profile["target"],
        "instrumentation": profile.get("instrumentation"),
        "corpusInputs": len(inputs),
        "runs": [],
    }
    if args.mode == "afl-showmap":
        tool = resolve_file(args.tool, label="afl-showmap", executable=True)
        aggregate: set[str] = set()
        for index, input_path in enumerate(inputs):
            map_path = output_dir / "maps" / f"{index:08d}.map"
            map_path.parent.mkdir(parents=True, exist_ok=True)
            target_command = coverage_target_command(profile, input_path)
            command = [
                str(tool),
                "-q",
                "-o",
                str(map_path),
                "--",
                *target_command,
            ]
            result = run_bounded_command(
                command,
                cwd=Path(profile["cwd"]),
                env=os.environ.copy(),
                timeout_seconds=args.timeout_seconds,
                output_dir=output_dir / "commands" / f"{index:08d}",
                max_output_bytes=args.max_output_bytes,
            )
            edges: set[str] = set()
            if map_path.is_file():
                edges = {
                    line.split(":", 1)[0].strip()
                    for line in map_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line.strip()
                }
                aggregate.update(edges)
            record["runs"].append(
                {
                    "input": artifact(input_path),
                    "command": command,
                    "result": result,
                    "edges": len(edges),
                }
            )
        edge_path = output_dir / "edges.txt"
        edge_ids = aggregate
        record["coverage"] = {"uniqueEdges": len(aggregate)}
        record["tool"] = artifact(tool)
    else:
        profdata_tool = resolve_file(args.llvm_profdata, label="llvm-profdata", executable=True)
        cov_tool = resolve_file(args.llvm_cov, label="llvm-cov", executable=True)
        raw_files: list[Path] = []
        for index, input_path in enumerate(inputs):
            raw = output_dir / "profraw" / f"{index:08d}.profraw"
            raw.parent.mkdir(parents=True, exist_ok=True)
            env = os.environ.copy()
            env["LLVM_PROFILE_FILE"] = str(raw)
            command = coverage_target_command(profile, input_path)
            result = run_bounded_command(
                command,
                cwd=Path(profile["cwd"]),
                env=env,
                timeout_seconds=args.timeout_seconds,
                output_dir=output_dir / "commands" / f"{index:08d}",
                max_output_bytes=args.max_output_bytes,
            )
            if raw.is_file():
                raw_files.append(raw)
            record["runs"].append(
                {"input": artifact(input_path), "command": command, "result": result}
            )
        if not raw_files:
            raise FuzzerError("LLVM coverage run produced no .profraw files")
        merged = output_dir / "merged.profdata"
        input_list = output_dir / "profraw-inputs.txt"
        input_list.write_text(
            "\n".join(str(item) for item in raw_files) + "\n", encoding="utf-8"
        )
        merge = subprocess.run(
            [str(profdata_tool), "merge", "-sparse", f"--input-files={input_list}", "-o", str(merged)],
            check=False,
            capture_output=True,
            text=True,
            timeout=args.timeout_seconds,
        )
        if merge.returncode != 0:
            raise FuzzerError("llvm-profdata merge failed: " + merge.stderr[-4000:])
        export_command = [
            str(cov_tool),
            "export",
            str(target),
            f"-instr-profile={merged}",
        ]
        export_result = run_bounded_command(
            export_command,
            cwd=Path(profile["cwd"]),
            env=os.environ.copy(),
            timeout_seconds=args.timeout_seconds,
            output_dir=output_dir / "export-command",
            max_output_bytes=args.max_coverage_bytes,
        )
        if export_result["timedOut"] or export_result["returnCode"] != 0:
            raise FuzzerError("llvm-cov export failed")
        if export_result["stdout"].get("truncated") is True:
            raise FuzzerError("llvm-cov export exceeds --max-coverage-bytes")
        export_path = output_dir / "coverage.json"
        shutil.copyfile(export_result["stdout"]["path"], export_path)
        record["coverage"] = {
            "profrawFiles": len(raw_files),
            "merged": artifact(merged),
            "export": artifact(export_path),
            "exportCommand": export_result,
        }
        record["tools"] = {
            "llvmProfdata": artifact(profdata_tool),
            "llvmCov": artifact(cov_tool),
        }
        edge_ids = coverage_edge_ids_from_llvm(export_path)
        edge_path = output_dir / "edges.txt"
    record["endedAt"] = utc_now()
    finalize_coverage_metrics(root, args.name, record, edge_ids, edge_path)
    record["coverageHoles"] = record_coverage_holes(
        root, args.name, edge_ids, args.edge_universe, output_dir
    )
    record["status"] = "completed"
    record_path = output_dir / ("coverage.json" if args.mode == "afl-showmap" else "record.json")
    atomic_json(record_path, record)
    coverage_rows = profile.get("coverageRebuilds")
    if not isinstance(coverage_rows, list):
        coverage_rows = []
    coverage_rows.append(
        {
            "coverageId": coverage_id,
            "mode": args.mode,
            "record": str(record_path.relative_to(root)),
            "at": record["endedAt"],
        }
    )
    profile["coverageRebuilds"] = coverage_rows
    atomic_json(profile_path(root, args.name), profile)
    print(f"coverage rebuild: {coverage_id}")
    print(f"mode: {args.mode}; corpus inputs: {len(inputs)}")
    print(f"record: {output_dir.relative_to(root)}")
    return 0


def _escape_dict_bytes(raw: bytes) -> str:
    out: list[str] = []
    for byte in raw:
        if 32 <= byte <= 126 and byte not in (34, 92):
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def extract_dictionary_tokens(
    *,
    source_paths: Iterable[Path] = (),
    binary_path: Path | None = None,
    max_tokens: int = 256,
) -> list[bytes]:
    """Extract protocol tokens, comparison literals, and magic integer constants."""
    tokens: list[bytes] = []
    seen: set[bytes] = set()

    def _add(raw: bytes) -> None:
        if 2 <= len(raw) <= 64 and raw not in seen and len(tokens) < max_tokens:
            seen.add(raw)
            tokens.append(raw)

    source_suffixes = {
        ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rs", ".go", ".py", ".js", ".ts", ".java",
    }
    cmp_str_re = re.compile(
        r'(?:memcmp|strcmp|strncmp|strcasecmp|strstr|startswith|endswith|==|!=)\s*\([^;\n]{0,80}"([^"\\\r\n]{2,48})"'
    )
    quoted_re = re.compile(r'"([A-Za-z0-9_/:.+-]{2,32})"')
    hex_magic_re = re.compile(r"\b0[xX]([0-9a-fA-F]{4,16})[uUlL]*\b")
    fourcc_re = re.compile(r"'([A-Za-z0-9_!-]{2,4})'")

    for src in source_paths:
        files = [src] if src.is_file() else (sorted(src.rglob("*")) if src.is_dir() else [])
        for file_path in files:
            if not file_path.is_file() or file_path.suffix.lower() not in source_suffixes:
                continue
            if any(part in {".git", "node_modules", "target", "build", "__pycache__"} for part in file_path.parts):
                continue
            try:
                text = file_path.read_text(encoding="utf-8", errors="replace")[:512 * 1024]
            except OSError:
                continue
            for m in cmp_str_re.finditer(text):
                _add(m.group(1).encode("utf-8"))
            for m in hex_magic_re.finditer(text):
                val = int(m.group(1), 16)
                if val in {0, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF} or (val & (val - 1)) == 0:
                    continue
                width = 2 if val <= 0xFFFF else (4 if val <= 0xFFFFFFFF else 8)
                _add(val.to_bytes(width, "little"))
                _add(val.to_bytes(width, "big"))
            for m in fourcc_re.finditer(text):
                _add(m.group(1).encode("ascii"))
            for m in quoted_re.finditer(text):
                lit = m.group(1)
                if not lit.startswith("/") and not lit.endswith((".c", ".h", ".cc", ".cpp")):
                    _add(lit.encode("utf-8"))

    if binary_path and binary_path.is_file() and len(tokens) < max_tokens:
        strings_bin = shutil.which("strings")
        if strings_bin:
            completed = subprocess.run(
                [strings_bin, "-n", "4", str(binary_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            for line in completed.stdout.splitlines():
                candidate = line.strip()
                if 4 <= len(candidate) <= 24 and re.fullmatch(r"[A-Za-z0-9_/:.=-]+", candidate):
                    if any(skip in candidate.lower() for skip in ("asan", "ubsan", "glibc", "llvm", "gcc", "libc", "/usr/", "/lib/")):
                        continue
                    _add(candidate.encode("ascii"))
                    if len(tokens) >= max_tokens:
                        break
    return tokens


def generate_dictionary_file(
    root: Path,
    name: str,
    *,
    source_paths: list[Path] | None = None,
    include_binary: bool = True,
    max_tokens: int = 256,
) -> dict[str, Any]:
    profile = require_profile(root, name)
    binary = Path(profile["target"]["path"]) if include_binary else None
    tokens = extract_dictionary_tokens(
        source_paths=source_paths or [],
        binary_path=binary,
        max_tokens=max_tokens,
    )
    dict_path = profile_root(root, name) / "auto.dict"
    lines = [f'tok_{idx}="{_escape_dict_bytes(tok)}"' for idx, tok in enumerate(tokens)]
    dict_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    dict_art = artifact(dict_path)
    profile["dictionary"] = dict_art
    atomic_json(profile_path(root, name), profile)
    provenance = {
        "schemaVersion": 1,
        "producer": "krineon-auto-dictionary",
        "at": utc_now(),
        "profile": name,
        "tokenCount": len(tokens),
        "dictionary": dict_art,
        "sources": [str(p) for p in (source_paths or [])],
    }
    atomic_json(profile_root(root, name) / "dictionary-provenance.json", provenance)
    return provenance


def cmd_dict_generate(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    sources = [Path(s).expanduser().resolve() for s in (args.source or [])]
    record = generate_dictionary_file(
        root,
        args.name,
        source_paths=sources,
        include_binary=not args.no_binary_strings,
        max_tokens=args.max_tokens,
    )
    print(json.dumps(record, indent=2))
    return 0


def minimize_canonical_corpus(
    root: Path,
    name: str,
    *,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Minimize the canonical corpus while preserving edge coverage via -merge=1 or afl-cmin."""
    profile = require_profile(root, name)
    canonical = corpus_dir(root, name)
    before_files = [p for p in sorted(canonical.iterdir()) if p.is_file()]
    before_count = len(before_files)
    before_bytes = sum(p.stat().st_size for p in before_files)
    if before_count <= 1:
        return {
            "status": "skipped",
            "reason": "corpus already minimal",
            "beforeInputs": before_count,
            "afterInputs": before_count,
            "beforeBytes": before_bytes,
            "afterBytes": before_bytes,
        }
    engine = str(profile["engine"])
    target = str(profile["target"]["path"])
    min_id = run_id()
    work_dir = profile_root(root, name) / "minimization" / min_id
    merged_dir = work_dir / "merged"
    merged_dir.mkdir(parents=True, exist_ok=True)
    command: list[str] = []
    if engine in {"libfuzzer", "cargo-fuzz", "atheris", "jazzer"}:
        if engine == "atheris":
            command = [str(profile["engineBinary"]["path"]), target, "-merge=1", str(merged_dir), str(canonical)]
        elif engine == "jazzer":
            command = [str(profile["engineBinary"]["path"]), *profile.get("targetArgs", []), "-merge=1", str(merged_dir), str(canonical)]
        else:
            command = [target, "-merge=1", str(merged_dir), str(canonical)]
    elif engine == "aflpp":
        cmin = shutil.which("afl-cmin")
        if not cmin:
            return {"status": "unavailable", "reason": "afl-cmin is not installed", "beforeInputs": before_count, "afterInputs": before_count}
        command = [cmin, "-i", str(canonical), "-o", str(merged_dir), "--", target, *profile.get("targetArgs", [])]
    else:
        return {"status": "unsupported", "reason": f"corpus minimization unsupported for {engine}", "beforeInputs": before_count, "afterInputs": before_count}

    merge_env = os.environ.copy()
    merge_env.setdefault("LLVM_PROFILE_FILE", str(work_dir / ".merge-%p.profraw"))
    result = run_bounded_command(
        command,
        cwd=Path(profile["cwd"]),
        env=merge_env,
        timeout_seconds=timeout_seconds,
        output_dir=work_dir / "cmd",
        max_output_bytes=4 * 1024 * 1024,
    )
    minimized_files = [p for p in sorted(merged_dir.iterdir()) if p.is_file()]
    if result["timedOut"] or not minimized_files:
        return {
            "status": "failed",
            "command": command,
            "result": result,
            "beforeInputs": before_count,
            "afterInputs": before_count,
        }
    lock_path = profile_root(root, name) / ".corpus.lock"
    with lock_path.open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        for existing in list(canonical.iterdir()):
            if existing.is_file():
                existing.unlink()
        for keep in minimized_files:
            digest = sha256_file(keep)
            shutil.copyfile(keep, canonical / f"{digest}.bin")
    after_files = [p for p in sorted(canonical.iterdir()) if p.is_file()]
    record = {
        "schemaVersion": 1,
        "producer": "krineon-corpus-minimizer",
        "minimizationId": min_id,
        "at": utc_now(),
        "status": "completed",
        "engine": engine,
        "command": command,
        "beforeInputs": before_count,
        "afterInputs": len(after_files),
        "beforeBytes": before_bytes,
        "afterBytes": sum(p.stat().st_size for p in after_files),
    }
    atomic_json(work_dir / "corpus-minimization.json", record)
    return record


def cmd_corpus_minimize(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    record = minimize_canonical_corpus(root, args.name, timeout_seconds=args.timeout_seconds)
    print(json.dumps(record, indent=2))
    return 0


def synthesize_barrier_seeds(
    root: Path,
    name: str,
    *,
    coverage_export: Path,
    source_root: Path,
    max_barriers: int = 12,
    timeout_seconds: int = 15,
) -> dict[str, Any]:
    """Bridge uncovered llvm-cov branch barriers into Z3/SMT solved seeds injected into corpus/."""
    profile = require_profile(root, name)
    export_data = read_json(coverage_export)
    barriers = llvm_cov_branch_barriers(export_data, source_root.resolve())
    try:
        from .cpg_to_smt import build_query, extract_witness_from_c_source, run_z3
    except ImportError:
        from cpg_to_smt import build_query, extract_witness_from_c_source, run_z3

    z3_bin = shutil.which("z3")
    seed_dir = profile_root(root, name) / "smt-seeds" / run_id()
    seed_dir.mkdir(parents=True, exist_ok=True)
    generated: list[dict[str, Any]] = []
    added_count = 0

    for idx, barrier in enumerate(barriers[:max_barriers]):
        expr = str(barrier.get("expression") or "").strip()
        if not expr:
            continue
        rel_file = str(barrier.get("file") or "")
        src_path = (source_root.resolve() / rel_file).resolve()
        fn_name = barrier.get("enclosingFunction")
        missing_arm = str(barrier.get("missingArm") or "true")
        target_cond = expr if missing_arm == "true" else f"!({expr})"
        candidate_payloads: list[bytes] = []

        # 1. Direct string/magic literal extraction from memcmp/strcmp guards
        for lit in re.findall(r'"([^"\\]{2,32})"', expr):
            candidate_payloads.append(lit.encode("utf-8"))
        for hx in re.findall(r"\b0[xX]([0-9a-fA-F]{4,16})[uUlL]*\b", expr):
            val = int(hx, 16)
            width = 2 if val <= 0xFFFF else (4 if val <= 0xFFFFFFFF else 8)
            candidate_payloads.append(val.to_bytes(width, "little"))
            candidate_payloads.append(val.to_bytes(width, "big"))

        # 2. Full SMT path solve via cpg_to_smt + z3 when Z3 is available
        solved_model: dict[str, Any] | None = None
        if z3_bin and src_path.is_file():
            variables: list[dict[str, Any]] = []
            if fn_name and src_path.suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
                try:
                    extracted = extract_witness_from_c_source(src_path, str(fn_name))
                    variables = list(extracted.get("variables", []))
                except Exception:
                    variables = []
            if not variables:
                # Infer integer variables from guard identifiers
                kw_skip = {"true", "false", "NULL", "nullptr", "sizeof", "static_cast", "if", "and", "or", "not"}
                idents = sorted({tok for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", expr) if tok not in kw_skip})
                variables = [{"name": ident, "sort": "(_ BitVec 32)"} for ident in idents[:8]]
            if variables:
                try:
                    smt = build_query(
                        {
                            "variables": variables,
                            "branchConditions": [target_cond],
                        },
                        invariant_break=False,
                    )
                    res = run_z3(smt, z3_bin, timeout_seconds, [v["name"] for v in variables])
                    if res.get("verdict") == "sat" and isinstance(res.get("model"), dict):
                        solved_model = res["model"]
                        le_buf = bytearray()
                        be_buf = bytearray()
                        for v in variables:
                            vname = v["name"]
                            mval = solved_model.get(vname)
                            if isinstance(mval, int):
                                width = 8 if "64" in str(v.get("sort")) else (2 if "16" in str(v.get("sort")) else (1 if "8" in str(v.get("sort")) else 4))
                                packed_val = mval & ((1 << (width * 8)) - 1)
                                le_buf.extend(packed_val.to_bytes(width, "little"))
                                be_buf.extend(packed_val.to_bytes(width, "big"))
                        if le_buf:
                            candidate_payloads.append(bytes(le_buf))
                        if be_buf and bytes(be_buf) != bytes(le_buf):
                            candidate_payloads.append(bytes(be_buf))
                except Exception:
                    pass

        seed_files: list[str] = []
        for p_idx, payload in enumerate(candidate_payloads):
            if not payload or len(payload) > profile["maxInputBytes"]:
                continue
            seed_path = seed_dir / f"barrier-{idx:03d}-{p_idx:02d}.bin"
            seed_path.write_bytes(payload)
            digest, created = add_to_corpus(
                root,
                name,
                seed_path,
                max_input_bytes=profile["maxInputBytes"],
                provenance={
                    "kind": "smt-barrier-seed",
                    "barrierFile": rel_file,
                    "barrierLine": barrier.get("line"),
                    "expression": expr,
                    "missingArm": missing_arm,
                },
            )
            added_count += int(created)
            seed_files.append(digest)
        generated.append(
            {
                "file": rel_file,
                "line": barrier.get("line"),
                "expression": expr,
                "missingArm": missing_arm,
                "guardProvider": barrier.get("guardProvider"),
                "solvedModel": solved_model,
                "seedHashes": seed_files,
            }
        )

    summary = {
        "schemaVersion": 1,
        "producer": "krineon-smt-barrier-seeds",
        "at": utc_now(),
        "profile": name,
        "barriersAnalyzed": len(barriers[:max_barriers]),
        "totalBarriers": len(barriers),
        "newCorpusInputs": added_count,
        "results": generated,
    }
    atomic_json(seed_dir / "smt-seeds.json", summary)
    return summary


def cmd_smt_seeds(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    summary = synthesize_barrier_seeds(
        root,
        args.name,
        coverage_export=Path(args.coverage_export).expanduser().resolve(),
        source_root=Path(args.source_root).expanduser().resolve(),
        max_barriers=args.max_barriers,
        timeout_seconds=args.timeout_seconds,
    )
    print(json.dumps(summary, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign_dir)
    profile = require_profile(root, args.name)
    runs_root = profile_root(root, args.name) / "runs"
    runs = []
    if runs_root.is_dir():
        for path in sorted(runs_root.iterdir()):
            if path.is_dir() and (path / "run.json").is_file():
                run = read_json(path / "run.json")
                runs.append(
                    {
                        "launchId": run.get("launchId"),
                        "status": run.get("status"),
                        "summary": run.get("summary"),
                    }
                )
    payload = {
        "profile": profile,
        "corpusInputs": sum(1 for path in corpus_dir(root, args.name).iterdir() if path.is_file()),
        "runs": runs,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"profile: {args.name} ({profile['engine']})")
        print(f"corpus inputs: {payload['corpusInputs']}")
        print(f"runs: {len(runs)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    register = sub.add_parser("register", help="pin an external fuzzer and target")
    register.add_argument("campaign_dir")
    register.add_argument("name")
    register.add_argument("--engine", choices=ENGINES, required=True)
    register.add_argument("--engine-binary")
    register.add_argument("--target", required=True)
    register.add_argument("--revision", required=True)
    register.add_argument("--cwd")
    register.add_argument("--target-arg", action="append")
    register.add_argument("--engine-arg", action="append")
    register.add_argument(
        "--corpus-glob",
        action="append",
        help="version-specific run-directory corpus glob; repeatable",
    )
    register.add_argument(
        "--crash-glob",
        action="append",
        help="version-specific run-directory crash glob; repeatable",
    )
    register.add_argument("--dictionary")
    register.add_argument("--preinstrumented-kind", choices=INSTRUMENTATION_KINDS)
    register.add_argument("--instrumentation-evidence", action="append")
    register.add_argument("--max-input-bytes", type=int, default=16 * 1024 * 1024)
    register.add_argument("--note")
    register.add_argument("--replace", action="store_true")
    register.set_defaults(func=cmd_register)

    instrument = sub.add_parser("instrument", help="run and retain an instrumented build")
    instrument.add_argument("campaign_dir")
    instrument.add_argument("name")
    instrument.add_argument("--kind", choices=INSTRUMENTATION_KINDS, required=True)
    instrument.add_argument("--build-command-json", required=True)
    instrument.add_argument("--verify-command-json")
    instrument.add_argument("--verify-output-contains")
    instrument.add_argument("--cwd")
    instrument.add_argument("--env", action="append")
    instrument.add_argument("--timeout-seconds", type=int, default=3600)
    instrument.add_argument("--max-output-bytes", type=int, default=16 * 1024 * 1024)
    instrument.set_defaults(func=cmd_instrument)

    harvest = sub.add_parser("seed-harvest", help="deduplicate seeds from source tests and fixtures")
    harvest.add_argument("campaign_dir")
    harvest.add_argument("name")
    harvest.add_argument("--source", action="append", required=True)
    harvest.add_argument("--extension", action="append")
    harvest.add_argument("--max-files", type=int, default=100000)
    harvest.add_argument("--max-total-bytes", type=int, default=4 * 1024 * 1024 * 1024)
    harvest.set_defaults(func=cmd_seed_harvest)

    generate = sub.add_parser("structured-generate", help="run a grammar or structured seed generator")
    generate.add_argument("campaign_dir")
    generate.add_argument("name")
    generate.add_argument("--command-json", required=True)
    generate.add_argument("--count", type=int, default=100)
    generate.add_argument("--seed", type=int, default=0)
    generate.add_argument("--suffix", default=".bin")
    generate.add_argument("--cwd")
    generate.add_argument("--timeout-seconds", type=int, default=60)
    generate.add_argument("--max-output-bytes", type=int, default=1024 * 1024)
    generate.set_defaults(func=cmd_structured_generate)

    framework_generate = sub.add_parser(
        "framework-generate",
        help="generate semantic-equivalent JSON/URL/header/multipart/RSC/action/manifest inputs",
    )
    framework_generate.add_argument("campaign_dir")
    framework_generate.add_argument("name")
    framework_generate.add_argument("--spec", required=True)
    framework_generate.add_argument("--count", type=int, default=16)
    framework_generate.add_argument("--seed", type=int, default=1)
    framework_generate.add_argument("--timeout-seconds", type=int, default=120)
    framework_generate.add_argument("--max-output-bytes", type=int, default=4 * 1024 * 1024)
    framework_generate.set_defaults(func=cmd_framework_generate)

    launch = sub.add_parser("launch", help="launch native parallel workers and synchronize corpus")
    launch.add_argument("campaign_dir")
    launch.add_argument("name")
    launch.add_argument("--workers", type=int, default=max(1, os.cpu_count() or 1))
    launch.add_argument("--duration-seconds", type=int, default=3600)
    launch.add_argument("--sync-interval-seconds", type=float, default=30.0)
    launch.add_argument("--plateau-seconds", type=float, default=300.0)
    launch.add_argument("--max-output-bytes", type=int, default=16 * 1024 * 1024)
    launch.add_argument("--env", action="append")
    launch.add_argument("--forward-crashes", action="store_true")
    launch.add_argument(
        "--semantic-ir",
        help="campaign-relative semantic-ir.json used to select the next runtime action",
    )
    launch.add_argument(
        "--no-feedback-ingest",
        action="store_true",
        help="retain the feedback decision without adding its next task to the queue",
    )
    launch.set_defaults(func=cmd_launch)

    sync = sub.add_parser("sync", help="merge worker corpora and forward crash artifacts")
    sync.add_argument("campaign_dir")
    sync.add_argument("name")
    sync.add_argument("--run-id")
    sync.add_argument("--forward-crashes", action="store_true")
    sync.set_defaults(func=cmd_sync)

    coverage = sub.add_parser("coverage-rebuild", help="rebuild coverage from the canonical corpus")
    coverage.add_argument("campaign_dir")
    coverage.add_argument("name")
    coverage.add_argument("--mode", choices=("afl-showmap", "llvm"), required=True)
    coverage.add_argument("--tool", help="afl-showmap binary")
    coverage.add_argument("--llvm-profdata")
    coverage.add_argument("--llvm-cov")
    coverage.add_argument("--timeout-seconds", type=int, default=30)
    coverage.add_argument("--max-output-bytes", type=int, default=1024 * 1024)
    coverage.add_argument("--max-coverage-bytes", type=int, default=256 * 1024 * 1024)
    coverage.add_argument(
        "--edge-universe",
        help="JSON artifact listing instrumented edge IDs and labels for hole scheduling",
    )
    coverage.set_defaults(func=cmd_coverage_rebuild)

    status = sub.add_parser("status", help="show corpus and external fuzzer runs")
    status.add_argument("campaign_dir")
    status.add_argument("name")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    dict_gen = sub.add_parser("dict-generate", help="extract magic-byte and token dictionary from source/binary")
    dict_gen.add_argument("campaign_dir")
    dict_gen.add_argument("name")
    dict_gen.add_argument("--source", action="append")
    dict_gen.add_argument("--no-binary-strings", action="store_true")
    dict_gen.add_argument("--max-tokens", type=int, default=256)
    dict_gen.set_defaults(func=cmd_dict_generate)

    cmin = sub.add_parser("corpus-minimize", help="minimize canonical corpus via -merge=1 or afl-cmin")
    cmin.add_argument("campaign_dir")
    cmin.add_argument("name")
    cmin.add_argument("--timeout-seconds", type=int, default=120)
    cmin.set_defaults(func=cmd_corpus_minimize)

    smt_seeds = sub.add_parser("smt-seeds", help="solve uncovered llvm-cov branch barriers with Z3 into corpus seeds")
    smt_seeds.add_argument("campaign_dir")
    smt_seeds.add_argument("name")
    smt_seeds.add_argument("--coverage-export", required=True)
    smt_seeds.add_argument("--source-root", required=True)
    smt_seeds.add_argument("--max-barriers", type=int, default=12)
    smt_seeds.add_argument("--timeout-seconds", type=int, default=15)
    smt_seeds.set_defaults(func=cmd_smt_seeds)
    return parser


def validate_positive(args: argparse.Namespace) -> None:
    for name in (
        "max_input_bytes",
        "timeout_seconds",
        "max_output_bytes",
        "max_files",
        "max_total_bytes",
        "count",
        "workers",
        "duration_seconds",
        "sync_interval_seconds",
        "plateau_seconds",
        "max_coverage_bytes",
    ):
        if hasattr(args, name) and getattr(args, name) <= 0:
            raise FuzzerError(f"--{name.replace('_', '-')} must be positive")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate_positive(args)
        if args.command == "coverage-rebuild":
            if args.mode == "afl-showmap" and not args.tool:
                raise FuzzerError("--tool is required for afl-showmap coverage")
            if args.mode == "llvm" and (not args.llvm_profdata or not args.llvm_cov):
                raise FuzzerError("--llvm-profdata and --llvm-cov are required for LLVM coverage")
        return int(args.func(args))
    except (FuzzerError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
