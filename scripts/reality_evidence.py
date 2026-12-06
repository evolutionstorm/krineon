#!/usr/bin/env python3
"""Shared validators for executable Krineon reality attestations.

An attestation is useful only when its assertions can be recomputed from raw
process output, its recipe and target artifacts still hash to the recorded
values, and every case was launched as a distinct process. Chosen-PC
assertions are accepted only from an independently executed system debugger.
Target-authored stdout is never an authority for that claim.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any


SHA256_RE = re.compile(r"[0-9a-f]{64}")
SAFE_CASES = {"baseline", "negative", "positive"}
CHALLENGE_BOUND_ASSERTIONS = {
    "stdout-contains-challenge",
    "controlled-write",
    "controlled-pc",
    "controlled-read",
    "pointer-disclosure",
    "debugger-output-contains-challenge",
}


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def safe_campaign_path(root: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("artifact path is empty")
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"artifact path must be campaign-relative: {value}")
    candidate = (root / relative).resolve()
    candidate.relative_to(root.resolve())
    return candidate


def json_observation(stdout: bytes) -> dict[str, Any] | None:
    for raw in reversed(stdout.decode("utf-8", "replace").splitlines()):
        raw = raw.strip()
        if not raw:
            continue
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None


def integer_address(value: Any) -> int | None:
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]+", value):
        return int(value, 16)
    return None


def parse_asan_observation(stderr: bytes) -> dict[str, Any] | None:
    """Extract structured fault, region, shadow-byte, and lifecycle stack facts from ASan stderr."""
    text = stderr.decode("utf-8", "replace")
    header = re.search(
        r"==(\d+)==ERROR:\s*(AddressSanitizer|UndefinedBehaviorSanitizer|MemorySanitizer|ThreadSanitizer):\s*"
        r"([A-Za-z0-9_-]+)(?:\s+on\s+(?:unknown\s+)?address\s+(0x[0-9a-fA-F]+))?",
        text,
    )
    if header is None:
        return None
    target_pid = int(header.group(1))
    sanitizer = header.group(2)
    bug_class = header.group(3)
    fault_addr = integer_address(header.group(4)) if header.group(4) else None

    access = re.search(
        r"^(READ|WRITE)\s+of\s+size\s+(\d+)\s+at\s+(0x[0-9a-fA-F]+)",
        text,
        re.MULTILINE,
    )
    access_mode = access.group(1) if access else None
    access_size = int(access.group(2)) if access else None
    access_addr = integer_address(access.group(3)) if access else fault_addr

    region = re.search(
        r"(0x[0-9a-fA-F]+)\s+is\s+located\s+(\d+)\s+bytes\s+"
        r"(inside|to the right|to the left|after|before)\s+of\s+(\d+)-byte\s+region\s+"
        r"\[(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\)",
        text,
    )
    region_offset = int(region.group(2)) if region else None
    region_relation = region.group(3) if region else None
    region_size = int(region.group(4)) if region else None
    region_start = integer_address(region.group(5)) if region else None
    region_end = integer_address(region.group(6)) if region else None

    shadow_match = re.search(r"=>0x[0-9a-fA-F]+:[^\n]*\[([0-9a-fA-F]{2})\]", text)
    shadow_byte = shadow_match.group(1).lower() if shadow_match else None

    def _hash_section_frames(section_pattern: str) -> tuple[str | None, int]:
        sec = re.search(section_pattern, text, re.IGNORECASE)
        if sec is None:
            return None, 0
        frames: list[str] = []
        for line in text[sec.end():].splitlines():
            stripped = line.strip()
            if not stripped:
                if frames:
                    break
                continue
            if stripped.startswith("#"):
                # Normalize runtime ASLR hex addresses while retaining symbol/file identity
                normalized = re.sub(r"^#(\d+)\s+0x[0-9a-fA-F]+\s*", r"#\1 ", stripped)
                frames.append(normalized)
            elif frames:
                break
        if not frames:
            return None, 0
        return sha256_bytes("\n".join(frames).encode("utf-8")), len(frames)

    free_hash, free_count = _hash_section_frames(r"freed by thread [^\n]* here:")
    alloc_hash, alloc_count = _hash_section_frames(r"(?:previously )?allocated by thread [^\n]* here:")

    return {
        "source": "asan-stderr",
        "sanitizer": sanitizer,
        "targetPid": target_pid,
        "bugClass": bug_class,
        "accessMode": access_mode,
        "accessSize": access_size,
        "address": access_addr if access_addr is not None else fault_addr,
        "regionOffset": region_offset,
        "regionRelation": region_relation,
        "regionSize": region_size,
        "regionStart": region_start,
        "regionEnd": region_end,
        "shadowByte": shadow_byte,
        "freeStackSha256": free_hash,
        "freeFrameCount": free_count,
        "allocationStackSha256": alloc_hash,
        "allocationFrameCount": alloc_count,
    }


def _extract_debugger_memory_and_registers(text: str, kind: str) -> dict[str, Any]:
    memory_hex_blobs: list[str] = []
    snapshots_by_addr: dict[int, list[str]] = {}
    observed_addresses: set[int] = set()
    register_hex_blobs: list[str] = []

    for line in text.splitlines():
        # GDB examine format: `0x506000000020: 0x41 0x42 ...` or `0x7fff...: 0x4847464544434241`
        gdb_mem = re.match(
            r"^\s*(0x[0-9a-fA-F]+)(?:\s+<[^>]+>)?:\s+((?:0x[0-9a-fA-F]+\s*)+)$",
            line,
        )
        if gdb_mem:
            base = int(gdb_mem.group(1), 16)
            observed_addresses.add(base)
            units = re.findall(r"0x([0-9a-fA-F]+)", gdb_mem.group(2))
            if units:
                le_parts: list[str] = []
                be_parts: list[str] = []
                for unit in units:
                    u = unit.lower()
                    if len(u) % 2 == 1:
                        u = "0" + u
                    be_parts.append(u)
                    raw_b = bytes.fromhex(u)
                    # Multi-byte GDB words (x/wx, x/gx) are printed as target-endian integer values;
                    # reverse to recover native little-endian memory byte order alongside big-endian.
                    le_parts.append(raw_b[::-1].hex() if len(raw_b) in {2, 4, 8} else u)
                be_hex = "".join(be_parts)
                le_hex = "".join(le_parts)
                memory_hex_blobs.append(be_hex)
                if le_hex != be_hex:
                    memory_hex_blobs.append(le_hex)
                snapshots_by_addr.setdefault(base, []).append(le_hex if len(units[0]) > 2 else be_hex)
            continue

        # LLDB `memory read` format: `0x100004000: 41 42 43 44 45 46 47 48  ABCDEFGH`
        lldb_mem = re.match(
            r"^\s*(0x[0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)",
            line,
        )
        if lldb_mem:
            base = int(lldb_mem.group(1), 16)
            observed_addresses.add(base)
            hex_seq = "".join(re.findall(r"[0-9a-fA-F]{2}", lldb_mem.group(2))).lower()
            if hex_seq:
                memory_hex_blobs.append(hex_seq)
                snapshots_by_addr.setdefault(base, []).append(hex_seq)

    # Concatenate contiguous multi-line byte dumps so >8-byte challenges across 2 GDB lines match seamlessly
    if memory_hex_blobs:
        memory_hex_blobs.append("".join(memory_hex_blobs))

    reg_pattern = (
        r"^\s*(?:r[a-z0-9]{1,3}|e[a-z]{2}|x\d+|w\d+)\s+0x([0-9a-fA-F]+)\b"
        if kind == "gdb"
        else r"\b(?:r[a-z0-9]{1,3}|e[a-z]{2}|x\d+|w\d+)\s*=\s*0x([0-9a-fA-F]+)\b"
    )
    for raw_reg in re.findall(reg_pattern, text, re.MULTILINE):
        val = int(raw_reg, 16)
        if val > 0:
            observed_addresses.add(val)
        for byte_width in (8, 4):
            if val < (1 << (byte_width * 8)):
                register_hex_blobs.append(val.to_bytes(byte_width, "little").hex())
                register_hex_blobs.append(val.to_bytes(byte_width, "big").hex())

    sig_match = re.search(
        r"(?:Program received signal\s+(SIG[A-Z0-9]+)|stop reason = signal\s+(SIG[A-Z0-9]+)|stop reason = (EXC_[A-Z_]+))",
        text,
    )
    crashed_signal = next((g for g in sig_match.groups() if g), None) if sig_match else None

    return {
        "memoryHexBlobs": memory_hex_blobs,
        "snapshotsByAddress": snapshots_by_addr,
        "observedAddresses": sorted(observed_addresses),
        "registerHexBlobs": register_hex_blobs,
        "crashedSignal": crashed_signal,
    }


def parse_debugger_observation(value: bytes, kind: str) -> dict[str, Any] | None:
    """Parse a target PID and, when present, PC/memory/register state from GDB or LLDB output.

    General debugger observers may stop at a watchpoint or print state without
    emitting a program-counter register.  A target PID is still mandatory so
    the transcript remains bound to the launched inferior.  ``controlled-pc``
    separately requires ``observedHex``.
    """

    text = value.decode("utf-8", "replace")
    if kind == "gdb":
        inferior_matches = re.findall(
            r"(?:^\*\s+\d+\s+process\s+(\d+)|\[Inferior\s+\d+\s+\(process\s+(\d+)\))",
            text,
            re.MULTILINE,
        )
        pid_matches = [m[0] or m[1] for m in inferior_matches if m[0] or m[1]]
        if not pid_matches:
            pid_matches = re.findall(
                r"(?<!child\s)(?:process|LWP|KRINEON_TARGET_PID=)\s*(\d+)",
                text,
                re.IGNORECASE,
            )
        pc_matches = re.findall(
            r"^\s*(?:pc|rip|eip)\s+0x([0-9a-fA-F]+)\b",
            text,
            re.MULTILINE,
        )
        exited_normally = "exited normally" in text
        exit_matches = re.findall(r"exited with code\s+([0-7]+)", text)
    elif kind == "lldb":
        pid_matches = re.findall(r"(?:Process\s+|KRINEON_TARGET_PID=)(\d+)", text)
        pc_matches = re.findall(
            r"\b(?:pc|rip|eip)\s*=\s*0x([0-9a-fA-F]+)\b", text
        )
        exited_normally = False
        exit_matches = re.findall(r"exited with status\s*=\s*(-?\d+)", text)
    else:
        return None
    if not pid_matches:
        return None
    extra = _extract_debugger_memory_and_registers(text, kind)
    observation: dict[str, Any] = {
        "source": "trusted-debugger",
        "kind": kind,
        "targetPid": int(pid_matches[-1]),
        "outputSha256": sha256_bytes(value),
        # Used only while assertions are evaluated.  Attestations retain the
        # transcript in a hash-bound artifact rather than embedding it here.
        "rawBytes": value,
        **extra,
    }
    if pc_matches:
        observation["observedHex"] = pc_matches[-1].lower().lstrip("0") or "0"
    if exited_normally:
        observation["targetReturnCode"] = 0
    elif exit_matches:
        observation["targetReturnCode"] = int(
            exit_matches[-1], 8 if kind == "gdb" else 10
        )
    return observation


TRUSTED_SYSTEM_DEBUGGER_PREFIXES = (
    Path("/usr/bin"),
    Path("/bin"),
    Path("/usr/local/bin"),
    Path("/opt/homebrew/bin"),
    Path("/nix/store"),
    Path("/Library/Developer/CommandLineTools/usr/bin"),
    Path("/Applications/Xcode.app/Contents/Developer/usr/bin"),
)
_KV_SWITCH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=")


def _host_pinned_debugger_allowlist(root: Path) -> dict[str, dict[str, str]]:
    """Load optional host/verifier-configured pinned debugger allowlist."""
    cfg_raw = os.environ.get("KRINEON_TRUSTED_DEBUGGER_ALLOWLIST", "").strip()
    if not cfg_raw:
        return {}
    try:
        cfg_path = Path(cfg_raw).expanduser().resolve(strict=True)
    except OSError:
        return {}
    try:
        cfg_path.relative_to(root.resolve())
        return {}
    except ValueError:
        pass
    if os.name == "posix":
        st = cfg_path.stat()
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return {}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    pinned: dict[str, dict[str, str]] = {}
    for kind, entry in data.items():
        if (
            kind in {"gdb", "lldb"}
            and isinstance(entry, dict)
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha256"), str)
            and SHA256_RE.fullmatch(entry["sha256"])
        ):
            pinned[kind] = {
                "path": str(Path(entry["path"]).expanduser().resolve()),
                "sha256": entry["sha256"].lower(),
            }
    return pinned


def trusted_debugger_binary(root: Path, path: Path, kind: str) -> tuple[bool, str]:
    """Require an immutable host/system debugger or host-pinned SHA-256 allowlist entry.

    User-owned binaries in writable directories (such as `/tmp`, `$HOME`, or the
    campaign directory) are never trusted as independent observers, even if
    owned by `os.geteuid()`.
    """
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root.resolve())
        return False, "debugger is inside the worker-controlled campaign"
    except ValueError:
        pass
    except OSError as error:
        return False, f"debugger is unavailable: {error}"
    if kind not in {"gdb", "lldb"} or resolved.name not in {kind, kind + ".exe"}:
        return False, "debugger kind and executable name disagree"
    if not resolved.is_file():
        return False, "debugger is not a regular file"

    metadata = resolved.stat()
    if os.name == "posix" and (metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        return False, "debugger is group- or world-writable"

    # 1. Explicit host-pinned SHA-256 allowlist (must live outside campaign)
    pinned = _host_pinned_debugger_allowlist(root).get(kind)
    if pinned is not None:
        if str(resolved) == pinned["path"] and sha256_file(resolved) == pinned["sha256"]:
            return True, "trusted host-pinned debugger"
        return False, "debugger does not match host-pinned allowlist path/sha256"

    # 2. Reject temporary and home directories outright
    for forbidden_root in (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")):
        try:
            resolved.relative_to(forbidden_root.resolve())
            return False, f"debugger resides in temporary directory {forbidden_root}"
        except (ValueError, OSError):
            pass
    try:
        home_dir = Path.home().resolve()
        resolved.relative_to(home_dir)
        return False, "debugger resides inside user home directory"
    except (ValueError, OSError):
        pass

    # 3. Require an immutable system installation prefix
    under_system_prefix = False
    matched_prefix: Path | None = None
    for prefix in TRUSTED_SYSTEM_DEBUGGER_PREFIXES:
        try:
            resolved.relative_to(prefix.resolve())
            under_system_prefix = True
            matched_prefix = prefix
            break
        except (ValueError, OSError):
            continue
    if not under_system_prefix:
        return False, "debugger is outside immutable system installation prefixes"

    trust_reason = "trusted immutable system debugger"
    if os.name == "posix":
        parent_metadata = resolved.parent.stat()
        if parent_metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False, "debugger parent directory is group- or world-writable"
        # Accept root-owned system binaries, or rootless/user-namespace mapped
        # immutable system trees (e.g. overflow UID 65534 matching parent dir),
        # or macOS Homebrew under /opt/homebrew/bin (explicit system prefix).
        mapped_system_owner = (
            metadata.st_uid == parent_metadata.st_uid
            and (metadata.st_uid != os.geteuid() or os.geteuid() == 0)
        )
        homebrew_prefix = matched_prefix == Path("/opt/homebrew/bin")
        if metadata.st_uid == 0:
            trust_reason = "trusted administrator-owned system debugger"
        elif mapped_system_owner:
            trust_reason = "trusted immutable installation with mapped system owner"
        elif homebrew_prefix and metadata.st_uid == parent_metadata.st_uid:
            trust_reason = "trusted immutable homebrew system debugger"
        else:
            return False, (
                f"debugger owner UID {metadata.st_uid} is not root or an immutable "
                "system installation owner"
            )
    return True, trust_reason


def _normalize_case_executable(root: Path, raw_cmd0: str) -> str:
    candidate = Path(raw_cmd0)
    if candidate.is_absolute():
        return str(candidate.resolve())
    if "/" in raw_cmd0:
        try:
            return str(safe_campaign_path(root, raw_cmd0))
        except ValueError:
            return raw_cmd0
    return raw_cmd0


def validate_counterfactual_case_equivalence(
    root: Path,
    recipe: dict[str, Any],
) -> list[str]:
    """Ensure baseline, negative, and positive invoke the exact same command skeleton.

    Prevents recipes from passing different helper scripts, extra arguments, or
    mode flags (e.g. `--mode=noop` vs `--mode=echo`) across control and positive
    cases, and forbids `{challengeHex}` in debugger-observed command argv.
    """
    errors: list[str] = []
    cases = recipe.get("cases")
    if not isinstance(cases, list):
        return ["cases:invalid"]
    by_name = {
        str(case.get("name")): case
        for case in cases
        if isinstance(case, dict) and str(case.get("name")) in SAFE_CASES
    }
    if set(by_name) != SAFE_CASES:
        return ["cases:baseline-negative-positive-exact"]

    subject_index = recipe.get("subjectArgvIndex")
    if not isinstance(subject_index, int) or subject_index < 0:
        subject_index = 0

    cwds: set[str] = set()
    executables: set[str] = set()
    subject_tokens: set[str] = set()
    lengths: set[int] = set()
    commands: dict[str, list[str]] = {}

    for name in sorted(SAFE_CASES):
        case = by_name[name]
        cwds.add(str(case.get("cwd") or "."))
        cmd = case.get("command")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(t, str) and t for t in cmd):
            errors.append(f"cases.{name}:invalid-command")
            continue
        commands[name] = cmd
        lengths.add(len(cmd))
        executables.add(_normalize_case_executable(root, cmd[0]))
        if subject_index < len(cmd):
            subject_tokens.add(cmd[subject_index])

        observer = case.get("observer")
        if isinstance(observer, dict) and observer.get("kind") == "debugger":
            if observer.get("path") is not None:
                errors.append(f"cases.{name}:observer-path-forbidden")
            if any("{challengeHex}" in token for token in cmd):
                errors.append(f"cases.{name}:debugger-argv-challenge-forbidden")

    if len(cwds) > 1:
        errors.append("cases:divergent-cwd")
    if len(executables) > 1:
        errors.append("cases:divergent-executable")
    if len(subject_tokens) > 1:
        errors.append("cases:divergent-subject-arg")
    if len(lengths) > 1:
        errors.append("cases:divergent-argv-length")

    if len(commands) == 3 and len(lengths) == 1:
        arity = next(iter(lengths))
        ordered_cmds = [commands["baseline"], commands["negative"], commands["positive"]]
        varying_positional_slots = 0
        flag_value_indices: set[int] = set()
        for idx in range(arity):
            tokens_at_idx = [cmd[idx] for cmd in ordered_cmds]
            is_flag = any(tok.startswith("-") for tok in tokens_at_idx)
            is_kv_switch = any(bool(_KV_SWITCH_RE.match(tok)) for tok in tokens_at_idx)
            if is_flag:
                if len(set(tokens_at_idx)) > 1:
                    errors.append(f"cases:divergent-flag-at-{idx}")
                # If flag has no inline `=`, its immediate operand must also match
                if idx + 1 < arity and all("=" not in tok for tok in tokens_at_idx):
                    flag_value_indices.add(idx + 1)
            elif is_kv_switch:
                if len(set(tokens_at_idx)) > 1:
                    errors.append(f"cases:divergent-mode-switch-at-{idx}")
            elif idx in flag_value_indices:
                if len(set(tokens_at_idx)) > 1:
                    errors.append(f"cases:divergent-flag-value-at-{idx}")
            elif idx > subject_index and len(set(tokens_at_idx)) > 1:
                varying_positional_slots += 1
        if varying_positional_slots > 1:
            errors.append("cases:divergent-positional-argv")

    return list(dict.fromkeys(errors))


def _allocation(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    address = integer_address(value.get("address"))
    size = value.get("size")
    allocation_id = value.get("allocationId")
    generation = value.get("generation")
    stack_hash = value.get("allocationStackSha256")
    if (
        address is None
        or not isinstance(size, int)
        or size <= 0
        or not isinstance(allocation_id, str)
        or not allocation_id
        or not isinstance(generation, (str, int))
        or not isinstance(stack_hash, str)
        or not SHA256_RE.fullmatch(stack_hash)
    ):
        return None
    return {
        "address": address,
        "size": size,
        "allocationId": allocation_id,
        "generation": str(generation),
        "allocationStackSha256": stack_hash,
    }


def evaluate_assertion(
    assertion: dict[str, Any],
    *,
    return_code: int | None,
    process_id: int,
    challenge_hex: str,
    stdout: bytes,
    stderr: bytes,
    trusted_observer: dict[str, Any] | None = None,
    asan_log: bytes = b"",
) -> tuple[bool, dict[str, Any]]:
    """Recompute one assertion from raw process observations."""

    kind = str(assertion.get("kind") or "")
    if kind == "exit-code":
        expected = int(assertion.get("equals"))
        return return_code == expected, {"expected": expected, "actual": return_code}
    if kind in {"stdout-contains", "stdout-not-contains"}:
        needle = str(assertion.get("value") or "").encode()
        present = bool(needle) and needle in stdout
        matched = present if kind == "stdout-contains" else not present
        return matched, {"needleSha256": sha256_bytes(needle), "present": present}
    if kind in {"stdout-contains-challenge", "stdout-not-contains-challenge"}:
        present = challenge_hex.encode("ascii") in stdout
        matched = present if kind == "stdout-contains-challenge" else not present
        return matched, {"challengePresent": present}

    if kind in {
        "debugger-output-contains",
        "debugger-output-not-contains",
        "debugger-output-contains-challenge",
        "debugger-output-not-contains-challenge",
    }:
        if (
            not isinstance(trusted_observer, dict)
            or trusted_observer.get("source") != "trusted-debugger"
            or not isinstance(trusted_observer.get("rawBytes"), bytes)
        ):
            return False, {
                "error": f"{kind} requires retained trusted debugger output"
            }
        if trusted_observer.get("targetPid") != process_id:
            return False, {
                "error": "debugger target PID does not identify the launched subject",
                "targetPid": trusted_observer.get("targetPid"),
                "launchedPid": process_id,
            }
        raw = trusted_observer["rawBytes"]
        challenge_kind = "-challenge" in kind
        needle = (
            challenge_hex.encode("ascii")
            if challenge_kind
            else str(assertion.get("value") or "").encode()
        )
        present = bool(needle) and needle in raw
        matched = present if "not-contains" not in kind else not present
        observed = {
            "observer": trusted_observer.get("kind"),
            "targetPid": process_id,
            "outputSha256": sha256_bytes(raw),
            "present": present,
        }
        if challenge_kind:
            observed["challengePresent"] = present
        else:
            observed["needleSha256"] = sha256_bytes(needle)
        return matched, observed

    if kind == "controlled-pc":
        if not isinstance(trusted_observer, dict) or trusted_observer.get("source") != "trusted-debugger":
            return False, {
                "error": "controlled-pc requires independently parsed trusted debugger output"
            }
        if trusted_observer.get("targetPid") != process_id:
            return False, {
                "error": "debugger target PID does not identify the launched subject",
                "targetPid": trusted_observer.get("targetPid"),
                "launchedPid": process_id,
            }
        if "observedHex" not in trusted_observer:
            return False, {"error": "trusted debugger output contains no PC register"}
        if not trusted_observer.get("crashedSignal"):
            return False, {
                "error": "controlled-pc requires a debugger-observed crash signal"
            }
        observed = str(trusted_observer.get("observedHex") or "").lower().lstrip("0") or "0"
        expected = challenge_hex.lower().lstrip("0") or "0"
        matched = observed == expected
        return matched, {
            "observer": trusted_observer.get("kind"),
            "observedHex": observed,
            "challengeHex": expected,
            "targetPid": process_id,
            "crashedSignal": trusted_observer.get("crashedSignal"),
        }

    return _evaluate_native_sanitizer_or_debugger_assertion(
        assertion,
        return_code=return_code,
        process_id=process_id,
        challenge_hex=challenge_hex,
        stdout=stdout,
        stderr=stderr,
        trusted_observer=trusted_observer,
        asan_log=asan_log,
    )


def _challenge_in_debugger(
    trusted_observer: dict[str, Any] | None,
    challenge_lower: str,
    *,
    access_size: int | None = None,
) -> tuple[bool, str]:
    if not isinstance(trusted_observer, dict):
        return False, ""
    candidates = [challenge_lower]
    if isinstance(access_size, int) and access_size >= 8 and len(challenge_lower) > access_size * 2:
        candidates.append(challenge_lower[: access_size * 2])
    for needle in candidates:
        for blob in trusted_observer.get("memoryHexBlobs", []):
            if needle in str(blob).lower():
                return True, "debugger-memory"
        for blob in trusted_observer.get("registerHexBlobs", []):
            if needle in str(blob).lower():
                return True, "debugger-register"
    return False, ""


def _challenge_at_fault_address(
    trusted_observer: dict[str, Any] | None,
    address: int,
    challenge_lower: str,
    *,
    access_size: int | None = None,
) -> tuple[bool, str]:
    """Require chosen bytes in a snapshot rooted at the reported fault address."""

    if not isinstance(trusted_observer, dict):
        return False, ""
    snapshots = trusted_observer.get("snapshotsByAddress", {})
    if not isinstance(snapshots, dict):
        return False, ""
    values = snapshots.get(address)
    if values is None:
        values = snapshots.get(str(address))
    if values is None:
        values = snapshots.get(hex(address))
    if not isinstance(values, list):
        return False, ""
    expected = challenge_lower
    if isinstance(access_size, int) and access_size > 0:
        expected = expected[: access_size * 2]
    return any(str(value).lower().startswith(expected) for value in values), (
        "debugger-fault-address" if values else ""
    )


def _evaluate_native_sanitizer_or_debugger_assertion(
    assertion: dict[str, Any],
    *,
    return_code: int | None,
    process_id: int,
    challenge_hex: str,
    stdout: bytes,
    stderr: bytes,
    trusted_observer: dict[str, Any] | None,
    asan_log: bytes = b"",
) -> tuple[bool, dict[str, Any]]:
    """Evaluate memory/disclosure assertions strictly from isolated ASan log + trusted debugger."""
    kind = str(assertion.get("kind") or "")
    challenge_lower = challenge_hex.lower()
    try:
        challenge_bytes = bytes.fromhex(challenge_lower)
    except ValueError:
        return False, {"error": "challengeHex is not valid hexadecimal"}

    if trusted_observer is not None:
        if trusted_observer.get("source") != "trusted-debugger":
            return False, {"error": "untrusted observer supplied"}
        if trusted_observer.get("targetPid") != process_id:
            return False, {
                "error": "debugger target PID does not identify the launched subject",
                "targetPid": trusted_observer.get("targetPid"),
                "launchedPid": process_id,
            }

    # Parse ASan strictly from Verifier-private `ASAN_OPTIONS=log_path` file
    # (never raw target `stderr`) to prevent stderr-echo spoofing.
    asan = parse_asan_observation(asan_log) if asan_log else None
    if asan is not None:
        asan["source"] = "asan-private-log"
    if asan is not None and asan.get("targetPid") != process_id:
        return False, {
            "error": "ASan report PID does not identify the launched process",
            "asanPid": asan.get("targetPid"),
            "launchedPid": process_id,
        }

    debugger_crashed = bool(
        isinstance(trusted_observer, dict) and trusted_observer.get("crashedSignal")
    )
    effective_rc = (
        return_code
        if return_code is not None
        else (trusted_observer.get("targetReturnCode") if isinstance(trusted_observer, dict) else None)
    )
    if asan is not None and effective_rc == 0 and not debugger_crashed:
        return False, {"error": "ASan report conflicts with clean exit code 0"}

    if kind == "no-memory-write":
        clean_exit = effective_rc == 0 and asan is None and not debugger_crashed
        dbg_has_challenge, _ = _challenge_in_debugger(trusted_observer, challenge_lower)
        write_observed = not clean_exit or (
            asan is not None and asan.get("accessMode") == "WRITE"
        ) or dbg_has_challenge
        return not write_observed, {
            "writeObserved": write_observed,
            "observerSource": "native-clean-exit",
            "returnCode": effective_rc,
        }

    if kind == "no-memory-read":
        leaked_in_stdout = (
            challenge_bytes in stdout or challenge_lower.encode("ascii") in stdout.lower()
        )
        dbg_has_challenge, _ = _challenge_in_debugger(trusted_observer, challenge_lower)
        clean_exit = effective_rc == 0 and asan is None and not debugger_crashed
        read_observed = not clean_exit or leaked_in_stdout or dbg_has_challenge
        return not read_observed, {
            "readObserved": read_observed,
            "observerSource": "native-clean-exit",
            "returnCode": effective_rc,
        }

    if kind == "no-pointer-disclosure":
        leaked_in_stdout = (
            challenge_bytes in stdout or challenge_lower.encode("ascii") in stdout.lower()
        )
        dbg_has_challenge, _ = _challenge_in_debugger(trusted_observer, challenge_lower)
        clean_exit = effective_rc == 0 and asan is None and not debugger_crashed
        disclosed = not clean_exit or leaked_in_stdout or dbg_has_challenge
        return not disclosed, {
            "pointerDisclosed": disclosed,
            "observerSource": "native-clean-exit",
            "returnCode": effective_rc,
        }

    if kind == "controlled-write":
        claim = str(assertion.get("claim") or "controlled-write")
        if asan is None and trusted_observer is None:
            return False, {
                "error": "controlled-write requires out-of-band ASan private log or trusted debugger telemetry"
            }
        dbg_matched = False
        dbg_locus = ""

        # Case 1: AddressSanitizer WRITE report + trusted debugger verification of chosen challenge bytes
        if asan is not None:
            if asan.get("accessMode") != "WRITE":
                return False, {"error": "ASan fault is not a memory WRITE", "asan": asan}
            addr = asan.get("address")
            if not isinstance(addr, int):
                return False, {"error": "ASan report lacks fault address"}
            dbg_matched, dbg_locus = _challenge_at_fault_address(
                trusted_observer,
                addr,
                challenge_lower,
                access_size=asan.get("accessSize"),
            )
            reg_start = asan.get("regionStart")
            reg_end = asan.get("regionEnd")
            if claim == "uaf-write":
                uaf_classes = {
                    "heap-use-after-free",
                    "stack-use-after-return",
                    "stack-use-after-scope",
                    "container-overflow",
                }
                bounds_ok = (
                    asan.get("bugClass") in uaf_classes
                    and isinstance(reg_start, int)
                    and isinstance(reg_end, int)
                    and reg_start <= addr < reg_end
                )
                identity_ok = bool(
                    asan.get("bugClass") == "heap-use-after-free"
                    and asan.get("shadowByte") == "fd"
                    and asan.get("allocationStackSha256")
                    and asan.get("freeStackSha256")
                    and asan.get("allocationStackSha256") != asan.get("freeStackSha256")
                )
            else:
                bounds_ok = True
                identity_ok = True
            bytes_ok = dbg_matched
            return bounds_ok and bytes_ok and identity_ok, {
                "claim": claim,
                "observerSource": f"asan+{dbg_locus or 'no-debugger'}",
                "boundsMatched": bounds_ok,
                "chosenBytesMatched": bytes_ok,
                "allocationIdentityMatched": identity_ok,
                "writeAddress": addr,
                "regionStart": reg_start,
                "regionEnd": reg_end,
                "asanBugClass": asan.get("bugClass"),
                "asanShadowByte": asan.get("shadowByte"),
                "allocationStackSha256": asan.get("allocationStackSha256"),
                "freeStackSha256": asan.get("freeStackSha256"),
                "challengeHex": challenge_lower,
            }

        # Case 2: Pure trusted debugger before/after memory snapshots at the same target address
        snapshots_map = (
            trusted_observer.get("snapshotsByAddress", {})
            if isinstance(trusted_observer, dict)
            else {}
        )
        for snap_addr, snaps in snapshots_map.items():
            if len(snaps) >= 2 and challenge_lower in snaps[-1] and challenge_lower not in snaps[0]:
                # A debugger transcript cannot establish allocation identity.  UAF
                # verification requires the allocator-specific ASan evidence above.
                identity_ok = claim != "uaf-write"
                return identity_ok, {
                    "claim": claim,
                    "observerSource": "trusted-debugger-memory-snapshots",
                    "boundsMatched": True,
                    "chosenBytesMatched": True,
                    "allocationIdentityMatched": identity_ok,
                    "writeAddress": snap_addr,
                    "beforeHex": snaps[0][: len(challenge_lower)],
                    "afterHex": challenge_lower,
                    "challengeHex": challenge_lower,
                }
        return False, {"error": "trusted debugger did not observe before!=after challenge write"}

    if kind in {"controlled-read", "pointer-disclosure"}:
        if asan is None and trusted_observer is None:
            return False, {
                "error": f"{kind} requires out-of-band ASan private log or trusted debugger telemetry"
            }
        in_stdout_raw = challenge_bytes in stdout
        in_stdout_hex = challenge_lower.encode("ascii") in stdout.lower()
        dbg_matched, dbg_locus = _challenge_in_debugger(
            trusted_observer,
            challenge_lower,
            access_size=asan.get("accessSize") if isinstance(asan, dict) else None,
        )
        if not (in_stdout_raw or in_stdout_hex or dbg_matched):
            return False, {"error": "disclosed output/debugger state did not contain challenge canary"}

        challenge_ok = True
        read_addr = asan.get("address") if isinstance(asan, dict) else None
        bounds_ok = True
        if isinstance(asan, dict):
            bounds_ok = asan.get("accessMode") == "READ"
        pointer_ok = True
        pointer_value = None
        if kind == "pointer-disclosure":
            pointer_size = int(assertion.get("pointerBytes", 8))
            if pointer_size not in {4, 8}:
                return False, {"error": "pointerBytes must be 4 or 8"}
            candidate_ptrs: list[int] = []
            if isinstance(asan, dict):
                for key in ("regionStart", "address"):
                    if isinstance(asan.get(key), int):
                        candidate_ptrs.append(int(asan[key]))
            if isinstance(trusted_observer, dict):
                candidate_ptrs.extend(
                    int(a) for a in trusted_observer.get("observedAddresses", []) if int(a) >= 0x1000
                )
            pointer_ok = False
            for cand in candidate_ptrs:
                if cand >= (1 << (pointer_size * 8)):
                    continue
                le_ptr = cand.to_bytes(pointer_size, "little")
                be_ptr = cand.to_bytes(pointer_size, "big")
                hex_ptr = f"{cand:x}".encode("ascii")
                if le_ptr in stdout or be_ptr in stdout or hex_ptr in stdout.lower():
                    pointer_ok = True
                    pointer_value = cand
                    break
        return challenge_ok and bounds_ok and pointer_ok, {
            "claim": kind,
            "observerSource": (
                "stdout-raw-disclosure"
                if (in_stdout_raw or in_stdout_hex)
                else f"asan+{dbg_locus}"
            ),
            "challengeCanaryMatched": challenge_ok,
            "boundsMatched": bounds_ok,
            "pointerMatched": pointer_ok,
            "pointerValue": pointer_value,
            "readAddress": read_addr,
            "disclosedBytesSha256": sha256_bytes(stdout if (in_stdout_raw or in_stdout_hex) else trusted_observer["rawBytes"]),
            "challengeHex": challenge_lower,
        }

    return False, {"error": f"unsupported assertion kind: {kind}"}


def validate_attestation(
    root: Path,
    attestation_path: Path,
    *,
    expected_finding_id: str | None = None,
    expected_worker_id: str | None = None,
    expected_role: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    root = root.resolve()
    attestation_path = attestation_path.resolve()
    try:
        attestation_path.relative_to(root)
    except ValueError:
        return {"passed": False, "errors": ["attestation:outside-campaign"]}
    try:
        record = read_object(attestation_path)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        return {"passed": False, "errors": [f"attestation:unreadable:{error}"]}
    if record.get("schemaVersion") != 1:
        errors.append("schemaVersion:1")
    if record.get("producer") != "krineon-reality-runner":
        errors.append("producer:krineon-reality-runner")
    if record.get("status") != "passed":
        errors.append("status:passed")
    if expected_finding_id is not None and record.get("findingId") != expected_finding_id:
        errors.append("findingId:mismatch")
    if expected_worker_id is not None and record.get("workerId") != expected_worker_id:
        errors.append("workerId:mismatch")
    if expected_role is not None and record.get("role") != expected_role:
        errors.append("role:mismatch")

    recipe = record.get("recipe") if isinstance(record.get("recipe"), dict) else {}
    try:
        recipe_path = safe_campaign_path(root, recipe.get("path"))
        if not recipe_path.is_file():
            errors.append("recipe:missing")
        elif sha256_file(recipe_path) != recipe.get("sha256"):
            errors.append("recipe:hash-mismatch")
        recipe_record = read_object(recipe_path) if recipe_path.is_file() else {}
    except (OSError, ValueError, json.JSONDecodeError):
        errors.append("recipe:invalid")
        recipe_record = {}

    target_hashes: list[str] = []
    target_paths: set[Path] = set()
    artifacts = record.get("targetArtifacts")
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("targetArtifacts")
        artifacts = []
    for index, artifact in enumerate(artifacts):
        if not isinstance(artifact, dict):
            errors.append(f"targetArtifacts[{index}]")
            continue
        try:
            path = safe_campaign_path(root, artifact.get("path"))
            actual = sha256_file(path)
        except (OSError, ValueError):
            errors.append(f"targetArtifacts[{index}]:missing")
            continue
        if actual != artifact.get("sha256"):
            errors.append(f"targetArtifacts[{index}]:hash-mismatch")
        target_hashes.append(actual)
        target_paths.add(path.resolve())

    recipe_subject_value = recipe_record.get("subjectArtifact")
    recipe_subject_index = recipe_record.get("subjectArgvIndex")
    try:
        recipe_subject = safe_campaign_path(root, recipe_subject_value)
    except ValueError:
        recipe_subject = None
        errors.append("recipe:subjectArtifact")
    if recipe_subject is not None and recipe_subject.resolve() not in target_paths:
        errors.append("recipe:subject-not-declared-target")
    if not isinstance(recipe_subject_index, int) or not 0 <= recipe_subject_index <= 32:
        errors.append("recipe:subjectArgvIndex")

    retained_subject = (
        record.get("subjectArtifact")
        if isinstance(record.get("subjectArtifact"), dict)
        else {}
    )
    if recipe_subject is not None:
        if retained_subject.get("path") != recipe_subject.relative_to(root).as_posix():
            errors.append("subjectArtifact:path")
        if retained_subject.get("sha256") != sha256_file(recipe_subject):
            errors.append("subjectArtifact:hash")
    if retained_subject.get("argvIndex") != recipe_subject_index:
        errors.append("subjectArtifact:argv-index")

    recipe_cases = recipe_record.get("cases")
    recipe_by_name = {
        str(case.get("name")): case
        for case in recipe_cases
        if isinstance(case, dict) and case.get("name")
    } if isinstance(recipe_cases, list) else {}
    if recipe_record:
        errors.extend(validate_counterfactual_case_equivalence(root, recipe_record))
    cases = record.get("cases")
    if not isinstance(cases, dict) or set(cases) != SAFE_CASES:
        errors.append("cases:baseline-negative-positive-exact")
        cases = {}
    all_pids: list[int] = []
    assertion_index: dict[str, dict[str, list[dict[str, Any]]]] = {}
    challenge_hashes: set[str] = set()
    for case_name in sorted(SAFE_CASES):
        runs = cases.get(case_name)
        recipe_case = recipe_by_name.get(case_name, {})
        recipe_assertions = recipe_case.get("assertions")
        assertions_by_id = {
            str(item.get("id")): item
            for item in recipe_assertions
            if isinstance(item, dict) and item.get("id")
        } if isinstance(recipe_assertions, list) else {}
        if not isinstance(runs, list) or not runs:
            errors.append(f"cases.{case_name}:runs")
            continue
        assertion_index[case_name] = {}
        for run_index, run in enumerate(runs):
            prefix = f"cases.{case_name}[{run_index}]"
            if not isinstance(run, dict):
                errors.append(prefix)
                continue
            pid = run.get("pid")
            if not isinstance(pid, int) or pid <= 0:
                errors.append(prefix + ":pid")
                continue
            all_pids.append(pid)
            command = run.get("command")
            cwd_value = run.get("cwd")
            invoked_subject: Path | None = None
            if isinstance(command, list) and isinstance(cwd_value, str):
                try:
                    cwd_path = safe_campaign_path(root, cwd_value)
                    if (
                        isinstance(recipe_subject_index, int)
                        and 0 <= recipe_subject_index < len(command)
                        and isinstance(command[recipe_subject_index], str)
                    ):
                        argument = Path(command[recipe_subject_index])
                        invoked_subject = (
                            argument.resolve()
                            if argument.is_absolute()
                            else (cwd_path / argument).resolve()
                        )
                except (ValueError, OSError):
                    pass
            if recipe_subject is None or invoked_subject != recipe_subject.resolve():
                errors.append(prefix + ":command-subject-binding")
            binding = run.get("executionBinding")
            binding = binding if isinstance(binding, dict) else {}
            if recipe_subject is not None and binding.get("subjectArtifact") != recipe_subject.relative_to(root).as_posix():
                errors.append(prefix + ":execution-binding-subject")
            if binding.get("subjectArgvIndex") != recipe_subject_index:
                errors.append(prefix + ":execution-binding-index")
            try:
                launcher = Path(str(binding.get("launcher") or "")).resolve()
                if not launcher.is_file() or sha256_file(launcher) != binding.get("launcherSha256"):
                    errors.append(prefix + ":execution-binding-launcher")
                if not isinstance(command, list) or not command or Path(str(command[0])).resolve() != launcher:
                    errors.append(prefix + ":execution-binding-command")
            except OSError:
                errors.append(prefix + ":execution-binding-launcher")
            challenge_hex = str(run.get("challengeHex") or "").lower()
            if not re.fullmatch(r"[0-9a-f]{16,128}", challenge_hex):
                errors.append(prefix + ":challenge")
            else:
                challenge_hashes.add(sha256_bytes(bytes.fromhex(challenge_hex)))
            raw = run.get("raw") if isinstance(run.get("raw"), dict) else {}
            try:
                stdout_path = safe_campaign_path(root, raw.get("stdoutPath"))
                stderr_path = safe_campaign_path(root, raw.get("stderrPath"))
                stdout = stdout_path.read_bytes()
                stderr = stderr_path.read_bytes()
            except (OSError, ValueError):
                errors.append(prefix + ":raw-output")
                continue
            if sha256_bytes(stdout) != raw.get("stdoutSha256"):
                errors.append(prefix + ":stdout-hash")
            if sha256_bytes(stderr) != raw.get("stderrSha256"):
                errors.append(prefix + ":stderr-hash")
            asan_log = b""
            if raw.get("asanLogPath") is not None:
                try:
                    asan_log_path = safe_campaign_path(root, raw.get("asanLogPath"))
                    asan_log = asan_log_path.read_bytes()
                    if sha256_bytes(asan_log) != raw.get("asanLogSha256"):
                        errors.append(prefix + ":asan-log-hash")
                except (OSError, ValueError):
                    errors.append(prefix + ":asan-log-missing")
            controlled_pc_required = any(
                value.get("kind") == "controlled-pc"
                for value in assertions_by_id.values()
            )
            debugger_output_required = any(
                str(value.get("kind") or "").startswith("debugger-output-")
                for value in assertions_by_id.values()
            )
            recipe_observer = (
                recipe_case.get("observer")
                if isinstance(recipe_case.get("observer"), dict)
                else None
            )
            debugger_declared = bool(
                recipe_observer and recipe_observer.get("kind") == "debugger"
            )
            trusted_observer: dict[str, Any] | None = None
            retained_observer = (
                run.get("observer") if isinstance(run.get("observer"), dict) else None
            )
            if (controlled_pc_required or debugger_output_required) and not debugger_declared:
                errors.append(prefix + ":debugger-not-declared")
            if debugger_declared:
                if retained_observer is None:
                    errors.append(prefix + ":trusted-debugger-missing")
                else:
                    kind = str(retained_observer.get("kind") or "")
                    debugger = Path(str(retained_observer.get("path") or ""))
                    trusted, reason = trusted_debugger_binary(root, debugger, kind)
                    if retained_observer.get("source") != "trusted-debugger" or not trusted:
                        errors.append(prefix + ":trusted-debugger:" + reason)
                    try:
                        if sha256_file(debugger) != retained_observer.get("sha256"):
                            errors.append(prefix + ":trusted-debugger-hash")
                        expected_owner = (
                            debugger.stat().st_uid if os.name == "posix" else None
                        )
                        if retained_observer.get("ownerUid") != expected_owner:
                            errors.append(prefix + ":trusted-debugger-owner")
                        observer_command = retained_observer.get("command")
                        if (
                            not isinstance(observer_command, list)
                            or not observer_command
                            or Path(str(observer_command[0])).resolve()
                            != debugger.resolve()
                        ):
                            errors.append(prefix + ":trusted-debugger-command")
                        version = subprocess.run(
                            [str(debugger), "--version"],
                            check=False,
                            capture_output=True,
                            timeout=10,
                        )
                        version_bytes = version.stdout + version.stderr
                        if (
                            version.returncode != 0
                            or sha256_bytes(version_bytes)
                            != retained_observer.get("versionSha256")
                        ):
                            errors.append(prefix + ":trusted-debugger-version")
                        debugger_raw_path = safe_campaign_path(
                            root, retained_observer.get("rawPath")
                        )
                        debugger_raw = debugger_raw_path.read_bytes()
                        if sha256_bytes(debugger_raw) != retained_observer.get("rawSha256"):
                            errors.append(prefix + ":trusted-debugger-raw-hash")
                        trusted_observer = parse_debugger_observation(debugger_raw, kind)
                        if trusted_observer is None:
                            errors.append(prefix + ":trusted-debugger-unparseable")
                    except (OSError, ValueError):
                        errors.append(prefix + ":trusted-debugger-artifact")
            elif retained_observer is not None:
                errors.append(prefix + ":unexpected-observer")
            recorded_assertions = run.get("assertions")
            recorded_by_id = {
                str(item.get("id")): item
                for item in recorded_assertions
                if isinstance(item, dict) and item.get("id")
            } if isinstance(recorded_assertions, list) else {}
            if set(recorded_by_id) != set(assertions_by_id):
                errors.append(prefix + ":assertion-set")
            for assertion_id, assertion in assertions_by_id.items():
                matched, observed = evaluate_assertion(
                    assertion,
                    return_code=run.get("returnCode"),
                    process_id=pid,
                    challenge_hex=challenge_hex,
                    stdout=stdout,
                    stderr=stderr,
                    trusted_observer=trusted_observer,
                    asan_log=asan_log,
                )
                retained = recorded_by_id.get(assertion_id, {})
                if retained.get("matched") is not matched or retained.get("observed") != observed:
                    errors.append(prefix + f":assertion-recompute:{assertion_id}")
                if not matched:
                    errors.append(prefix + f":assertion-failed:{assertion_id}")
                assertion_index[case_name].setdefault(assertion_id, []).append(
                    {
                        "matched": matched,
                        "observed": observed,
                        "pid": pid,
                        "kind": str(assertion.get("kind") or ""),
                        "challengeBound": str(assertion.get("kind") or "")
                        in CHALLENGE_BOUND_ASSERTIONS,
                    }
                )
    if len(all_pids) != len(set(all_pids)):
        errors.append("processes:not-fresh-distinct-pids")
    return {
        "passed": not errors,
        "errors": list(dict.fromkeys(errors)),
        "record": record,
        "assertions": assertion_index,
        "targetHashes": sorted(target_hashes),
        "challengeHashes": sorted(challenge_hashes),
        "processIds": all_pids,
        "attestationSha256": sha256_file(attestation_path),
    }


def evidence_reference(
    root: Path,
    reference: Any,
    *,
    expected_finding_id: str,
) -> tuple[bool, list[str], dict[str, Any]]:
    if not isinstance(reference, dict):
        return False, ["reference:not-object"], {}
    path_value = reference.get("attestation")
    try:
        path = safe_campaign_path(root, path_value)
    except ValueError as error:
        return False, [f"reference:path:{error}"], {}
    result = validate_attestation(root, path, expected_finding_id=expected_finding_id)
    errors = list(result["errors"])
    if reference.get("sha256") != result.get("attestationSha256"):
        errors.append("reference:attestation-hash")
    case = str(reference.get("case") or "")
    assertion_id = str(reference.get("assertionId") or "")
    observations = result.get("assertions", {}).get(case, {}).get(assertion_id, [])
    if not observations or not all(item.get("matched") is True for item in observations):
        errors.append("reference:matched-assertion")
    return not errors, errors, {
        "attestation": str(path_value),
        "case": case,
        "assertionId": assertion_id,
        "observations": len(observations),
        "assertionKind": observations[0].get("kind") if observations else None,
        "challengeBound": bool(
            observations and all(item.get("challengeBound") is True for item in observations)
        ),
    }
