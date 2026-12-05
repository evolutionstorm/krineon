#!/usr/bin/env python3
"""Disposable, signed QEMU/KVM overlay execution for kernel research.

The plane never boots a base image directly, never enables guest networking,
and never accepts arbitrary QEMU arguments.  Host observers and syzkaller are
optional, hash-bound, bounded child processes.  A serial command channel is
available only for images intentionally configured with an automatic test
console; credentials and interactive login automation are out of scope.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    from .experiment_control import ExperimentControlError, authority_paths, ensure_authority, sign_file, verify_signed_record
except ImportError:
    from experiment_control import ExperimentControlError, authority_paths, ensure_authority, sign_file, verify_signed_record


class KernelSandboxError(RuntimeError):
    pass


HEX = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def campaign_path(root: Path, value: Any, field: str, *, executable: bool = False) -> Path:
    relative = Path(str(value or ""))
    if relative.is_absolute() or ".." in relative.parts or not str(relative):
        raise KernelSandboxError(f"{field} must be campaign-relative")
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise KernelSandboxError(f"{field} escapes the campaign") from exc
    if not path.is_file():
        raise KernelSandboxError(f"{field} is not a file: {relative}")
    if executable and not os.access(path, os.X_OK):
        raise KernelSandboxError(f"{field} is not executable")
    return path


def installed_binary(value: Any, expected: Any, field: str) -> Path:
    raw = str(value or "")
    resolved = Path(raw).resolve() if "/" in raw else Path(shutil.which(raw) or "")
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise KernelSandboxError(f"{field} is unavailable")
    digest = sha256_file(resolved)
    if not HEX.fullmatch(str(expected or "")) or digest != expected:
        raise KernelSandboxError(f"{field} binary hash mismatch")
    if resolved.stat().st_mode & 0o022:
        raise KernelSandboxError(f"{field} may not be group- or world-writable")
    return resolved


def normalize_recipe(root: Path, raw: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "schemaVersion", "producer", "recipeId", "baseImage", "baseImageSha256",
        "baseFormat", "qemu", "qemuSha256", "qemuImg", "qemuImgSha256",
        "resources", "network", "serial", "hostObservers", "syzkaller", "expected",
        "sharedArtifacts", "kernelImage", "kernelImageSha256", "initrd", "initrdSha256", "append",
    }
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise KernelSandboxError("unknown kernel recipe fields: " + ", ".join(unknown))
    if raw.get("schemaVersion") != 1:
        raise KernelSandboxError("schemaVersion must be 1")
    network = raw.get("network", {"mode": "none"})
    if not isinstance(network, dict) or network.get("mode") != "none":
        raise KernelSandboxError("kernel sandbox networking must be disabled")
    recipe_id = str(raw.get("recipeId") or "")
    if not SAFE_ID.fullmatch(recipe_id):
        raise KernelSandboxError("recipeId is invalid")
    base = campaign_path(root, raw.get("baseImage"), "baseImage")
    observed = sha256_file(base)
    if observed != raw.get("baseImageSha256"):
        raise KernelSandboxError("base image hash mismatch")
    base_format = str(raw.get("baseFormat") or "")
    if base_format not in {"qcow2", "raw"}:
        raise KernelSandboxError("baseFormat must be qcow2 or raw")
    qemu = installed_binary(raw.get("qemu"), raw.get("qemuSha256"), "qemu")
    qemu_img = installed_binary(raw.get("qemuImg"), raw.get("qemuImgSha256"), "qemuImg")
    resources = raw.get("resources")
    if not isinstance(resources, dict):
        raise KernelSandboxError("resources is required")
    memory = int(resources.get("memoryMb") or 0)
    cpus = int(resources.get("cpus") or 0)
    timeout = int(resources.get("timeoutSeconds") or 0)
    if not 256 <= memory <= 65_536 or not 1 <= cpus <= 32 or not 10 <= timeout <= 14_400:
        raise KernelSandboxError("resources exceed bounded kernel-plane limits")
    serial = raw.get("serial")
    if not isinstance(serial, dict):
        raise KernelSandboxError("serial is required")
    ready = str(serial.get("readyRegex") or "")
    try:
        re.compile(ready)
    except re.error as exc:
        raise KernelSandboxError(f"invalid serial.readyRegex: {exc}") from exc
    if not ready or len(ready) > 512:
        raise KernelSandboxError("serial.readyRegex is required and bounded")
    steps = serial.get("steps", [])
    if not isinstance(steps, list) or len(steps) > 64:
        raise KernelSandboxError("serial.steps must contain at most 64 entries")
    normalized_steps = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            raise KernelSandboxError(f"serial.steps[{index}] must be an object")
        send = str(step.get("send") or "")
        expect = str(step.get("expectRegex") or "")
        step_timeout = int(step.get("timeoutSeconds") or 60)
        if not send or len(send) > 4096 or any(char in send for char in "\r\n\x00"):
            raise KernelSandboxError(f"serial.steps[{index}].send is invalid")
        if re.search(r"(?:password|passwd|token|secret|api[_-]?key)\s*=", send, re.I):
            raise KernelSandboxError("serial steps may not contain literal credentials")
        try:
            re.compile(expect)
        except re.error as exc:
            raise KernelSandboxError(f"invalid serial step regex: {exc}") from exc
        if not expect or not 1 <= step_timeout <= 1800:
            raise KernelSandboxError("each serial step needs a bounded expectation")
        normalized_steps.append({"send": send, "expectRegex": expect, "timeoutSeconds": step_timeout})
    observers = raw.get("hostObservers", [])
    if not isinstance(observers, list) or len(observers) > 8:
        raise KernelSandboxError("hostObservers must contain at most 8 entries")
    normalized_observers = []
    for index, observer in enumerate(observers):
        if not isinstance(observer, dict) or observer.get("kind") not in {"bpftrace", "trace-cmd"}:
            raise KernelSandboxError(f"hostObservers[{index}] has an unsupported kind")
        binary = installed_binary(observer.get("binary"), observer.get("binarySha256"), f"observer {index}")
        script = campaign_path(root, observer.get("script"), f"hostObservers[{index}].script")
        if sha256_file(script) != observer.get("scriptSha256"):
            raise KernelSandboxError(f"hostObservers[{index}] script hash mismatch")
        arguments = observer.get("arguments", [])
        if not isinstance(arguments, list) or len(arguments) > 32 or not all(isinstance(item, str) and "\x00" not in item for item in arguments):
            raise KernelSandboxError(f"hostObservers[{index}].arguments is invalid")
        normalized_observers.append({
            "kind": observer["kind"], "binary": str(binary), "binarySha256": sha256_file(binary),
            "script": script.relative_to(root).as_posix(), "scriptSha256": sha256_file(script),
            "arguments": arguments,
        })
    syzkaller = raw.get("syzkaller")
    normalized_syzkaller = None
    if syzkaller is not None:
        if not isinstance(syzkaller, dict):
            raise KernelSandboxError("syzkaller must be an object")
        binary = campaign_path(root, syzkaller.get("binary"), "syzkaller.binary", executable=True)
        config = campaign_path(root, syzkaller.get("config"), "syzkaller.config")
        if sha256_file(binary) != syzkaller.get("binarySha256") or sha256_file(config) != syzkaller.get("configSha256"):
            raise KernelSandboxError("syzkaller artifact hash mismatch")
        configuration = json.loads(config.read_text(encoding="utf-8"))
        if not isinstance(configuration, dict):
            raise KernelSandboxError("syzkaller config must be a JSON object")
        forbidden = {"hub_client", "dashboard", "email_addrs"}.intersection(configuration)
        if forbidden:
            raise KernelSandboxError("networked syzkaller fields are forbidden: " + ", ".join(sorted(forbidden)))
        http = str(configuration.get("http") or "")
        if http and not re.fullmatch(r"(?:127\.0\.0\.1|localhost):\d{1,5}", http):
            raise KernelSandboxError("syzkaller http listener must be disabled or loopback-only")
        duration = int(syzkaller.get("durationSeconds") or 0)
        procs = int(syzkaller.get("procs") or 0)
        if not 30 <= duration <= 14_400 or not 1 <= procs <= 32:
            raise KernelSandboxError("syzkaller duration/procs exceed bounds")
        syz_mode = str(syzkaller.get("mode") or ("standalone" if not normalized_steps else "after-serial"))
        if syz_mode not in {"standalone", "after-serial"}:
            raise KernelSandboxError("syzkaller.mode must be standalone or after-serial")
        normalized_syzkaller = {
            "binary": binary.relative_to(root).as_posix(), "binarySha256": sha256_file(binary),
            "config": config.relative_to(root).as_posix(), "configSha256": sha256_file(config),
            "durationSeconds": duration, "procs": procs, "mode": syz_mode,
        }
    shared_raw = raw.get("sharedArtifacts", [])
    if not isinstance(shared_raw, list) or len(shared_raw) > 32:
        raise KernelSandboxError("sharedArtifacts must be a list of at most 32 files")
    normalized_shared: list[dict[str, str]] = []
    for idx, item in enumerate(shared_raw):
        if not isinstance(item, dict):
            raise KernelSandboxError(f"sharedArtifacts[{idx}] must be an object")
        art_path = campaign_path(root, item.get("path"), f"sharedArtifacts[{idx}].path")
        art_sha = sha256_file(art_path)
        if item.get("sha256") and item.get("sha256") != art_sha:
            raise KernelSandboxError(f"sharedArtifacts[{idx}] hash mismatch")
        normalized_shared.append({"path": art_path.relative_to(root).as_posix(), "sha256": art_sha})
    kernel_image_rel: str | None = None
    kernel_image_sha: str | None = None
    if raw.get("kernelImage"):
        kimg = campaign_path(root, raw.get("kernelImage"), "kernelImage")
        kernel_image_sha = sha256_file(kimg)
        if raw.get("kernelImageSha256") and raw.get("kernelImageSha256") != kernel_image_sha:
            raise KernelSandboxError("kernelImage hash mismatch")
        kernel_image_rel = kimg.relative_to(root).as_posix()
    initrd_rel: str | None = None
    initrd_sha: str | None = None
    if raw.get("initrd"):
        ird = campaign_path(root, raw.get("initrd"), "initrd")
        initrd_sha = sha256_file(ird)
        if raw.get("initrdSha256") and raw.get("initrdSha256") != initrd_sha:
            raise KernelSandboxError("initrd hash mismatch")
        initrd_rel = ird.relative_to(root).as_posix()
    append_cmdline = str(raw.get("append") or "").strip()
    if "\x00" in append_cmdline or "\n" in append_cmdline or len(append_cmdline) > 1024:
        raise KernelSandboxError("append cmdline is invalid")
    expected = raw.get("expected", {})
    if not isinstance(expected, dict):
        raise KernelSandboxError("expected must be an object")
    patterns = expected.get("serialContains", [])
    if not isinstance(patterns, list) or not all(isinstance(item, str) for item in patterns):
        raise KernelSandboxError("expected.serialContains must be a string array")
    result_norm: dict[str, Any] = {
        "schemaVersion": 1, "producer": "krineon-kernel-sandbox", "recipeId": recipe_id,
        "baseImage": base.relative_to(root).as_posix(), "baseImageSha256": observed,
        "baseFormat": base_format, "qemu": str(qemu), "qemuSha256": sha256_file(qemu),
        "qemuImg": str(qemu_img), "qemuImgSha256": sha256_file(qemu_img),
        "resources": {"memoryMb": memory, "cpus": cpus, "timeoutSeconds": timeout},
        "network": {"mode": "none"},
        "serial": {"readyRegex": ready, "readyTimeoutSeconds": min(int(serial.get("readyTimeoutSeconds") or 180), timeout), "steps": normalized_steps},
        "hostObservers": normalized_observers, "syzkaller": normalized_syzkaller,
        "expected": {"serialContains": patterns, "rejectKernelFaults": bool(expected.get("rejectKernelFaults", True))},
    }
    if normalized_shared:
        result_norm["sharedArtifacts"] = normalized_shared
    if kernel_image_rel:
        result_norm["kernelImage"] = kernel_image_rel
        result_norm["kernelImageSha256"] = kernel_image_sha
    if initrd_rel:
        result_norm["initrd"] = initrd_rel
        result_norm["initrdSha256"] = initrd_sha
    if append_cmdline:
        result_norm["append"] = append_cmdline
    return result_norm


def prepare(root: Path, spec: Path, output: Path) -> dict[str, Any]:
    raw = json.loads(spec.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise KernelSandboxError("kernel spec must be an object")
    record = normalize_recipe(root, raw)
    if output.exists():
        raise KernelSandboxError(f"refusing to overwrite kernel recipe: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    write_json(output, record)
    try:
        authority = ensure_authority(root)
    except ExperimentControlError as exc:
        raise KernelSandboxError(str(exc)) from exc
    campaign_path_value = root / "campaign.json"
    campaign = json.loads(campaign_path_value.read_text(encoding="utf-8"))
    if not isinstance(campaign.get("experimentAuthority"), dict):
        campaign["experimentAuthority"] = {key: authority[key] for key in ("algorithm", "publicKey", "publicKeySha256")}
        write_json(campaign_path_value, campaign)
    private, _ = authority_paths(root)
    signature = output.with_suffix(output.suffix + ".sig")
    try:
        sign_file(private, output, signature)
    except ExperimentControlError as exc:
        raise KernelSandboxError(str(exc)) from exc
    return {"recipe": output.relative_to(root).as_posix(), "signature": signature.relative_to(root).as_posix(), "baseImageSha256": record["baseImageSha256"]}


def _read_until(connection: socket.socket, pattern: str, timeout: int, transcript: bytearray) -> bool:
    deadline = time.monotonic() + timeout
    compiled = re.compile(pattern.encode("utf-8"), re.MULTILINE)
    start_offset = len(transcript)
    while time.monotonic() < deadline:
        connection.settimeout(min(1.0, max(0.1, deadline - time.monotonic())))
        try:
            value = connection.recv(65536)
        except socket.timeout:
            continue
        if not value:
            return False
        transcript.extend(value)
        if compiled.search(bytes(transcript[start_offset:])):
            return True
    return False


def _stop(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _collect_syzkaller_crashes(workdir: Path) -> list[dict[str, Any]]:
    crashes_root = workdir / "crashes"
    if not crashes_root.is_dir():
        return []
    collected: list[dict[str, Any]] = []
    for crash_dir in sorted(crashes_root.iterdir()):
        if not crash_dir.is_dir():
            continue
        desc = (crash_dir / "description").read_text(encoding="utf-8", errors="replace").strip() if (crash_dir / "description").is_file() else crash_dir.name
        has_syz = (crash_dir / "repro.prog").is_file() or (crash_dir / "repro.syz").is_file()
        has_c = (crash_dir / "repro.cprog").is_file()
        collected.append({
            "id": crash_dir.name,
            "description": desc,
            "hasSyzRepro": has_syz,
            "hasCRepro": has_c,
        })
    return collected


def run(root: Path, recipe_path: Path, signature: Path, output: Path) -> dict[str, Any]:
    passed, errors, recipe = verify_signed_record(root, recipe_path, signature, producer="krineon-kernel-sandbox")
    if not passed:
        raise KernelSandboxError("signed kernel recipe rejected: " + ", ".join(errors))
    normalized = normalize_recipe(root, recipe)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise KernelSandboxError(f"kernel output path is not an empty directory: {output}")
    output.mkdir(parents=True, exist_ok=True)
    transcript = bytearray()
    observer_processes: list[tuple[dict[str, Any], subprocess.Popen[bytes], Any, Any]] = []
    syz_process: subprocess.Popen[bytes] | None = None
    qemu_process: subprocess.Popen[bytes] | None = None
    qemu_stdout_handle = None
    qemu_stderr_handle = None
    syzkaller_crashes: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="krineon-kernel-") as temporary:
        work = Path(temporary)
        overlay = work / "overlay.qcow2"
        serial_socket = work / "serial.sock"
        base = root / normalized["baseImage"]
        created = subprocess.run(
            [normalized["qemuImg"], "create", "-f", "qcow2", "-F", normalized["baseFormat"], "-b", str(base), str(overlay)],
            check=False, capture_output=True, timeout=60,
        )
        if created.returncode != 0:
            raise KernelSandboxError("qemu-img overlay creation failed: " + created.stderr.decode("utf-8", "replace")[-2000:])
        shared_dir = work / "shared-artifacts"
        if normalized.get("sharedArtifacts"):
            shared_dir.mkdir(parents=True, exist_ok=True)
            for item in normalized["sharedArtifacts"]:
                src = root / item["path"]
                dst = shared_dir / Path(item["path"]).name
                shutil.copy2(src, dst)
        for observer in normalized["hostObservers"]:
            command = [observer["binary"], str(root / observer["script"]), *observer["arguments"]]
            name = f"observer-{observer['kind']}-{observer['scriptSha256'][:12]}"
            stdout_handle = (output / f"{name}.stdout").open("wb")
            stderr_handle = (output / f"{name}.stderr").open("wb")
            try:
                process = subprocess.Popen(command, stdout=stdout_handle, stderr=stderr_handle, start_new_session=True)
            except Exception:
                stdout_handle.close()
                stderr_handle.close()
                for _, started, started_stdout, started_stderr in observer_processes:
                    _stop(started)
                    started_stdout.close()
                    started_stderr.close()
                raise
            observer_processes.append((observer, process, stdout_handle, stderr_handle))

        syz_cfg = normalized.get("syzkaller")
        skip_manual_qemu = bool(syz_cfg and syz_cfg.get("mode") == "standalone")
        connection: socket.socket | None = None
        try:
            if not skip_manual_qemu:
                command = [
                    normalized["qemu"], "-accel", "kvm", "-m", str(normalized["resources"]["memoryMb"]),
                    "-smp", str(normalized["resources"]["cpus"]), "-drive", f"file={overlay},format=qcow2,if=virtio,cache=none",
                    "-nographic", "-monitor", "none", "-serial", f"unix:{serial_socket},server=on,wait=off",
                    "-nic", "none", "-no-reboot",
                ]
                if normalized.get("sharedArtifacts"):
                    command.extend([
                        "-virtfs",
                        f"local,path={shared_dir},mount_tag=krineon_artifacts,security_model=none,readonly=on",
                    ])
                if normalized.get("kernelImage"):
                    command.extend(["-kernel", str(root / normalized["kernelImage"])])
                if normalized.get("initrd"):
                    command.extend(["-initrd", str(root / normalized["initrd"])])
                if normalized.get("append"):
                    command.extend(["-append", str(normalized["append"])])
                qemu_stdout_handle = (output / "qemu.stdout").open("wb")
                qemu_stderr_handle = (output / "qemu.stderr").open("wb")
                qemu_process = subprocess.Popen(
                    command,
                    stdout=qemu_stdout_handle,
                    stderr=qemu_stderr_handle,
                    start_new_session=True,
                )
                deadline = time.monotonic() + normalized["resources"]["timeoutSeconds"]
                while not serial_socket.exists() and time.monotonic() < deadline and qemu_process.poll() is None:
                    time.sleep(0.05)
                if not serial_socket.exists():
                    raise KernelSandboxError("QEMU serial socket did not become ready")
                connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                connection.connect(str(serial_socket))
                if not _read_until(connection, normalized["serial"]["readyRegex"], normalized["serial"]["readyTimeoutSeconds"], transcript):
                    raise KernelSandboxError("serial readiness marker was not observed")
                for step in normalized["serial"]["steps"]:
                    connection.sendall(step["send"].encode("utf-8") + b"\n")
                    if not _read_until(connection, step["expectRegex"], step["timeoutSeconds"], transcript):
                        raise KernelSandboxError(f"serial expectation failed after: {step['send'][:80]}")
            if syz_cfg:
                syz_config = json.loads((root / syz_cfg["config"]).read_text(encoding="utf-8"))
                syz_workdir = output / "syz-workdir"
                syz_workdir.mkdir(parents=True, exist_ok=True)
                syz_config["workdir"] = str(syz_workdir)
                syz_config["procs"] = syz_cfg["procs"]
                if isinstance(syz_config.get("vm"), dict):
                    requested_count = int(syz_config["vm"].get("count") or 1)
                    syz_config["vm"]["count"] = max(1, min(requested_count, syz_cfg["procs"]))
                bounded_config = work / "syzkaller-bounded.cfg"
                bounded_config.write_text(
                    json.dumps(syz_config, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                syz_process = subprocess.Popen(
                    [str(root / syz_cfg["binary"]), "-config", str(bounded_config)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                    env={"PATH": os.environ.get("PATH", ""), "KRINEON_SYZ_PROCS": str(syz_cfg["procs"])},
                )
                try:
                    syz_out, syz_err = syz_process.communicate(timeout=syz_cfg["durationSeconds"])
                except subprocess.TimeoutExpired:
                    _stop(syz_process)
                    syz_out = syz_process.stdout.read() if syz_process.stdout else b""
                    syz_err = syz_process.stderr.read() if syz_process.stderr else b""
                (output / "syzkaller.stdout").write_bytes(syz_out)
                (output / "syzkaller.stderr").write_bytes(syz_err)
                (output / "syzkaller-bounded-config.json").write_bytes(
                    bounded_config.read_bytes()
                )
                syzkaller_crashes = _collect_syzkaller_crashes(syz_workdir)
        finally:
            if connection is not None:
                connection.close()
            _stop(qemu_process)
            if qemu_stdout_handle:
                qemu_stdout_handle.close()
            if qemu_stderr_handle:
                qemu_stderr_handle.close()
            for observer, process, stdout_handle, stderr_handle in observer_processes:
                _stop(process)
                stdout_handle.close()
                stderr_handle.close()
    transcript_path = output / "serial.log"
    transcript_path.write_bytes(bytes(transcript))
    text = transcript.decode("utf-8", "replace")
    missing = [needle for needle in normalized["expected"]["serialContains"] if needle not in text]
    fault_pattern = re.compile(r"(?:BUG: KASAN|BUG: KMSAN|BUG: KCSAN|Kernel panic|Oops:|UBSAN:)")
    faults = fault_pattern.findall(text)
    kernel_triage: dict[str, Any] | None = None
    if faults:
        try:
            try:
                from .crash_triage import extract_root_cause, first_fault, parse_frames
            except ImportError:
                from crash_triage import extract_root_cause, first_fault, parse_frames
            k_fault = first_fault(text, None, None)
            k_frames = parse_frames(text, symbolize=False)
            kernel_triage = {
                "firstFault": k_fault,
                "rootCause": extract_root_cause(text, k_fault, k_frames),
                "stackFrames": k_frames[:16],
            }
        except Exception:
            kernel_triage = None
    passed_result = not missing and (not normalized["expected"]["rejectKernelFaults"] or not faults)
    result = {
        "schemaVersion": 1, "producer": "krineon-kernel-sandbox", "recipeId": normalized["recipeId"],
        "baseImageSha256": normalized["baseImageSha256"], "overlayDisposed": True,
        "network": "none", "serialLog": str(transcript_path), "serialSha256": sha256_file(transcript_path),
        "missingExpected": missing, "kernelFaultMarkers": faults, "kernelFaultTriage": kernel_triage,
        "syzkallerCrashes": syzkaller_crashes,
        "passed": passed_result, "promotionAuthorized": False,
    }
    base_hash_after = sha256_file(root / normalized["baseImage"])
    result["baseImageStable"] = base_hash_after == normalized["baseImageSha256"]
    result["baseImageSha256After"] = base_hash_after
    result["passed"] = bool(result["passed"] and result["baseImageStable"])
    write_json(output / "result.json", result)
    return result
