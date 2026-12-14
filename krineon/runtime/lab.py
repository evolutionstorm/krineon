"""Live service readiness and race-safe host-side container inspection."""

from __future__ import annotations

import http.client
import json
import os
import socket
import stat
import subprocess
import time
from pathlib import Path, PurePosixPath
from typing import Any


READINESS_STAGES = ("container_up", "http_reachable", "app_initialized", "auth_ready", "full_business_ready")


def process_identity(pid: int) -> dict[str, Any]:
    stat_fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").split()
    return {
        "pid": int(pid),
        "startTicks": int(stat_fields[21]),
        "bootId": Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip(),
    }


def _systemd_status(unit: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["systemctl", "show", unit, "--property=ActiveState,SubState,MainPID", "--value"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    values = proc.stdout.splitlines()
    return {
        "unit": unit,
        "activeState": values[0] if len(values) > 0 else "unknown",
        "subState": values[1] if len(values) > 1 else "unknown",
        "mainPid": int(values[2]) if len(values) > 2 and values[2].isdigit() else 0,
        "returncode": proc.returncode,
    }


def _docker_status(container: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["docker", "inspect", container, "--format", "{{json .State}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode:
        return {"container": container, "running": False, "error": proc.stderr.strip()}
    state = json.loads(proc.stdout)
    pid = int(state.get("Pid") or 0)
    return {
        "container": container,
        "running": bool(state.get("Running")),
        "pid": pid,
        "identity": process_identity(pid) if pid > 0 else None,
    }


def _http_probe(host: str, port: int, path: str, *, tls: bool, timeout: float) -> dict[str, Any]:
    connection_cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
    try:
        conn = connection_cls(host, port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": "krineon-readiness/1"})
        response = conn.getresponse()
        body = response.read(4096)
        return {
            "reachable": True,
            "status": response.status,
            "location": response.getheader("Location"),
            "bodyPrefix": body.decode("utf-8", errors="replace"),
        }
    except (OSError, http.client.HTTPException, socket.timeout) as exc:
        return {"reachable": False, "error": type(exc).__name__, "message": str(exc)}
    finally:
        try:
            conn.close()
        except UnboundLocalError:
            pass


def wait_for_readiness(
    *,
    systemd_unit: str | None = None,
    container: str | None = None,
    host: str = "127.0.0.1",
    port: int | None = None,
    path: str = "/",
    tls: bool = False,
    success_statuses: tuple[int, ...] = (200, 204, 301, 302, 303, 307, 308),
    auth_markers: tuple[str, ...] = (),
    business_markers: tuple[str, ...] = (),
    timeout_seconds: float = 60.0,
    interval_seconds: float = 1.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    attempts: list[dict[str, Any]] = []
    while True:
        snapshot: dict[str, Any] = {"time": time.time(), "capabilities": {stage: False for stage in READINESS_STAGES}}
        if systemd_unit:
            snapshot["systemd"] = _systemd_status(systemd_unit)
            snapshot["capabilities"]["container_up"] = snapshot["systemd"]["activeState"] == "active"
        elif container:
            snapshot["docker"] = _docker_status(container)
            snapshot["capabilities"]["container_up"] = snapshot["docker"]["running"]
        else:
            snapshot["capabilities"]["container_up"] = True
        if snapshot["capabilities"]["container_up"] and port is not None:
            http_result = _http_probe(host, port, path, tls=tls, timeout=min(5.0, interval_seconds + 1.0))
            snapshot["http"] = http_result
            snapshot["capabilities"]["http_reachable"] = bool(http_result.get("reachable"))
            body = str(http_result.get("bodyPrefix") or "")
            status_ok = int(http_result.get("status") or 0) in success_statuses
            snapshot["capabilities"]["app_initialized"] = status_ok
            snapshot["capabilities"]["auth_ready"] = status_ok and all(marker in body for marker in auth_markers)
            snapshot["capabilities"]["full_business_ready"] = snapshot["capabilities"]["auth_ready"] and all(
                marker in body for marker in business_markers
            )
        elif snapshot["capabilities"]["container_up"]:
            snapshot["capabilities"]["app_initialized"] = True
        attempts.append(snapshot)
        if snapshot["capabilities"]["full_business_ready"] or (
            not auth_markers and not business_markers and snapshot["capabilities"]["app_initialized"]
        ):
            return {"ready": True, "terminal": False, "attempts": attempts, "final": snapshot}
        if time.monotonic() >= deadline:
            return {"ready": False, "terminal": False, "reason": "timeout", "attempts": attempts, "final": snapshot}
        time.sleep(max(0.05, interval_seconds))


def inspect_process_root_file(pid: int, container_path: str, *, max_bytes: int = 1024 * 1024) -> dict[str, Any]:
    before = process_identity(pid)
    rel = PurePosixPath(container_path)
    if not rel.is_absolute() or ".." in rel.parts:
        raise ValueError("container path must be absolute and traversal-free")
    proc_fd = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        pid_fd = os.open(str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=proc_fd)
    except BaseException:
        os.close(proc_fd)
        raise
    # `root` is a kernel-owned procfs magic link. Pin its parent directory and
    # follow only this component; every path supplied by the caller remains
    # O_NOFOLLOW below.
    fd = os.open("root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=pid_fd)
    try:
        current = fd
        owned: list[int] = []
        try:
            parts = [part for part in rel.parts if part != "/"]
            for index, part in enumerate(parts):
                flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
                if index < len(parts) - 1:
                    flags |= os.O_DIRECTORY
                nxt = os.open(part, flags, dir_fd=current)
                owned.append(nxt)
                current = nxt
            st = os.fstat(current)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("target is not a regular file")
            data = os.read(current, max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("container file exceeds inspection byte limit")
        finally:
            for child in reversed(owned):
                os.close(child)
    finally:
        os.close(fd)
        os.close(pid_fd)
        os.close(proc_fd)
    after = process_identity(pid)
    if before != after:
        raise RuntimeError("process identity changed during inspection")
    return {"identity": before, "path": container_path, "size": len(data), "data": data}


def reset_lab(*, container: str | None = None, systemd_unit: str | None = None) -> dict[str, Any]:
    """Explicitly reset one named lab resource; never guesses or broadens scope."""
    if bool(container) == bool(systemd_unit):
        raise ValueError("specify exactly one container or systemd unit")
    argv = ["docker", "rm", "-f", str(container)] if container else ["systemctl", "restart", str(systemd_unit)]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)
    return {"target": container or systemd_unit, "command": argv, "returncode": proc.returncode, "stdout": proc.stdout[-1000:], "stderr": proc.stderr[-1000:], "reset": proc.returncode == 0}
