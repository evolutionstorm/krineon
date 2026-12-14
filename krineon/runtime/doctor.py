"""Unified environment, sandbox, compiler, database, disk, and teardown preflight."""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any


SQLITE_WAL_RESET_SAFE = ((3, 44, 6), (3, 50, 7), (3, 51, 3))


def _sqlite_wal_reset_safe(version: tuple[int, int, int]) -> bool:
    return version >= SQLITE_WAL_RESET_SAFE[2] or any(
        version[:2] == fixed[:2] and version >= fixed for fixed in SQLITE_WAL_RESET_SAFE[:2]
    )


def _tool(name: str, argv: list[str] | None = None, timeout: int = 15) -> dict[str, Any]:
    path = shutil.which(name)
    result: dict[str, Any] = {"name": name, "available": bool(path), "path": path}
    if not path or not argv:
        return result
    try:
        proc = subprocess.run([path, *argv], capture_output=True, text=True, timeout=timeout, check=False)
        result.update({"returncode": proc.returncode, "banner": (proc.stdout or proc.stderr)[:500]})
    except (OSError, subprocess.TimeoutExpired) as exc:
        result["error"] = type(exc).__name__
    return result


def _sqlite_probe(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix="krineon-doctor-", suffix=".db", dir=root, delete=False) as handle:
        path = Path(handle.name)
    try:
        conn = sqlite3.connect(path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=5000")
        mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE health(id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO health(value) VALUES ('ok')")
        conn.commit()
        integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        conn.close()
        version_safe = _sqlite_wal_reset_safe(sqlite3.sqlite_version_info)
        return {
            "version": sqlite3.sqlite_version,
            "wal": mode == "wal",
            "walResetVersionSafe": version_safe,
            "integrity": integrity,
            "ok": mode == "wal" and integrity == "ok" and version_safe,
        }
    finally:
        for suffix in ("", "-wal", "-shm"):
            Path(str(path) + suffix).unlink(missing_ok=True)


def _docker_teardown() -> dict[str, Any]:
    docker = shutil.which("docker")
    if not docker:
        return {"available": False, "cleanupConfirmed": False, "reason": "docker-missing"}
    name = f"krineon-doctor-{os.getpid()}"
    run = subprocess.run(
        [docker, "run", "--rm", "--network", "none", "--name", name, "busybox:latest", "true"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    inspect = subprocess.run(
        [docker, "inspect", name], capture_output=True, text=True, timeout=10, check=False
    )
    return {
        "available": True,
        "returncode": run.returncode,
        "cleanupConfirmed": inspect.returncode != 0,
        "stderr": run.stderr[:500],
    }


def run_doctor(root: Path, *, min_free_gib: float = 2.0, test_docker_teardown: bool = False) -> dict[str, Any]:
    target = root.expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    disk = shutil.disk_usage(target)
    tools = {
        "docker": _tool("docker", ["version", "--format", "{{.Server.Version}}"]),
        "nsjail": _tool("nsjail", ["--version"]),
        "qemu": _tool("qemu-system-x86_64", ["--version"]),
        "clang": _tool("clang", ["--version"]),
        "libfuzzer": _tool("clang", ["--version"]),
        "bwrap": _tool("bwrap", ["--version"]),
    }
    sqlite_health = _sqlite_probe(target)
    free_gib = disk.free / (1024**3)
    result: dict[str, Any] = {
        "schemaVersion": "krineon-doctor/v1",
        "root": str(target),
        "tools": tools,
        "sqlite": sqlite_health,
        "disk": {"freeBytes": disk.free, "freeGiB": round(free_gib, 2), "minimumGiB": min_free_gib, "ok": free_gib >= min_free_gib},
        "kvm": {"path": "/dev/kvm", "available": Path("/dev/kvm").exists(), "readWrite": os.access("/dev/kvm", os.R_OK | os.W_OK)},
    }
    if test_docker_teardown:
        result["dockerTeardown"] = _docker_teardown()
    hard = [sqlite_health["ok"], result["disk"]["ok"]]
    result["ok"] = all(hard)
    result["warnings"] = [name for name, probe in tools.items() if not probe["available"]]
    return result
