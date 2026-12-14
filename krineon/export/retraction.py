"""Atomic export writes and audited post-hoc retraction."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


@contextmanager
def export_lock(path: Path) -> Iterator[None]:
    lock_path = path.parent / ".krineon-export.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _write_replace(destination: Path, payload: bytes) -> None:
    destination = destination.expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_tmp = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    tmp = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, destination)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_export(path: Path, payload: bytes) -> None:
    destination = path.expanduser().resolve()
    with export_lock(destination):
        _write_replace(destination, payload)


def retract_export(path: Path, *, finding_id: str, actor: str, reason: str) -> dict[str, str]:
    source = path.expanduser().resolve()
    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(f"export is not a regular file: {source}")
    retracted = source.parent / "_retracted"
    destination = retracted / source.name
    reason_file = retracted / f"{source.name}.RETRACTION_REASON.txt"
    with export_lock(source):
        retracted.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.replace(source, destination)
        _write_replace(
            reason_file,
            (json.dumps({"findingId": finding_id, "actor": actor, "reason": reason}, sort_keys=True) + "\n").encode(),
        )
    return {"source": str(source), "retracted": str(destination), "reasonFile": str(reason_file)}
