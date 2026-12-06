"""Single content-addressed blob store (`store/blobs/sha256/<aa>/<digest>`).

Replaces all legacy redundant CAS roots (`evidence/artifacts`, `dynamic/blobs`,
`evidence/runtime/blobs`) with one immutable sharded content-addressed directory.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from krineon.kernel.spec import SHA256_RE


class CASStoreError(RuntimeError):
    """Raised when a CAS digest or integrity check fails."""


class CASStore:
    """Single immutable SHA-256 content-addressed blob store."""

    def __init__(self, campaign_root: Path) -> None:
        self.campaign_root = campaign_root.expanduser().resolve()
        self.blobs_root = self.campaign_root / "store" / "blobs" / "sha256"
        self.blobs_root.mkdir(parents=True, exist_ok=True)

    def path_for(self, digest: str) -> Path:
        norm = digest.strip().lower()
        if not SHA256_RE.fullmatch(norm):
            raise CASStoreError(f"invalid sha256 digest: {digest!r}")
        return self.blobs_root / norm[:2] / norm

    def relative_path_for(self, digest: str) -> str:
        return self.path_for(digest).relative_to(self.campaign_root).as_posix()

    def put(self, data: bytes) -> tuple[str, Path]:
        digest = hashlib.sha256(data).hexdigest()
        dest = self.path_for(digest)
        if dest.is_file():
            return digest, dest
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".cas-", dir=str(dest.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            try:
                tmp_path.chmod(0o444)
            except OSError:
                pass
            os.replace(tmp_path, dest)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        return digest, dest

    def get(self, digest: str) -> bytes:
        path = self.path_for(digest)
        if not path.is_file() or path.is_symlink():
            raise CASStoreError(f"blob not found in CAS: {digest}")
        raw = path.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != digest.strip().lower():
            raise CASStoreError(
                f"CAS integrity mismatch for {digest}: actual content digest is {actual}"
            )
        return raw

    def exists(self, digest: str) -> bool:
        try:
            path = self.path_for(digest)
        except CASStoreError:
            return False
        return path.is_file() and not path.is_symlink()
