"""Path-confined unified diff validation and application for the Proof Kernel.

Untrusted candidate patches MUST NEVER escape the materialized build directory,
introduce symlinks, or modify pinned upstream test suites or build scripts.
This module never passes ``--unsafe-paths`` to ``git apply`` and never imports
from legacy ``scripts/``.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from krineon.kernel.spec import sha256_file

_FORBIDDEN_DIRS = frozenset(
    {"test", "tests", "spec", "specs", "__tests__", ".github", ".gitlab"}
)
_FORBIDDEN_FILES = frozenset(
    {
        "CMakeLists.txt",
        "Makefile",
        "GNUmakefile",
        "meson.build",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "Cargo.toml",
    }
)


class PatchError(RuntimeError):
    """Raised when a candidate PatchDiff violates confinement or fails to apply."""


def _is_forbidden_target(rel_path: Path, pinned_test_paths: set[str]) -> bool:
    posix = rel_path.as_posix()
    if posix in pinned_test_paths:
        return True
    parts = [part.lower() for part in rel_path.parts]
    if any(part in _FORBIDDEN_DIRS for part in parts[:-1]):
        return True
    name = rel_path.name
    lower_name = name.lower()
    if name in _FORBIDDEN_FILES:
        return True
    if (
        lower_name.startswith("test_")
        or ".test." in lower_name
        or lower_name.endswith("_test" + rel_path.suffix.lower())
    ):
        return True
    return False


def validate_confined_diff(
    work_root: Path,
    diff_bytes: bytes,
    *,
    pinned_test_paths: tuple[str, ...] = (),
) -> list[str]:
    """Validate that a unified diff stays strictly inside ``work_root`` and off test/build files."""
    if b"\x00" in diff_bytes:
        raise PatchError("unsafe patch: NUL byte is forbidden in unified diff")
    try:
        raw_text = diff_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PatchError(f"unsafe patch: non-UTF-8 diff ({exc})") from exc

    root = work_root.resolve()
    pinned_set = {Path(p).as_posix() for p in pinned_test_paths}
    touched: list[str] = []

    for line in raw_text.splitlines():
        if re.match(r"^(?:new|old) file mode 120000\b", line):
            raise PatchError("unsafe patch: symlink file mode (120000) is forbidden")
        if line.startswith("GIT binary patch"):
            raise PatchError("unsafe patch: binary patches are forbidden")

        candidates: list[str] = []
        if line.startswith(("--- ", "+++ ")):
            token = line[4:].split("\t", 1)[0].strip()
            if token and token != "/dev/null":
                candidates.append(token)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            token = line.split(" ", 2)[2].strip()
            if token:
                candidates.append(token)
        elif line.startswith("diff --git "):
            parts = line.split()
            if len(parts) >= 4:
                candidates.extend(parts[2:4])

        for raw_target in candidates:
            stripped = raw_target[2:] if raw_target.startswith(("a/", "b/")) else raw_target
            if (
                not stripped
                or stripped.startswith(("/", "\\", "~"))
                or re.match(r"^[A-Za-z]:[\\/]", stripped)
            ):
                raise PatchError(f"unsafe patch: absolute path forbidden ({raw_target})")
            rel = Path(stripped)
            if ".." in rel.parts:
                raise PatchError(f"unsafe patch: path traversal forbidden ({raw_target})")
            cursor = root
            for part in rel.parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise PatchError(f"unsafe patch: symlink target forbidden ({raw_target})")
            resolved = (root / rel).resolve()
            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise PatchError(f"unsafe patch: path escapes work root ({raw_target})") from exc
            if _is_forbidden_target(rel, pinned_set):
                raise PatchError(
                    f"unsafe patch: modifying test or build file is forbidden ({rel.as_posix()})"
                )
            posix_rel = rel.as_posix()
            if posix_rel not in touched:
                touched.append(posix_rel)

    if not touched:
        raise PatchError("unsafe patch: unified diff modifies no valid files")
    return touched


def apply_confined_diff(
    work_root: Path,
    diff_bytes: bytes,
    *,
    pinned_test_paths: tuple[str, ...] = (),
    timeout_seconds: int = 30,
) -> list[str]:
    """Validate, apply, and post-verify a confined unified diff inside ``work_root``."""
    root = work_root.resolve()
    touched = validate_confined_diff(root, diff_bytes, pinned_test_paths=pinned_test_paths)

    # Snapshot pinned test file digests before applying
    pre_test_digests: dict[str, str] = {}
    for rel in pinned_test_paths:
        target = (root / rel).resolve()
        if target.is_file() and not target.is_symlink():
            pre_test_digests[rel] = sha256_file(target)

    patch_bin = shutil.which("patch")
    git_bin = shutil.which("git")
    if patch_bin:
        cmd = [patch_bin, "-p1", "--batch", "--no-backup-if-mismatch"]
    elif git_bin:
        # Strictly never pass --unsafe-paths
        cmd = [git_bin, "apply", "-"]
    else:
        raise PatchError("neither patch nor git is installed")

    completed = subprocess.run(
        cmd,
        cwd=str(root),
        input=diff_bytes,
        capture_output=True,
        check=False,
        timeout=timeout_seconds,
    )
    if completed.returncode != 0:
        diag = (completed.stderr or completed.stdout).decode("utf-8", "replace")[-1000:]
        raise PatchError(f"patch failed to apply cleanly: {diag.strip()}")

    # Post-apply invariant: no symlinks introduced on touched paths and pinned tests untouched
    for rel in touched:
        candidate = root / rel
        if candidate.is_symlink():
            raise PatchError(f"unsafe patch: created symlink {rel}")
    for rel, expected in pre_test_digests.items():
        target = (root / rel).resolve()
        if not target.is_file() or target.is_symlink() or sha256_file(target) != expected:
            raise PatchError(f"unsafe patch: pinned test file modified ({rel})")

    return touched
