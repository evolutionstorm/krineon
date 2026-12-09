"""Campaign build-cache pruner and hygiene auditor (`krineon prune`).

Reclaims intermediate build caches (Cargo `cargo-target`/`target`, CMake
`CMakeFiles`, `node_modules`, `__pycache__`, empty abandoned worker dirs)
before archiving campaigns while strictly preserving `store/`, `deps/`,
manifests, reports, and evidence logs. Dry-run by default (`--apply` deletes).

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

_PROTECTED_TOP_DIRS = frozenset({"store", "checkouts", "reports"})
_ALWAYS_PRUNABLE_CACHE_DIRS = frozenset(
    {
        "cargo-target",
        "CMakeFiles",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
    }
)
_ABANDONED_WORK_PREFIXES = ("worker-", "review-", "root-")


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for cur_dir, _dirs, files in os.walk(path, followlinks=False):
        for fname in files:
            fpath = Path(cur_dir) / fname
            try:
                if not fpath.is_symlink():
                    total += fpath.stat().st_size
            except OSError:
                pass
    return total


_PROJECT_ROOT_SENTINELS = (
    "Cargo.toml",
    "pyproject.toml",
    "package.json",
    "CMakeLists.txt",
    "Makefile",
    "campaign.json",
)
_CACHEDIR_TAG_PREFIX = b"Signature: 8a477f597d28d172789f06886806bc55"


def _has_valid_cachedir_tag(path: Path) -> bool:
    tag = path / "CACHEDIR.TAG"
    if not tag.is_file() or tag.is_symlink():
        return False
    try:
        with tag.open("rb") as fh:
            return fh.read(len(_CACHEDIR_TAG_PREFIX)) == _CACHEDIR_TAG_PREFIX
    except OSError:
        return False


def _is_rust_target_cache(path: Path) -> bool:
    if any((path / sentinel).exists() for sentinel in _PROJECT_ROOT_SENTINELS):
        return False
    if _has_valid_cachedir_tag(path) or (path / ".rustc_info.json").is_file():
        return True
    has_cargo_profile_deps = (
        (path / "debug" / "deps").is_dir() or (path / "release" / "deps").is_dir()
    )
    if not has_cargo_profile_deps:
        return False
    return (
        path.name == "target"
        or (path / ".cargo-lock").is_file()
        or (path / "debug" / ".fingerprint").is_dir()
        or (path / "release" / ".fingerprint").is_dir()
    )


def _is_empty_work_dir(path: Path, campaign_root: Path) -> bool:
    if path.parent != campaign_root:
        return False
    if not path.name.startswith(_ABANDONED_WORK_PREFIXES):
        return False
    try:
        return not any(path.iterdir())
    except OSError:
        return False


def prune_campaign(
    campaign_root: Path,
    *,
    apply: bool = False,
    include_deps: bool = False,
) -> dict[str, Any]:
    """Audit or prune intermediate build caches and empty worker directories in a campaign."""
    root = campaign_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"campaign directory does not exist: {root}")

    protected = set(_PROTECTED_TOP_DIRS)
    if not include_deps:
        protected.add("deps")

    my_uid = os.getuid()
    candidates: list[dict[str, Any]] = []
    foreign_owned_count = 0
    foreign_owned_sample: list[str] = []

    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        rel_cur = cur_path.relative_to(root)

        # Never descend into protected top-level directories
        if rel_cur == Path("."):
            dirnames[:] = sorted(d for d in dirnames if d not in protected)

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            dpath = cur_path / dname
            if dpath.is_symlink():
                continue
            rel_d = dpath.relative_to(root).as_posix()
            reason = ""
            if dname in _ALWAYS_PRUNABLE_CACHE_DIRS:
                reason = "build-cache"
            elif _is_rust_target_cache(dpath):
                reason = "rust-target-cache"
            elif include_deps and rel_d == "deps":
                reason = "deps-cache"
            elif _is_empty_work_dir(dpath, root):
                reason = "empty-worker-dir"

            if reason:
                candidates.append(
                    {
                        "path": rel_d,
                        "absPath": str(dpath),
                        "reason": reason,
                        "bytes": _dir_size_bytes(dpath),
                    }
                )
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fpath = cur_path / fname
            try:
                st = fpath.lstat()
                if st.st_uid != my_uid:
                    foreign_owned_count += 1
                    if len(foreign_owned_sample) < 20:
                        foreign_owned_sample.append(fpath.relative_to(root).as_posix())
            except OSError:
                pass

    removed: list[str] = []
    failed: list[dict[str, str]] = []
    reclaimed_bytes = 0
    reclaimable_bytes = sum(int(c["bytes"]) for c in candidates)

    if apply:
        for item in candidates:
            target = Path(item["absPath"])
            try:
                shutil.rmtree(target)
                removed.append(item["path"])
                reclaimed_bytes += int(item["bytes"])
            except OSError as exc:
                failed.append({"path": item["path"], "error": str(exc)})

    return {
        "schemaVersion": 1,
        "campaign": str(root),
        "applied": apply,
        "includeDeps": include_deps,
        "candidateCount": len(candidates),
        "reclaimableBytes": reclaimable_bytes,
        "reclaimedBytes": reclaimed_bytes,
        "removedCount": len(removed),
        "candidates": [
            {"path": c["path"], "reason": c["reason"], "bytes": c["bytes"]}
            for c in candidates
        ],
        "removed": removed,
        "failed": failed,
        "foreignOwnedFileCount": foreign_owned_count,
        "foreignOwnedSample": foreign_owned_sample,
    }
