"""Clean-room read-only target checkout isolation & first-principles repo search.

Eliminates two recurring campaign hygiene failures:
  1. Target checkout mutation: materializes pinned revisions into a read-only
     (`0444` files / `0555` dirs) isolated directory (via `git archive` with
     zero `.git/` metadata, or optional detached `git worktree`) with a
     re-verifiable SHA-256 manifest and Docker/nsjail `:ro` bind-mount arg.
  2. First-principles contamination: provides a standardized repo search &
     file-listing helper that unconditionally prunes `.git/`, `docs/`,
     `CHANGELOG*`, `RELEASES*`, `README*`, `deny.toml`, CI directories, and
     advisory/history prose files.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

from krineon.kernel.spec import sha256_file
from krineon.store import CampaignStore

# Directory names pruned unconditionally during clean-room traversal & search.
# v3.1 Self-Hardening (CVE-2026-55607): strip AI-agent instruction/config directories so an
# untrusted target repo can NEVER auto-inject prompts or hooks into workers auditing $RO_SRC.
CLEANROOM_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".github",
        ".gitlab",
        ".circleci",
        ".buildkite",
        ".azure-pipelines",
        ".claude",
        ".cursor",
        ".agents",
        ".codex",
        ".windsurf",
        ".aider",
        ".copilot",
        ".gemini",
        "docs",
        "doc",
        "documentation",
        "changelogs",
        "release-notes",
        "advisories",
        "security-advisories",
        "node_modules",
        "target",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "vendor",
    }
)

# Always-excluded contamination / history / advisory / AI-agent prompt-injection filenames (case-insensitive).
CLEANROOM_EXCLUDED_FILE_RE: re.Pattern[str] = re.compile(
    r"^(?:"
    r"changelog(?:\.[^/]+)?|"
    r"releases?(?:[-_.]notes?)?(?:\.[^/]+)?|"
    r"readme(?:\.[^/]+)?|"
    r"history(?:\.[^/]+)?|"
    r"changes(?:\.[^/]+)?|"
    r"news(?:\.[^/]+)?|"
    r"security(?:\.[^/]+)?|"
    r"advisor(?:y|ies)(?:\.[^/]+)?|"
    r"deny\.toml|"
    r"claude\.md|"
    r"agents\.md|"
    r"gemini\.md|"
    r"copilot-instructions\.md|"
    r"\.cursorrules|"
    r"\.cursorignore|"
    r"\.windsurfrules|"
    r"\.clinerules|"
    r"\.mcp\.json|"
    r"\.zshenv|"
    r"\.git(?:ignore|attributes|modules|keep)?"
    r")$",
    re.IGNORECASE,
)

# Prose documentation suffixes excluded from code search by default.
_PROSE_DOC_SUFFIXES: frozenset[str] = frozenset({".md", ".markdown", ".rst", ".adoc"})


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def is_cleanroom_excluded_dir(name: str) -> bool:
    """Return True when a single directory component is excluded from clean-room access."""
    low = name.strip().lower()
    if not low:
        return False
    return low in CLEANROOM_EXCLUDED_DIRS or low.startswith(".git")


def is_cleanroom_excluded(
    rel_path: str | Path,
    *,
    exclude_markdown: bool = False,
) -> bool:
    """Return True when a repository-relative path is excluded under first-principles policy."""
    cleaned = str(rel_path).replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    posix = PurePosixPath(cleaned)
    parts = posix.parts
    if not parts:
        return False
    for parent in parts[:-1]:
        if is_cleanroom_excluded_dir(parent):
            return True
    name = parts[-1]
    if is_cleanroom_excluded_dir(name):
        return True
    if CLEANROOM_EXCLUDED_FILE_RE.match(name):
        return True
    if exclude_markdown and posix.suffix.lower() in _PROSE_DOC_SUFFIXES:
        return True
    return False


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def list_cleanroom_files(
    source_root: Path,
    *,
    globs: list[str] | None = None,
    include_markdown: bool = False,
    max_files: int = 50_000,
) -> dict[str, Any]:
    """List non-excluded repository files cleanly without descending into excluded dirs."""
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"search source directory does not exist: {root}")

    files: list[str] = []
    dirs_pruned = 0
    files_excluded = 0
    truncated = False

    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if is_cleanroom_excluded_dir(dname):
                dirs_pruned += 1
                continue
            full_dir = cur_path / dname
            if full_dir.is_symlink():
                dirs_pruned += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_file = cur_path / fname
            if full_file.is_symlink() or not full_file.is_file():
                files_excluded += 1
                continue
            rel = full_file.relative_to(root).as_posix()
            if is_cleanroom_excluded(rel, exclude_markdown=not include_markdown):
                files_excluded += 1
                continue
            if globs and not any(
                fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fname, pat) for pat in globs
            ):
                continue
            if len(files) >= max_files:
                truncated = True
                break
            files.append(rel)
        if truncated:
            break

    return {
        "schemaVersion": 1,
        "source": str(root),
        "mode": "files-only",
        "fileCount": len(files),
        "filesExcluded": files_excluded,
        "dirsPruned": dirs_pruned,
        "truncated": truncated,
        "includeMarkdown": include_markdown,
        "files": files,
    }


def cleanroom_search(
    source_root: Path,
    pattern: str,
    *,
    globs: list[str] | None = None,
    case_sensitive: bool = True,
    literal: bool = False,
    max_matches: int = 200,
    max_file_bytes: int = 2_000_000,
    include_markdown: bool = False,
) -> dict[str, Any]:
    """Search repository source files while strictly excluding history, docs, and advisory files."""
    if not pattern:
        raise ValueError("search pattern must be non-empty")
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"search source directory does not exist: {root}")

    flags = 0 if case_sensitive else re.IGNORECASE
    regex = re.compile(re.escape(pattern) if literal else pattern, flags)

    matches: list[dict[str, Any]] = []
    files_scanned = 0
    files_excluded = 0
    dirs_pruned = 0
    truncated = False

    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if is_cleanroom_excluded_dir(dname):
                dirs_pruned += 1
                continue
            full_dir = cur_path / dname
            if full_dir.is_symlink():
                dirs_pruned += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_file = cur_path / fname
            if full_file.is_symlink() or not full_file.is_file():
                files_excluded += 1
                continue
            rel = full_file.relative_to(root).as_posix()
            if is_cleanroom_excluded(rel, exclude_markdown=not include_markdown):
                files_excluded += 1
                continue
            if globs and not any(
                fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fname, pat) for pat in globs
            ):
                continue
            try:
                size = full_file.stat().st_size
                if size > max_file_bytes:
                    files_excluded += 1
                    continue
                raw = full_file.read_bytes()
            except OSError:
                continue
            if _is_binary_bytes(raw[:4096]):
                files_excluded += 1
                continue

            files_scanned += 1
            text = raw.decode("utf-8", errors="replace")
            for line_no, line_text in enumerate(text.splitlines(), 1):
                if regex.search(line_text):
                    matches.append(
                        {
                            "filePath": rel,
                            "line": line_no,
                            "text": line_text[:400],
                        }
                    )
                    if len(matches) >= max_matches:
                        truncated = True
                        break
            if truncated:
                break
        if truncated:
            break

    return {
        "schemaVersion": 1,
        "source": str(root),
        "pattern": pattern,
        "literal": literal,
        "caseSensitive": case_sensitive,
        "includeMarkdown": include_markdown,
        "filesScanned": files_scanned,
        "filesExcluded": files_excluded,
        "dirsPruned": dirs_pruned,
        "matchCount": len(matches),
        "truncated": truncated,
        "matches": matches,
    }


def _chmod_tree_readonly(root: Path) -> None:
    """Lock all files (0444/0555) and directories (0555) read-only, bottom-up."""
    for cur_dir, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        cur_path = Path(cur_dir)
        for fname in filenames:
            fpath = cur_path / fname
            if fpath.is_symlink():
                continue
            try:
                mode = fpath.stat().st_mode
                exec_bits = mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                target_mode = (0o555 if exec_bits else 0o444)
                fpath.chmod(target_mode)
            except OSError:
                pass
        for dname in dirnames:
            dpath = cur_path / dname
            if dpath.is_symlink():
                continue
            try:
                dpath.chmod(0o555)
            except OSError:
                pass
    try:
        root.chmod(0o555)
    except OSError:
        pass


def _chmod_tree_writable(root: Path) -> None:
    """Restore owner write bits top-down to permit safe teardown."""
    if not root.exists():
        return
    try:
        root.chmod(0o700)
    except OSError:
        pass
    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        for dname in dirnames:
            dpath = cur_path / dname
            if not dpath.is_symlink():
                try:
                    dpath.chmod(0o700)
                except OSError:
                    pass
        for fname in filenames:
            fpath = cur_path / fname
            if not fpath.is_symlink():
                try:
                    fpath.chmod(0o600)
                except OSError:
                    pass


def remove_isolated_checkout(isolated_root: Path) -> None:
    """Safely remove a read-only isolated checkout directory."""
    target = isolated_root.expanduser().resolve()
    if not target.exists():
        return
    _chmod_tree_writable(target)
    shutil.rmtree(target)


def _hash_tree(root: Path) -> tuple[dict[str, str], str]:
    """Hash every regular file in root and compute a deterministic tree SHA-256."""
    file_hashes: dict[str, str] = {}
    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        dirnames[:] = sorted(d for d in dirnames if not (cur_path / d).is_symlink())
        for fname in sorted(filenames):
            fpath = cur_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(root).as_posix()
            if rel == ".git":
                continue
            file_hashes[rel] = sha256_file(fpath)
    tree_hash = hashlib.sha256(
        json.dumps(file_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return file_hashes, tree_hash


def _resolve_git_revision(source_root: Path, revision: str) -> str:
    if (source_root / ".git").exists() and shutil.which("git"):
        proc = subprocess.run(
            ["git", "-C", str(source_root), "rev-parse", "--verify", f"{revision}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return revision


def isolate_checkout(
    store: CampaignStore,
    source_root: Path,
    *,
    revision: str = "HEAD",
    mode: str = "archive",
    dest_dir: Path | None = None,
    strip_excluded: bool = True,
    allow_unsafe_worktree: bool = False,
) -> dict[str, Any]:
    """Create a read-only isolated target checkout with SHA-256 manifest & `:ro` mount spec.

    v3.1 Self-Hardening (CVE-2026-55607): ``archive`` mode (zero ``.git/``, stripped AI agent
    instruction files/dirs like ``CLAUDE.md``, ``AGENTS.md``, ``GEMINI.md``, ``.claude/``,
    ``.cursor/``, ``.codex/``, ``.agents/``, ``.cursorrules``) is mandatory by default to
    prevent prompt injection and ``.git`` worktree metadata collisions.
    """
    if mode not in {"archive", "worktree"}:
        raise ValueError(f"unsupported isolation mode {mode!r}; expected 'archive'")
    if mode == "worktree" and not allow_unsafe_worktree:
        raise ValueError(
            "isolate-checkout --mode worktree is retired for untrusted repos to prevent .git worktree "
            "metadata collisions (CVE-2026-55607); use --mode archive (zero .git/)"
        )
    src = source_root.expanduser().resolve()
    if not src.is_dir():
        raise ValueError(f"source checkout does not exist: {src}")

    resolved_rev = _resolve_git_revision(src, revision)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", resolved_rev)[:16] or "pinned"
    dest = (
        dest_dir.expanduser().resolve()
        if dest_dir is not None
        else (store.root / "checkouts" / f"ro-{mode}-{slug}").resolve()
    )
    if dest.exists():
        remove_isolated_checkout(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)

    stripped_paths: list[str] = []
    has_git = (src / ".git").exists() and bool(shutil.which("git"))

    if mode == "worktree":
        if not has_git:
            raise ValueError(f"worktree isolation requires a git repository: {src}")
        subprocess.run(
            ["git", "-C", str(src), "worktree", "prune"],
            capture_output=True,
            check=False,
            timeout=30,
        )
        proc = subprocess.run(
            ["git", "-C", str(src), "worktree", "add", "--detach", str(dest), resolved_rev],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git worktree add failed: {(proc.stderr or proc.stdout).strip()[-500:]}")
    else:
        if has_git:
            archive = subprocess.run(
                ["git", "-C", str(src), "archive", "--format=tar", resolved_rev],
                capture_output=True,
                check=False,
                timeout=120,
            )
            if archive.returncode != 0:
                diag = archive.stderr.decode("utf-8", "replace")[-500:]
                raise RuntimeError(f"git archive failed for {resolved_rev}: {diag}")
            dest.mkdir(parents=True, exist_ok=True)
            untar = subprocess.run(
                ["tar", "-xf", "-", "-C", str(dest)],
                input=archive.stdout,
                capture_output=True,
                check=False,
                timeout=120,
            )
            if untar.returncode != 0:
                raise RuntimeError("failed to extract pinned git archive into isolated checkout")
        else:
            shutil.copytree(
                src,
                dest,
                symlinks=False,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules", ".venv", "target"),
            )

        if strip_excluded:
            for cur_dir, dirnames, filenames in os.walk(dest, topdown=True, followlinks=False):
                cur_path = Path(cur_dir)
                keep_dirs: list[str] = []
                for dname in list(dirnames):
                    dpath = cur_path / dname
                    if is_cleanroom_excluded_dir(dname):
                        stripped_paths.append(dpath.relative_to(dest).as_posix() + "/")
                        shutil.rmtree(dpath, ignore_errors=True)
                    else:
                        keep_dirs.append(dname)
                dirnames[:] = keep_dirs
                for fname in filenames:
                    fpath = cur_path / fname
                    rel = fpath.relative_to(dest).as_posix()
                    if is_cleanroom_excluded(rel, exclude_markdown=False):
                        stripped_paths.append(rel)
                        fpath.unlink(missing_ok=True)

    file_hashes, tree_sha256 = _hash_tree(dest)
    _chmod_tree_readonly(dest)

    manifest = {
        "schemaVersion": 1,
        "source": str(src),
        "revision": resolved_rev,
        "mode": mode,
        "isolatedPath": str(dest),
        "readOnly": True,
        "gitMetadataPresent": (dest / ".git").exists(),
        "stripExcluded": strip_excluded if mode == "archive" else False,
        "strippedCount": len(stripped_paths),
        "strippedSample": sorted(stripped_paths)[:50],
        "fileCount": len(file_hashes),
        "treeSha256": tree_sha256,
        "dockerMountArg": f"{dest}:/workspace:ro",
        "createdAt": _utc_now(),
        "files": file_hashes,
    }
    manifest_path = dest.with_name(f"{dest.name}.manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    blob_sha = store.put_blob(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        media_type="application/json",
    )
    node_id = f"CHECKOUT-{tree_sha256[:16]}"
    store.upsert_node(
        node_id,
        "isolated_checkout",
        fingerprint=tree_sha256,
        payload={
            "source": str(src),
            "revision": resolved_rev,
            "mode": mode,
            "isolatedPath": str(dest),
            "manifestPath": str(manifest_path),
            "readOnly": True,
            "gitMetadataPresent": manifest["gitMetadataPresent"],
            "fileCount": len(file_hashes),
            "strippedCount": len(stripped_paths),
            "treeSha256": tree_sha256,
            "dockerMountArg": manifest["dockerMountArg"],
        },
        blob_sha256=blob_sha,
    )

    return {
        "schemaVersion": 1,
        "nodeId": node_id,
        "blobSha256": blob_sha,
        "source": str(src),
        "revision": resolved_rev,
        "mode": mode,
        "isolatedPath": str(dest),
        "manifestPath": str(manifest_path),
        "readOnly": True,
        "gitMetadataPresent": manifest["gitMetadataPresent"],
        "fileCount": len(file_hashes),
        "strippedCount": len(stripped_paths),
        "treeSha256": tree_sha256,
        "dockerMountArg": manifest["dockerMountArg"],
    }


def verify_isolated_checkout(isolated_root: Path, *, manifest_path: Path | None = None) -> dict[str, Any]:
    """Verify an isolated checkout still matches its pinned SHA-256 manifest and stays read-only."""
    target = isolated_root.expanduser().resolve()
    mpath = (
        manifest_path.expanduser().resolve()
        if manifest_path is not None
        else target.with_name(f"{target.name}.manifest.json")
    )
    if not target.is_dir():
        raise ValueError(f"isolated checkout does not exist: {target}")
    if not mpath.is_file():
        raise ValueError(f"isolated checkout manifest not found: {mpath}")

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    expected_files: dict[str, str] = dict(manifest.get("files") or {})
    actual_files, actual_tree = _hash_tree(target)

    modified = sorted(
        rel for rel in expected_files if rel in actual_files and actual_files[rel] != expected_files[rel]
    )
    missing = sorted(rel for rel in expected_files if rel not in actual_files)
    added = sorted(rel for rel in actual_files if rel not in expected_files)

    writable_entries: list[str] = []
    if target.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
        writable_entries.append(".")
    for rel in actual_files:
        fpath = target / rel
        if fpath.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            writable_entries.append(rel)

    clean = (
        not modified
        and not missing
        and not added
        and not writable_entries
        and actual_tree == manifest.get("treeSha256")
    )
    return {
        "schemaVersion": 1,
        "isolatedPath": str(target),
        "manifestPath": str(mpath),
        "clean": clean,
        "expectedTreeSha256": manifest.get("treeSha256"),
        "actualTreeSha256": actual_tree,
        "modified": modified,
        "missing": missing,
        "added": added,
        "writableEntries": writable_entries[:50],
    }
