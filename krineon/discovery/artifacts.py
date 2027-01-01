"""Bounded, offline artifact indexing, extraction, and restoration coverage."""

from __future__ import annotations

import hashlib
import json
import os
import resource
import shutil
import stat
import struct
import subprocess
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable


ARCHIVE_SUFFIXES = (".zip", ".jar", ".war", ".ear", ".apk", ".whl", ".asar", ".tar", ".tgz", ".tar.gz")
RUNTIME_NAMES = ("rt.jar", "mscorlib.dll", "libc.so", "libpython")


class ArtifactError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArtifactLimits:
    max_members: int = 100_000
    max_member_bytes: int = 256 * 1024 * 1024
    max_decoded_bytes: int = 2 * 1024 * 1024 * 1024
    max_ratio: int = 1_000


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _identity(path: Path) -> tuple[int, int, int, int, str]:
    st = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise ArtifactError("artifact must be a regular file")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, _sha256_file(path))


def _safe_member(name: str) -> PurePosixPath:
    normalized = PurePosixPath(name.replace("\\", "/"))
    if normalized.is_absolute() or not normalized.parts or ".." in normalized.parts:
        raise ArtifactError(f"unsafe archive member path: {name!r}")
    if normalized.parts[0].endswith(":"):
        raise ArtifactError(f"drive-qualified archive member path: {name!r}")
    return normalized


_ASAR_MAX_HEADER_BYTES = 32 * 1024 * 1024


def _parse_asar_header(path: Path) -> tuple[int, dict[str, Any]]:
    """Parse an Electron ASAR Chromium-Pickle header safely, returning (payload_base_offset, root_json)."""
    fsize = path.stat().st_size
    if fsize < 16:
        raise ArtifactError("asar archive too small for header")
    with path.open("rb") as fh:
        prefix = fh.read(16)
        _outer_size, header_size, _inner_size, json_len = struct.unpack("<4I", prefix)
        if header_size < 8 or json_len > header_size or json_len > _ASAR_MAX_HEADER_BYTES:
            raise ArtifactError(f"invalid asar header sizes (header_size={header_size}, json_len={json_len})")
        base_offset = 8 + header_size
        if base_offset > fsize or 16 + json_len > fsize:
            raise ArtifactError("asar header exceeds archive file size")
        raw_json = fh.read(json_len)
    try:
        doc = json.loads(raw_json.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ArtifactError(f"invalid asar JSON header: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("files"), dict):
        raise ArtifactError("asar header JSON missing top-level 'files' map")
    return base_offset, doc


def _iter_asar_members(
    tree: dict[str, Any],
    *,
    base_offset: int,
    file_size: int,
    prefix: str = "",
) -> Iterable[tuple[str, int, int, str]]:
    """Yield (rel_path, size, abs_offset, kind) for every entry in an ASAR header tree."""
    files_map = tree.get("files")
    if not isinstance(files_map, dict):
        return
    for name, meta in sorted(files_map.items()):
        if not isinstance(meta, dict):
            continue
        rel = f"{prefix}/{name}" if prefix else str(name)
        if "link" in meta:
            yield (rel, 0, 0, "symlink")
        elif isinstance(meta.get("files"), dict):
            yield (rel, 0, 0, "directory")
            yield from _iter_asar_members(meta, base_offset=base_offset, file_size=file_size, prefix=rel)
        elif meta.get("unpacked"):
            yield (rel, int(meta.get("size") or 0), 0, "unpacked-external")
        else:
            size = int(meta.get("size") or 0)
            rel_off = int(meta.get("offset") or 0)
            abs_off = base_offset + rel_off
            if rel_off < 0 or size < 0 or abs_off + size > file_size:
                raise ArtifactError(f"asar member out of bounds: {rel!r}")
            yield (rel, size, abs_off, "file")


def _archive_kind(path: Path) -> str:
    lower = path.name.lower()
    if zipfile.is_zipfile(path):
        return "zip"
    if tarfile.is_tarfile(path):
        return "tar"
    if lower.endswith(".asar"):
        try:
            _parse_asar_header(path)
            return "asar"
        except ArtifactError:
            return "asar-opaque"
    return "binary"


def index_artifact(path: Path, *, limits: ArtifactLimits = ArtifactLimits()) -> dict[str, Any]:
    source = path.expanduser().resolve()
    before = _identity(source)
    kind = _archive_kind(source)
    entries: list[dict[str, Any]] = []
    decoded = 0

    def account(name: str, size: int, compressed: int, member_kind: str, *, offset: int | None = None) -> None:
        nonlocal decoded
        safe = _safe_member(name)
        if len(entries) >= limits.max_members:
            raise ArtifactError("archive member limit exceeded")
        if size < 0 or size > limits.max_member_bytes:
            raise ArtifactError(f"archive member exceeds decoded-byte limit: {name!r}")
        decoded += size
        if decoded > limits.max_decoded_bytes:
            raise ArtifactError("archive decoded-byte budget exceeded")
        ratio = size / max(1, compressed)
        if ratio > limits.max_ratio:
            raise ArtifactError(f"archive compression-ratio limit exceeded: {name!r}")
        record: dict[str, Any] = {
            "path": safe.as_posix(),
            "size": size,
            "compressedSize": compressed,
            "kind": member_kind,
        }
        if offset is not None:
            record["payloadOffset"] = offset
        entries.append(record)

    if kind == "zip":
        with zipfile.ZipFile(source) as archive:
            for info in archive.infolist():
                mode = (info.external_attr >> 16) & 0xFFFF
                member_kind = "symlink" if stat.S_ISLNK(mode) else ("directory" if info.is_dir() else "file")
                account(info.filename, info.file_size, info.compress_size, member_kind)
    elif kind == "tar":
        with tarfile.open(source, "r:*") as archive:
            for info in archive:
                member_kind = "symlink" if (info.issym() or info.islnk()) else ("directory" if info.isdir() else "file")
                account(info.name, int(info.size), int(info.size), member_kind, offset=int(info.offset_data))
    elif kind == "asar":
        base_offset, header_doc = _parse_asar_header(source)
        for rel, size, abs_off, member_kind in _iter_asar_members(header_doc, base_offset=base_offset, file_size=before[2]):
            account(rel, size, size, member_kind, offset=abs_off if member_kind == "file" else None)
    else:
        entries.append({"path": source.name, "size": before[2], "compressedSize": before[2], "kind": "opaque"})
        decoded = before[2]

    if decoded / max(1, before[2]) > limits.max_ratio:
        raise ArtifactError("archive aggregate compression-ratio limit exceeded")

    after = _identity(source)
    if before != after:
        raise ArtifactError("artifact identity changed while indexing")
    return {
        "schemaVersion": "artifact-index/v1",
        "source": str(source),
        "sourceSha256": before[4],
        "sourceIdentity": {"device": before[0], "inode": before[1], "size": before[2], "mtimeNs": before[3]},
        "kind": kind,
        "memberCount": len(entries),
        "decodedBytes": decoded,
        "limits": limits.__dict__,
        "entries": entries,
    }


def extract_artifact(path: Path, output: Path, *, limits: ArtifactLimits = ArtifactLimits()) -> dict[str, Any]:
    source = path.expanduser().resolve()
    destination = output.expanduser().resolve()
    before = _identity(source)
    index = index_artifact(source, limits=limits)
    destination.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []

    def target_for(name: str) -> Path:
        rel = _safe_member(name)
        target = (destination / Path(*rel.parts)).resolve()
        try:
            target.relative_to(destination)
        except ValueError as exc:
            raise ArtifactError(f"member escapes extraction root: {name!r}") from exc
        return target

    if index["kind"] == "zip":
        with zipfile.ZipFile(source) as archive:
            for info in archive.infolist():
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ArtifactError(f"symlink member rejected: {info.filename!r}")
                target = target_for(info.filename)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                extracted.append(str(target.relative_to(destination)))
    elif index["kind"] == "tar":
        with tarfile.open(source, "r:*") as archive:
            for info in archive:
                if info.issym() or info.islnk():
                    raise ArtifactError(f"link member rejected: {info.name!r}")
                target = target_for(info.name)
                if info.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not info.isfile():
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                src = archive.extractfile(info)
                if src is None:
                    raise ArtifactError(f"unable to read archive member: {info.name!r}")
                with src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                extracted.append(str(target.relative_to(destination)))
    elif index["kind"] == "asar":
        base_offset, header_doc = _parse_asar_header(source)
        with source.open("rb") as asar_fh:
            for rel, size, abs_off, member_kind in _iter_asar_members(header_doc, base_offset=base_offset, file_size=before[2]):
                if member_kind == "symlink":
                    raise ArtifactError(f"symlink member rejected: {rel!r}")
                if member_kind == "unpacked-external":
                    continue
                target = target_for(rel)
                if member_kind == "directory":
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                asar_fh.seek(abs_off)
                remaining = size
                with target.open("xb") as dst:
                    while remaining > 0:
                        chunk = asar_fh.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise ArtifactError(f"truncated asar member: {rel!r}")
                        dst.write(chunk)
                        remaining -= len(chunk)
                extracted.append(str(target.relative_to(destination)))
    else:
        target = destination / source.name
        with source.open("rb") as src, target.open("xb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        extracted.append(target.name)

    if before != _identity(source):
        raise ArtifactError("artifact identity changed while extracting")
    return {**index, "extractionRoot": str(destination), "extractedFiles": extracted}


def _sandbox_prefix(workdir: Path) -> list[str]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return []
    return [
        bwrap,
        "--unshare-net",
        "--die-with-parent",
        "--ro-bind", "/", "/",
        "--bind", str(workdir), str(workdir),
        "--chdir", str(workdir),
    ]


def _limit_child(max_output_bytes: int) -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (max_output_bytes, max_output_bytes))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def restore_sources(extraction_root: Path, output: Path, *, timeout: int = 120, max_output_bytes: int = 512 * 1024 * 1024) -> dict[str, Any]:
    root = extraction_root.expanduser().resolve()
    destination = output.expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    candidates: dict[str, Path] = {}
    excluded: list[dict[str, str]] = []
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        lower = candidate.name.lower()
        rel = candidate.relative_to(root).as_posix()
        if any(name in lower for name in RUNTIME_NAMES):
            excluded.append({"path": rel, "reason": "standard-runtime"})
            continue
        digest = _sha256_file(candidate)
        candidates.setdefault(digest, candidate)

    def restore_one(item: tuple[str, Path]) -> tuple[str, dict[str, Any]]:
        digest, candidate = item
        suffix = candidate.suffix.lower()
        rel = candidate.relative_to(root).as_posix()
        tool: str | None = None
        argv: list[str] = []
        out_dir = destination / digest[:2] / digest
        out_dir.mkdir(parents=True, exist_ok=True)
        if suffix in {".apk", ".dex", ".jar"} and shutil.which("jadx"):
            tool = "jadx"
            argv = [shutil.which("jadx") or "jadx", "--no-imports", "-d", str(out_dir), str(candidate)]
        elif suffix == ".class" and shutil.which("javap"):
            tool = "javap"
            argv = [shutil.which("javap") or "javap", "-c", "-p", str(candidate)]
        elif suffix == ".dll" and shutil.which("ilspycmd"):
            tool = "ilspycmd"
            argv = [shutil.which("ilspycmd") or "ilspycmd", "-p", "-o", str(out_dir), str(candidate)]
        elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".java", ".cs", ".c", ".cc", ".cpp", ".h", ".rs", ".go"}:
            target = out_dir / candidate.name
            shutil.copy2(candidate, target, follow_symlinks=False)
            return "restored", {"path": rel, "sha256": digest, "method": "source-copy", "outputs": [str(target)]}
        else:
            return "unresolved", {"path": rel, "sha256": digest, "reason": "no-offline-restorer"}
        sandbox = _sandbox_prefix(out_dir)
        if not sandbox:
            return "unresolved", {"path": rel, "sha256": digest, "reason": "sandbox-unavailable"}
        try:
            proc = subprocess.run(
                [*sandbox, *argv],
                cwd=out_dir,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
                preexec_fn=lambda: _limit_child(max_output_bytes),
            )
            if proc.returncode != 0:
                return "unresolved", {"path": rel, "sha256": digest, "reason": f"{tool}-exit-{proc.returncode}"}
            if tool == "javap":
                target = out_dir / f"{candidate.stem}.javap.txt"
                target.write_bytes(proc.stdout[:max_output_bytes])
            outputs = [str(p) for p in out_dir.rglob("*") if p.is_file() and not p.is_symlink()]
            return "restored", {"path": rel, "sha256": digest, "method": tool, "outputs": outputs}
        except (OSError, subprocess.TimeoutExpired) as exc:
            return "unresolved", {"path": rel, "sha256": digest, "reason": type(exc).__name__}

    restored: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, max(1, os.cpu_count() or 1))) as pool:
        for disposition, record in pool.map(restore_one, sorted(candidates.items())):
            (restored if disposition == "restored" else unresolved).append(record)

    total = len(restored) + len(unresolved)
    return {
        "schemaVersion": "restoration-coverage/v3",
        "sourceRoot": str(root),
        "outputRoot": str(destination),
        "uniqueCandidates": total,
        "restoredCount": len(restored),
        "unresolvedCount": len(unresolved),
        "excludedCount": len(excluded),
        "coverage": (len(restored) / total) if total else 1.0,
        "restored": restored,
        "unresolved": unresolved,
        "excluded": excluded,
        "decompilerSandbox": "bwrap-unshare-net" if shutil.which("bwrap") else "unavailable-fail-closed",
    }


def ingest_artifact(path: Path, output: Path, *, restore: bool = False, limits: ArtifactLimits = ArtifactLimits()) -> dict[str, Any]:
    destination = output.expanduser().resolve()
    extraction = destination / "extracted"
    index = extract_artifact(path, extraction, limits=limits)
    coverage = restore_sources(extraction, destination / "restored") if restore else None
    manifest = {"artifact": index, "restoration": coverage}
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "artifact-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest
