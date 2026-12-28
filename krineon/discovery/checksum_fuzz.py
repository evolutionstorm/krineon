"""Checksum-transparent fuzzing & witness integrity repair for coverage-guided discovery.

When a parser validates an outer CRC32, Adler32, or length envelope before parsing inner
structured records, byte-level fuzzers stall at the outer gate. This module:

1. Detects integrity-check branches statically (CRC32/Adler32/checksum comparisons) and
   dynamically (probing whether single-bit payload flips are uniformly rejected).
2. Builds a disposable exploration fuzzer with the detected outer checksum gate relaxed
   inside a temporary copy of the source (never modifying the pinned ``ProofKernel`` target).
3. Repairs outer CRC32, Adler32, XOR/sum checksum, PNG chunk CRC, or length fields on
   discovered crash witnesses before submitting them to the unmodified ``ProofKernel``.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import dataclasses
import re
import struct
import zlib
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.fuzz_build import FuzzBuild, build_fuzzer, fuzz_env, run_group
from krineon.kernel import OracleId, ProofKernel, TargetKind, TargetSpec

# Matches conditional guards comparing a checksum/crc/adler variable to an expected value
_CHECKSUM_GUARD_RE = re.compile(
    r"""(?m)^([ \t]*if\s*\()([^\n;{}]*\b\w*(?:crc|crc32|adler|adler32|cksum|checksum|csum|chksum|digest_sum)\w*[^\n;{}]*!=[^\n;{}]*)(\))""",
    re.IGNORECASE,
)
_CHECKSUM_EQ_NEG_RE = re.compile(
    r"""(?m)^([ \t]*if\s*\(\s*!)([^\n;{}]*\b(?:verify_crc|check_crc|valid_crc|check_checksum|verify_checksum|valid_adler)\w*\s*\([^)]*\))(\s*\))""",
    re.IGNORECASE,
)
_CHECKSUM_HINT_RE = re.compile(
    r"(?:crc32|adler32|0xedb88320|0x04c11db7|65521|checksum|cksum|csum|chksum)",
    re.IGNORECASE,
)
_PNG_SIG = b"\x89PNG\r\n\x1a\n"


def detect_integrity_gates(source_root: Path) -> list[dict[str, Any]]:
    """Locate C/C++ source guards that enforce outer CRC32/Adler32/checksum validation."""
    root = source_root.expanduser().resolve()
    gates: list[dict[str, Any]] = []
    if not root.is_dir():
        return gates
    for path in sorted(root.rglob("*"))[:400]:
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            continue
        rel = path.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:262144]
        except OSError:
            continue
        if not _CHECKSUM_HINT_RE.search(text):
            continue
        for pat in (_CHECKSUM_GUARD_RE, _CHECKSUM_EQ_NEG_RE):
            for match in pat.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                algo = "adler32" if "adler" in match.group(0).lower() else "crc32"
                gates.append(
                    {
                        "filePath": rel,
                        "line": line_no,
                        "algorithm": algo,
                        "predicate": match.group(0).strip()[:160],
                    }
                )
    return gates


def neutralize_integrity_gates_in_tree(src_copy: Path) -> int:
    """Relax detected outer checksum guards inside a disposable exploration copy ``src_copy``."""
    patched_count = 0
    for path in sorted(src_copy.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not _CHECKSUM_HINT_RE.search(text):
            continue
        updated = _CHECKSUM_GUARD_RE.sub(lambda m: f"{m.group(1)}0 && ({m.group(2)}){m.group(3)}", text)
        updated = _CHECKSUM_EQ_NEG_RE.sub(lambda m: f"{m.group(1)}1 && ({m.group(2)}){m.group(3)}", updated)
        if updated != text:
            path.write_text(updated, encoding="utf-8")
            patched_count += 1
    return patched_count


def probe_checksum_sensitivity(
    binary: Path,
    seed: bytes,
    work_dir: Path,
    *,
    sample_offsets: int = 6,
) -> bool:
    """Return True when flipping single bits in ``seed`` uniformly drops coverage below the seed's coverage."""
    if len(seed) < 8 or not binary.is_file():
        return False
    probe_dir = work_dir / "csum-probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    cov_re = re.compile(r"\bcov:\s*(\d+)\b")

    def _cov_for(data: bytes, tag: str) -> int:
        f = probe_dir / f"{tag}.bin"
        f.write_bytes(data)
        _, log = run_group(
            [str(binary), "-runs=1", str(f)],
            cwd=probe_dir,
            env=fuzz_env(probe_dir),
            timeout=10,
            log_path=probe_dir / f"{tag}.log",
        )
        nums = [int(x) for x in cov_re.findall(log)]
        return max(nums, default=0)

    base_cov = _cov_for(seed, "base")
    if base_cov < 3:
        return False
    drops = 0
    step = max(1, len(seed) // max(1, sample_offsets))
    tested = 0
    for off in range(0, len(seed), step):
        if tested >= sample_offsets:
            break
        mut = bytearray(seed)
        mut[off] ^= 0x01
        tested += 1
        if _cov_for(bytes(mut), f"flip_{off}") < base_cov:
            drops += 1
    return tested >= 4 and drops == tested


def build_checksum_transparent_fuzzer(
    spec: TargetSpec,
    kernel: ProofKernel,
    oracle_id: OracleId,
    work_dir: Path,
) -> tuple[FuzzBuild, int]:
    """Build a temporary exploration fuzzer with outer checksum guards relaxed (never alters ``spec``)."""
    if spec.kind != TargetKind.GIT_BUILD:
        return FuzzBuild(reasons=["checksum-transparent build requires git-build target"]), 0
    cs_dir = work_dir / "checksum-relaxed"
    cs_src = cs_dir / "src"
    if not cs_src.exists():
        cs_dir.mkdir(parents=True, exist_ok=True)
        kernel._materialize_source(spec, cs_src)
    patched = neutralize_integrity_gates_in_tree(cs_src)
    if patched == 0:
        return FuzzBuild(reasons=["no checksum guards found to relax"]), 0
    relaxed_spec = dataclasses.replace(
        spec,
        spec_id=f"{spec.spec_id}-csum-relaxed",
        source_uri=str(cs_src),
    )
    fb = build_fuzzer(relaxed_spec, kernel, oracle_id, cs_dir / "build")
    return fb, patched


def _repair_png_chunks(raw: bytes) -> bytes | None:
    if not raw.startswith(_PNG_SIG) or len(raw) < 20:
        return None
    out = bytearray(_PNG_SIG)
    off = 8
    changed = False
    while off + 12 <= len(raw):
        clen = struct.unpack(">I", raw[off : off + 4])[0]
        if off + 12 + clen > len(raw):
            break
        ctype = raw[off + 4 : off + 8]
        cdata = raw[off + 8 : off + 8 + clen]
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        out.extend(raw[off : off + 8 + clen])
        out.extend(struct.pack(">I", crc))
        changed = True
        off += 12 + clen
    if not changed:
        return None
    out.extend(raw[off:])
    return bytes(out)


def repair_witness_checksums(raw: bytes) -> list[bytes]:
    """Generate candidate integrity-repaired witnesses (CRC32, Adler32, sum/XOR, PNG CRCs, length headers)."""
    if len(raw) < 5:
        return [raw]
    candidates: list[bytes] = []
    seen: set[bytes] = {raw}

    def _add(blob: bytes) -> None:
        if blob and blob not in seen and len(candidates) < 48:
            seen.add(blob)
            candidates.append(blob)

    # 1. PNG chunk CRCs
    if png := _repair_png_chunks(raw):
        _add(png)

    # 2. Trailing 4-byte CRC32 & Adler32 over [start:-4] for common header prefixes (0, 2, 4, 8)
    for start in (0, 2, 4, 8):
        if len(raw) <= start + 4:
            continue
        body = raw[start:-4]
        prefix = raw[:start]
        for fn in (lambda b: zlib.crc32(b) & 0xFFFFFFFF, lambda b: zlib.adler32(b) & 0xFFFFFFFF):
            val = fn(body)
            _add(prefix + body + struct.pack(">I", val))
            _add(prefix + body + struct.pack("<I", val))

    # 3. Leading / header-embedded 4-byte CRC32 & Adler32 at offsets 0, 4, 8 covering the trailing payload
    for off in (0, 4, 8):
        if len(raw) <= off + 4:
            continue
        head = raw[:off]
        tail = raw[off + 4 :]
        for payload in (tail, head + tail):
            if not payload:
                continue
            for fn in (lambda b: zlib.crc32(b) & 0xFFFFFFFF, lambda b: zlib.adler32(b) & 0xFFFFFFFF):
                val = fn(payload)
                _add(head + struct.pack(">I", val) + tail)
                _add(head + struct.pack("<I", val) + tail)

    # 4. Coupled 2-byte / 4-byte length header + trailing CRC32
    if len(raw) >= 12:
        for hdr_off in (0, 4):
            if len(raw) > hdr_off + 8:
                inner = raw[hdr_off + 4 : -4]
                for fmt in (">I", "<I"):
                    rebuilt = raw[:hdr_off] + struct.pack(fmt, len(inner)) + inner
                    crc = zlib.crc32(rebuilt) & 0xFFFFFFFF
                    _add(rebuilt + struct.pack(fmt, crc))
                    _add(rebuilt + struct.pack(fmt, zlib.crc32(inner) & 0xFFFFFFFF))

    # 5. Simple 1-byte / 2-byte XOR or additive trailing checksum
    body1 = raw[:-1]
    xor_val = 0
    for b in body1:
        xor_val ^= b
    _add(body1 + bytes([xor_val]))
    _add(body1 + bytes([sum(body1) & 0xFF]))
    return candidates
