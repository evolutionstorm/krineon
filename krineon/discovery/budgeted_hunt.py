"""Stateless compiler-native continuous test-input discovery (Phase 4 / P1 upgrade).

Bounded multi-round hunting (`--budget-minutes`, `--max-rounds`):
  - C / C++ `stdin` and `file` targets: libFuzzer built from the target's own
    `build_command` (see ``fuzz_build``), in fork mode so that crashes, hangs and
    OOMs never end a round early
  - The same targets with AFL++ beside it, one fresh process per input, when it is installed
    (see ``afl``). Both share one corpus
  - Go modules: native ``go test -fuzz`` (see ``go_fuzz``), whose crashes are leads
  - Rust crates: ``cargo-fuzz`` (see ``rust_fuzz``), whose crashes are leads too
  - Everything else (other languages, boundary oracles): TargetSpec-native build plus a
    small dictionary / boundary mutation runner

The corpus survives rounds and later hunts (CAS blobs indexed by one observation
node per target), crashes are de-duplicated by first-fault signature before they
reach the ``ProofKernel``, and every fallback or idle round is reported in
``warnings`` / ``degraded``. The budget counts input-search time only, not builds
or Proof Kernel runs. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from krineon.discovery.afl import CRASH_PREFIX, MIN_SECONDS, AflBuild, afl_replay, afl_round, build_afl, triage_afl_crash
from krineon.discovery.checksum_fuzz import (
    build_checksum_transparent_fuzzer,
    detect_integrity_gates,
    probe_checksum_sensitivity,
    repair_witness_checksums,
)
from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.corpus import load_corpus, save_corpus, write_corpus
from krineon.discovery.costly import CostlyInputs, libfuzzer_replay, memory_pass
from krineon.discovery.dag_solver import solve_and_promote_dag
from krineon.discovery.fuzz_build import (
    MAX_INPUT_BYTES,
    CrashSignature,
    FuzzBuild,
    _target_build,
    _write_shim_dir,
    build_fuzzer,
    fuzz_env,
    run_group,
    triage_crash,
)
from krineon.discovery.go_fuzz import GoHunt, is_go_target
from krineon.discovery.rust_fuzz import RustHunt, is_rust_target, rust_tools
from krineon.kernel import (
    ExecutionRequest,
    KernelError,
    OracleId,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    evaluate_oracle,
)
from krineon.store import CampaignStore, list_nodes

_COV_LINE_RE = re.compile(r"\bcov:\s*(\d+)\b")
_EXEC_LINE_RE = re.compile(r"^#(\d+)[:\s]", re.MULTILINE)
_MEMORY_ORACLES = frozenset({OracleId.ASAN_FAULT, OracleId.UBSAN_FAULT})
_BOUNDARY_ORACLES = frozenset(
    {OracleId.NATIVE_PATH_ESCAPE, OracleId.NATIVE_INTEGRITY_BYPASS, OracleId.NATIVE_COMMAND_EXEC}
)
_MAX_TRIAGE_PER_ROUND = 256
_TRIAGE_WORKERS = 4
_MAX_SUBMISSIONS_PER_ROUND = 8
_MIN_USEFUL_EXECUTIONS = 100
_INTERMITTENT_RUNS = 20
_ASCII_TOKEN_RE = re.compile(rb'"([A-Za-z0-9_:/.-]{3,20})"')
_HEX_MAGIC_RE = re.compile(rb"\b0[xX]([0-9A-Fa-f]{4,16})\b")
_MEMCMP_RE = re.compile(rb'memcmp\s*\([^,]+,\s*"([^"\\]{2,16})"')
_SEED_SOURCE_SUFFIXES = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".py", ".js", ".ts"}
)


def probe_compiler_backends() -> dict[str, dict[str, Any]]:
    """Detect available compiler-native fuzzing and coverage backends on the host."""
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    afl = shutil.which("afl-fuzz")
    rust, rust_missing = rust_tools()
    symcc = shutil.which("symcc")
    qsym = shutil.which("qsym")
    return {
        "libfuzzer": {
            "available": bool(clangxx or clang),
            "compiler": clangxx or clang,
            "flags": ["-fsanitize=fuzzer-no-link", "-fsanitize=address|undefined (selected by oracle)"],
        },
        "aflpp": {
            "available": bool(afl),
            "binary": afl,
            "cmplogEnv": {"AFL_LLVM_CMPLOG": "1", "AFL_LLVM_LAF_ALL": "1"},
        },
        "go": {"available": bool(shutil.which("go")), "binary": shutil.which("go")},
        "cargo_fuzz": {
            "available": rust is not None,
            "cargo": rust.cargo if rust else shutil.which("cargo"),
            "toolchain": rust.toolchain if rust else None,
            "missing": rust_missing or None,
        },
        "symcc": {"available": bool(symcc), "binary": symcc},
        "qsym": {"available": bool(qsym), "binary": qsym},
    }


def extract_seed_tokens(
    source_root: Path,
    *,
    max_tokens: int = 48,
    priority_files: list[str] | None = None,
) -> list[bytes]:
    """Harvest short literal tokens from clean-room source files, ``priority_files`` first."""
    tokens: list[bytes] = []
    seen: set[bytes] = set()
    root = source_root.expanduser().resolve()
    rank = {rel: idx for idx, rel in enumerate(priority_files or [])}
    ordered = sorted(root.rglob("*"), key=lambda p: (rank.get(p.relative_to(root).as_posix(), len(rank)), p))
    for path in ordered:
        if len(tokens) >= max_tokens:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        if path.suffix.lower() not in _SEED_SOURCE_SUFFIXES:
            continue
        try:
            raw = path.read_bytes()[:65536]
        except OSError:
            continue
        for match in _ASCII_TOKEN_RE.finditer(raw):
            tok = match.group(1)
            if tok not in seen:
                seen.add(tok)
                tokens.append(tok)
                if len(tokens) >= max_tokens:
                    break
    return tokens


@dataclass
class _TargetState:
    """Per-target hunting state that persists across rounds."""

    spec: TargetSpec
    work_dir: Path
    fuzz: FuzzBuild = field(default_factory=FuzzBuild)
    afl: AflBuild = field(default_factory=AflBuild)
    costly: CostlyInputs | None = None
    native: GoHunt | RustHunt | None = None  # the language's own fuzzer, which records leads itself
    tokens: list[bytes] = field(default_factory=list)
    lead_files: list[str] = field(default_factory=list)
    mutation_src: Path | None = None
    mutation_binary: Path | None = None
    mutation_error: str = ""
    corpus_digests: dict[str, str] = field(default_factory=dict)  # file name -> CAS digest
    processed_artifacts: set[str] = field(default_factory=set)
    signatures: set[str] = field(default_factory=set)
    pending: list[tuple[bytes, str]] = field(default_factory=list)  # triaged, not yet verified
    best_cov: int = 0
    symcc_tried: set[str] = field(default_factory=set)
    fork_isolate: bool = False
    prefer_afl: bool = False
    frontier_exported: bool = False
    module_line_cov_pct: float | None = None
    covered_files: dict[str, float] = field(default_factory=dict)
    error_hot_spots: list[dict[str, Any]] = field(default_factory=list)
    checksum_fuzz: FuzzBuild = field(default_factory=FuzzBuild)
    checksum_tried: bool = False

    @property
    def corpus_dir(self) -> Path:
        return self.work_dir / "corpus"

    @property
    def crash_dir(self) -> Path:
        return self.work_dir / "crashes"


def extract_barrier_seeds(
    source_root: Path,
    tokens: list[bytes] | None = None,
    *,
    priority_files: list[str] | None = None,
    max_seeds: int = 32,
) -> list[bytes]:
    """Synthesize magic-header, length-prefixed, and hex-constant seeds from source guards."""
    if tokens is None:
        tokens = extract_seed_tokens(source_root, max_tokens=48, priority_files=priority_files)
    seeds: list[bytes] = []
    seen: set[bytes] = set()

    def _add(blob: bytes) -> None:
        if blob and blob not in seen and len(seeds) < max_seeds:
            seen.add(blob)
            seeds.append(blob)

    root = source_root.expanduser().resolve()
    rank = {rel: idx for idx, rel in enumerate(priority_files or [])}
    ordered = sorted(root.rglob("*"), key=lambda p: (rank.get(p.relative_to(root).as_posix(), len(rank)), p))
    magics: list[bytes] = []
    for path in ordered:
        if len(magics) >= 16:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True) or path.suffix.lower() not in _SEED_SOURCE_SUFFIXES:
            continue
        try:
            raw = path.read_bytes()[:65536]
        except OSError:
            continue
        for m in _MEMCMP_RE.finditer(raw):
            magics.append(m.group(1))
        for m in _HEX_MAGIC_RE.finditer(raw):
            hx = m.group(1)
            if len(hx) % 2:
                hx = b"0" + hx
            try:
                val = bytes.fromhex(hx.decode("ascii"))
                magics.append(val)
                magics.append(val[::-1])
            except ValueError:
                pass
    for magic in magics[:4]:
        _add(magic)
        _add(magic + b"\x00\x04AAAA")
    for tok in tokens[:3]:
        _add(len(tok).to_bytes(2, "little") + tok)
    return seeds


_GUARD_LEN_RE = re.compile(r"\b(?:len|size|n|count|buf_len|data_len)\s*(?:<|<=)\s*(0x[0-9a-fA-F]+|\d+)")
_GUARD_BYTE_EQ_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\[\s*(\d{1,3})\s*\]\s*(==|!=)\s*(?:'([^'\\]|\\x[0-9a-fA-F]{2}|\\[nrt0])'|(0x[0-9a-fA-F]+|\d+))"
)
_GUARD_ARITH_RE = re.compile(
    r"\(?\s*\b([A-Za-z_]\w*)\s*\[\s*(\d{1,3})\s*\]\s*([+\-^])\s*\1\s*\[\s*(\d{1,3})\s*\]\s*\)?\s*(==|!=)\s*(0x[0-9a-fA-F]+|\d+)"
)
_GUARD_MEMCMP_OFF_RE = re.compile(
    r'memcmp\s*\(\s*([A-Za-z_]\w*)(?:\s*\+\s*(\d{1,3}))?\s*,\s*"([^"\\]{2,24})"\s*,\s*(\d+)\s*\)\s*(==|!=)\s*0'
)
_GUARD_MULTI_INT_RE = re.compile(
    r"(?:(ntoh[sl]|be(?:16|32)toh|le(?:16|32)toh)\s*\(\s*)?\*\s*\(\s*(?:const\s+)?(u?int(?:16|32)_t|unsigned\s+(?:short|int))\s*\*\s*\)\s*\(?\s*([A-Za-z_]\w*)(?:\s*\+\s*(\d{1,3}))?\s*\)?\s*\)?\s*(==|!=)\s*(0x[0-9a-fA-F]+|\d+)"
)
_GUARD_SHIFT16_RE = re.compile(
    r"\(?\s*\(?\s*(?:\(\s*u?int\d+_t\s*\)\s*)?([A-Za-z_]\w*)\s*\[\s*(\d{1,3})\s*\]\s*<<\s*8\s*\)?\s*\|\s*(?:\(\s*u?int\d+_t\s*\)\s*)?\1\s*\[\s*(\d{1,3})\s*\]\s*\)?\s*(==|!=)\s*(0x[0-9a-fA-F]+|\d+)"
)
_GUARD_CRC32_RE = re.compile(r"\b(?:crc32|crc32_calc|calc_crc32|adler32)\b", re.IGNORECASE)
_EARLY_RETURN_RE = re.compile(r"\)\s*(?:\{\s*)?(?:return\b|goto\s+(?:err|fail|out|done)\b|continue\b)")
_EARLY_ERR_RETURN_RE = re.compile(
    r"\)\s*(?:\{\s*)?(?:return\s*(?:-\d+|0\b|NULL\b|nullptr\b|false\b|ERR\w*|FAIL\w*)|goto\s+(?:err|fail|out|done)\b|continue\b)"
)
_FN_BLOCK_HEAD_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:static|inline|extern|const|unsigned|signed|struct|enum|pub|async|export|func|fn|function)\s+)*[A-Za-z_][\w:*&<>\s]{0,60}\([^;{}]{0,240}\)\s*(?:->\s*[^{;]+)?\{"
)


_TS_GUARD_LANGS: dict[str, str] = {
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".go": "go",
    ".rs": "rust",
    ".js": "javascript",
    ".ts": "typescript",
}
_TS_FN_NODES = frozenset(
    {
        "function_definition",
        "function_declaration",
        "method_definition",
        "method_declaration",
        "function_item",
    }
)
_GUARD_SWITCH_HEAD_RE = re.compile(r"\bswitch\s*\(\s*([A-Za-z_]\w*)\s*\[\s*(\d{1,3})\s*\]\s*\)\s*\{")
_GUARD_CASE_ATOM_RE = re.compile(r"\bcase\s+(?:'([^'\\]|\\x[0-9a-fA-F]{2}|\\[nrt0])'|(0x[0-9a-fA-F]+|\d+))\s*:")


def _extract_switch_byte_cases(scope_text: str) -> list[tuple[str, int, int]]:
    """Extract ``(var_name, byte_index, case_byte_value)`` from brace-balanced ``switch (buf[i])`` blocks."""
    found: list[tuple[str, int, int]] = []
    for sm in _GUARD_SWITCH_HEAD_RE.finditer(scope_text):
        svar, sidx = sm.group(1), int(sm.group(2))
        open_i = sm.end() - 1
        depth = 0
        end_i = open_i
        for pos in range(open_i, min(len(scope_text), open_i + 4096)):
            ch = scope_text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_i = pos
                    break
        sbody = scope_text[open_i + 1 : end_i]
        for cm in list(_GUARD_CASE_ATOM_RE.finditer(sbody))[:4]:
            atom = _parse_c_atom(cm.group(1), cm.group(2))
            if atom is not None:
                found.append((svar, sidx, atom))
    return found


def _split_function_bodies(text: str, suffix: str = ".c") -> list[str]:
    """Extract function bodies using Tree-sitter ASTs when available, with brace-balanced fallback."""
    lang = _TS_GUARD_LANGS.get(suffix.lower())
    if lang and len(text) <= 262_144:
        try:
            import tree_sitter_language_pack as tslp  # type: ignore[import-not-found]

            raw = text.encode("utf-8", errors="surrogateescape")
            root = tslp.get_parser(lang).parse(raw).root_node
            ts_bodies: list[str] = []
            stack = [root]
            while stack:
                node = stack.pop()
                if node.type in _TS_FN_NODES:
                    snippet = raw[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")
                    if len(snippet) <= 32768:
                        ts_bodies.append(snippet)
                    continue
                if node.children:
                    stack.extend(reversed(node.children))
            if ts_bodies:
                return ts_bodies
        except Exception:
            pass
    bodies: list[str] = []
    for match in _FN_BLOCK_HEAD_RE.finditer(text):
        open_idx = match.end() - 1
        depth = 0
        end = open_idx
        for pos in range(open_idx, min(len(text), open_idx + 16384)):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos + 1
                    break
        if end > open_idx:
            bodies.append(text[match.start() : end])
    return bodies or [text]


def _parse_c_atom(char_lit: str | None, num_lit: str | None) -> int | None:
    if char_lit is not None:
        if char_lit.startswith("\\x"):
            return int(char_lit[2:], 16) & 0xFF
        esc = {"\\n": 10, "\\r": 13, "\\t": 9, "\\0": 0}
        return esc[char_lit] if char_lit in esc else (ord(char_lit[0]) & 0xFF)
    if num_lit is not None:
        return int(num_lit, 0) & 0xFF
    return None


def _solve_byte_constraints(
    min_len: int,
    eq_bytes: dict[int, int],
    arith_eqs: list[tuple[int, str, int, int]],
) -> bytes | None:
    """Solve compound byte-index and arithmetic constraints using Z3 when installed or a pure-Python solver."""
    max_idx = max([min_len - 1, *eq_bytes.keys(), *(i for i, _, j, _ in arith_eqs), *(j for _, _, j, _ in arith_eqs)], default=-1)
    if max_idx < 0 or max_idx >= 512:
        return None
    length = max(min_len, max_idx + 1)
    buf = bytearray(b"A" * length)
    try:
        import z3  # type: ignore[import-not-found]

        solver = z3.Solver()
        bvars = [z3.BitVec(f"b{i}", 8) for i in range(length)]
        for idx, val in eq_bytes.items():
            solver.add(bvars[idx] == val)
        for i, op, j, target in arith_eqs:
            if op == "+":
                solver.add((bvars[i] + bvars[j]) == (target & 0xFF))
            elif op == "-":
                solver.add((bvars[i] - bvars[j]) == (target & 0xFF))
            elif op == "^":
                solver.add((bvars[i] ^ bvars[j]) == (target & 0xFF))
        if solver.check() == z3.sat:
            model = solver.model()
            for idx in range(length):
                val = model.evaluate(bvars[idx], model_completion=True)
                buf[idx] = val.as_long() & 0xFF
            return bytes(buf)
        return None
    except Exception:
        pass

    # Deterministic pure-Python constraint propagation fallback
    fixed: dict[int, int] = dict(eq_bytes)
    for _ in range(4):
        progressed = False
        for i, op, j, target in arith_eqs:
            target &= 0xFF
            if i in fixed and j in fixed:
                continue
            if i not in fixed and j not in fixed:
                fixed[i] = 0x21
                progressed = True
            if i in fixed and j not in fixed:
                if op == "+":
                    fixed[j] = (target - fixed[i]) & 0xFF
                elif op == "-":
                    fixed[j] = (fixed[i] - target) & 0xFF
                elif op == "^":
                    fixed[j] = (fixed[i] ^ target) & 0xFF
                progressed = True
            elif j in fixed and i not in fixed:
                if op == "+":
                    fixed[i] = (target - fixed[j]) & 0xFF
                elif op == "-":
                    fixed[i] = (target + fixed[j]) & 0xFF
                elif op == "^":
                    fixed[i] = (target ^ fixed[j]) & 0xFF
                progressed = True
        if not progressed:
            break
    for idx, val in fixed.items():
        buf[idx] = val & 0xFF
    return bytes(buf)


def solve_guard_seeds(
    source_root: Path,
    *,
    priority_files: list[str] | None = None,
    max_seeds: int = 16,
) -> list[bytes]:
    """Closed-loop SMT/constraint seed solver for coupled byte, arithmetic, length, and CRC32/Adler32 guards."""
    seeds: list[bytes] = []
    seen: set[bytes] = set()

    def _add(blob: bytes) -> None:
        if blob and blob not in seen and len(seeds) < max_seeds:
            seen.add(blob)
            seeds.append(blob)

    root = source_root.expanduser().resolve()
    rank = {rel: idx for idx, rel in enumerate(priority_files or [])}
    ordered = sorted(root.rglob("*"), key=lambda p: (rank.get(p.relative_to(root).as_posix(), len(rank)), p))
    for path in ordered:
        if len(seeds) >= max_seeds:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True) or path.suffix.lower() not in _SEED_SOURCE_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:131072]
        except OSError:
            continue
        for scope_text in _split_function_bodies(text, path.suffix):
            if len(seeds) >= max_seeds:
                break
            by_var_eq: dict[str, dict[int, int]] = {}
            by_var_arith: dict[str, list[tuple[int, str, int, int]]] = {}
            by_var_alt_eq: dict[str, list[dict[int, int]]] = {}
            min_len = 0
            for m in _GUARD_LEN_RE.finditer(scope_text):
                val = int(m.group(1), 0)
                if 1 <= val <= 256:
                    min_len = max(min_len, val + (1 if "<=" in m.group(0) else 0))
            for svar, sidx, atom in _extract_switch_byte_cases(scope_text):
                by_var_alt_eq.setdefault(svar, []).append({sidx: atom})
            for m in _GUARD_MEMCMP_OFF_RE.finditer(scope_text):
                var = m.group(1)
                off = int(m.group(2) or "0")
                lit = m.group(3).encode("latin1")
                cmp_op = m.group(5)
                tail = scope_text[m.end() : m.end() + 80]
                early = bool((_EARLY_ERR_RETURN_RE if cmp_op == "==" else _EARLY_RETURN_RE).search(tail))
                want_eq = (cmp_op == "==" and not early) or (cmp_op == "!=" and early)
                if want_eq:
                    eq_map = by_var_eq.setdefault(var, {})
                    for k, byte in enumerate(lit):
                        eq_map[off + k] = byte
            for m in _GUARD_BYTE_EQ_RE.finditer(scope_text):
                var = m.group(1)
                idx = int(m.group(2))
                cmp_op = m.group(3)
                atom = _parse_c_atom(m.group(4), m.group(5))
                if atom is None:
                    continue
                tail = scope_text[m.end() : m.end() + 120]
                early = bool((_EARLY_ERR_RETURN_RE if cmp_op == "==" else _EARLY_RETURN_RE).search(tail))
                want_eq = (cmp_op == "==" and not early) or (cmp_op == "!=" and early)
                if want_eq:
                    by_var_eq.setdefault(var, {})[idx] = atom
            for m in _GUARD_ARITH_RE.finditer(scope_text):
                var = m.group(1)
                i, op, j, cmp_op, target = int(m.group(2)), m.group(3), int(m.group(4)), m.group(5), int(m.group(6), 0)
                tail = scope_text[m.end() : m.end() + 120]
                early = bool((_EARLY_ERR_RETURN_RE if cmp_op == "==" else _EARLY_RETURN_RE).search(tail))
                want_eq = (cmp_op == "==" and not early) or (cmp_op == "!=" and early)
                if want_eq:
                    by_var_arith.setdefault(var, []).append((i, op, j, target))
            for m in _GUARD_SHIFT16_RE.finditer(scope_text):
                var = m.group(1)
                hi_i, lo_i, cmp_op, target = int(m.group(2)), int(m.group(3)), m.group(4), int(m.group(5), 0)
                tail = scope_text[m.end() : m.end() + 120]
                early = bool((_EARLY_ERR_RETURN_RE if cmp_op == "==" else _EARLY_RETURN_RE).search(tail))
                want_eq = (cmp_op == "==" and not early) or (cmp_op == "!=" and early)
                if want_eq:
                    eq_map = by_var_eq.setdefault(var, {})
                    eq_map[hi_i] = (target >> 8) & 0xFF
                    eq_map[lo_i] = target & 0xFF
            for m in _GUARD_MULTI_INT_RE.finditer(scope_text):
                conv, ty, var, off_s, cmp_op, val_s = m.group(1) or "", m.group(2), m.group(3), m.group(4) or "0", m.group(5), m.group(6)
                tail = scope_text[m.end() : m.end() + 120]
                early = bool((_EARLY_ERR_RETURN_RE if cmp_op == "==" else _EARLY_RETURN_RE).search(tail))
                want_eq = (cmp_op == "==" and not early) or (cmp_op == "!=" and early)
                if not want_eq:
                    continue
                off = int(off_s)
                width = 2 if ("16" in ty or "short" in ty) else 4
                num = int(val_s, 0) & ((1 << (8 * width)) - 1)
                be_bytes = num.to_bytes(width, "big")
                le_bytes = num.to_bytes(width, "little")
                if conv.startswith(("ntoh", "be")):
                    eq_map = by_var_eq.setdefault(var, {})
                    for k, byte in enumerate(be_bytes):
                        eq_map[off + k] = byte
                elif conv.startswith("le"):
                    eq_map = by_var_eq.setdefault(var, {})
                    for k, byte in enumerate(le_bytes):
                        eq_map[off + k] = byte
                else:
                    eq_map = by_var_eq.setdefault(var, {})
                    for k, byte in enumerate(le_bytes):
                        eq_map[off + k] = byte
                    if be_bytes != le_bytes:
                        by_var_alt_eq.setdefault(var, []).append({off + k: byte for k, byte in enumerate(be_bytes)})

            crc_match = _GUARD_CRC32_RE.search(scope_text)
            all_vars = sorted(set(by_var_eq) | set(by_var_arith) | set(by_var_alt_eq))
            for var in all_vars:
                eq_bytes = by_var_eq.get(var, {})
                arith_eqs = by_var_arith.get(var, [])
                variants_eq = [
                    *([] if not eq_bytes and not arith_eqs and by_var_alt_eq.get(var) else [eq_bytes]),
                    *({**eq_bytes, **alt} for alt in by_var_alt_eq.get(var, ())[:4]),
                ]
                for eq_map in variants_eq:
                    solved = _solve_byte_constraints(min_len, eq_map, arith_eqs)
                    if not solved:
                        continue
                    _add(solved)
                    if crc_match:
                        fn_name = crc_match.group(0).lower()
                        is_adler = "adler" in fn_name
                        calc = (lambda b: zlib.adler32(b) & 0xFFFFFFFF) if is_adler else (lambda b: zlib.crc32(b) & 0xFFFFFFFF)
                        for payload in (solved, solved[:-4] if len(solved) >= 8 else b""):
                            if not payload:
                                continue
                            csum = calc(payload)
                            _add(payload + struct.pack(">I", csum))
                            _add(payload + struct.pack("<I", csum))
    return seeds


def _symcc_round(state: _TargetState, kernel: ProofKernel | None = None, *, max_seeds: int = 8) -> list[bytes]:
    """Run SymCC concolic execution on untried corpus frontier seeds via ``spec.build_command`` shims (any size C/C++/CMake)."""
    symcc = shutil.which("symcc")
    sympp = shutil.which("sym++") or symcc
    if not symcc or state.spec.kind != TargetKind.GIT_BUILD:
        return []
    src_root = Path(state.spec.source_uri)
    if not src_root.is_dir():
        return []
    seeds = sorted((p for p in state.corpus_dir.iterdir() if p.is_file()), key=lambda p: (p.stat().st_size, p.name))
    untried = [p for p in seeds if p.name not in state.symcc_tried][:3]
    if not untried:
        return []
    sym_dir = state.work_dir / "symcc"
    out_dir = sym_dir / "out"
    sym_dir.mkdir(exist_ok=True)
    out_dir.mkdir(exist_ok=True)
    sym_bin = sym_dir / "out-build" / "target"
    if not sym_bin.is_file() and kernel is not None:
        sym_src = sym_dir / "src"
        sym_out = sym_dir / "out-build"
        if not sym_src.exists():
            try:
                kernel._materialize_source(state.spec, sym_src)
                sym_out.mkdir(parents=True, exist_ok=True)
                shim_root = sym_dir / "shim-root"
                shim_root.mkdir(exist_ok=True)
                shim_dir = _write_shim_dir(
                    shim_root,
                    {"cc": symcc, "cxx": sympp or symcc, "driver": "", "compile": ["-O1", "-g", "-Wno-error"], "link": [], "strip_sanitizers": True},
                )
                _target_build(state.spec, kernel, sym_src, sym_out, shim_dir)
            except Exception:
                pass
    if not sym_bin.is_file():
        sym_bin = sym_dir / "sym_target"
    if not sym_bin.is_file():
        native_files = [
            p
            for p in sorted(src_root.rglob("*"))
            if p.is_file()
            and not p.is_symlink()
            and p.suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}
            and not is_cleanroom_excluded(p.relative_to(src_root))
            and not ({"test", "tests", "example", "examples", "fuzz"} & {part.lower() for part in p.relative_to(src_root).parts})
        ]
        if not native_files or len(native_files) > 64:
            return []
        has_cpp = any(p.suffix.lower() in {".cc", ".cpp", ".cxx"} for p in native_files)
        compiler = sympp if has_cpp else symcc
        includes = [f"-I{src_root / d}" for d in (".", "include", "src") if (src_root / d).is_dir()]
        extra = ["-std=c++17", "-lstdc++"] if has_cpp else []
        run_group(
            [compiler, *includes, *extra, *(str(p) for p in native_files), "-o", str(sym_bin), "-lm"],
            cwd=src_root,
            env={**os.environ, "CC": symcc, "CXX": sympp or symcc},
            timeout=60,
            log_path=sym_dir / "build.log",
        )
        if not sym_bin.is_file():
            return []
    found: list[bytes] = []
    seen_out: set[bytes] = set()
    for seed in untried:
        state.symcc_tried.add(seed.name)
        env = {**os.environ, "SYMCC_OUTPUT_DIR": str(out_dir), "SYMCC_INPUT_FILE": str(seed)}
        if state.spec.ingress.kind == "file":
            run_group([str(sym_bin), *state.spec.ingress.argv, str(seed)], cwd=sym_dir, env=env, timeout=15, log_path=sym_dir / "sym.log")
        else:
            run_group([str(sym_bin), *state.spec.ingress.argv], cwd=sym_dir, env=env, timeout=15, log_path=sym_dir / "sym.log", stdin=seed)
        for cand in sorted(out_dir.iterdir()):
            if cand.is_file() and len(found) < max_seeds:
                raw = cand.read_bytes()
                if raw and raw not in seen_out:
                    seen_out.add(raw)
                    found.append(raw)
    return found


_FRONTIER_PRED_RE = re.compile(r"^\s*(?:else\s+)?(?:if|switch|case)\b[^\n]{0,200}")


def _grammar_hint_for_predicate(pred: str) -> str:
    low = pred.lower()
    if any(k in low for k in ("crc", "adler", "checksum", "hash", "hmac", "sha")):
        return "checksum-or-integrity-field: compute trailing/header checksum after mutating payload"
    if any(k in low for k in ("len", "size", "count", "capacity")):
        return "length-framing-guard: couple declared length field with payload byte count"
    if any(k in low for k in ("memcmp", "strncmp", "magic", "0x", "==")):
        return "magic-or-tag-guard: preserve exact header magic bytes or multi-byte tag value"
    if any(k in low for k in ("state", "phase", "mode", "flag", "ready", "auth")):
        return "stateful-precondition: sequence an earlier setup/transition call before reaching this branch"
    return "compound-branch-predicate: craft structured seed satisfying this exact branch condition"


def export_coverage_frontier(
    store: CampaignStore,
    kernel: ProofKernel,
    state: _TargetState,
    *,
    max_blockers: int = 8,
) -> list[dict[str, Any]]:
    """Export exact unreached coverage-frontier branch blockers as DAG nodes for LLM subagents.

    Uses real ``clang -fprofile-instr-generate -fcoverage-mapping`` + ``llvm-profdata`` + ``llvm-cov export``
    replayed over the current corpus when available, falling back to static branch-guard extraction.
    """
    if state.frontier_exported or state.spec.kind != TargetKind.GIT_BUILD:
        return []
    state.frontier_exported = True
    src_root = Path(state.spec.source_uri).expanduser().resolve()
    if not src_root.is_dir():
        return []

    blockers: list[dict[str, Any]] = []
    clang = shutil.which("clang")
    clangxx = shutil.which("clang++")
    llvm_profdata = shutil.which("llvm-profdata")
    llvm_cov = shutil.which("llvm-cov")

    # 1. Real llvm-cov line/branch execution profile built via spec.build_command compiler shims (works on harness & CMake/Make builds of any size!)
    if clang and llvm_profdata and llvm_cov and state.spec.ingress.kind in {"stdin", "file"}:
        cov_dir = state.work_dir / "cov"
        cov_src = cov_dir / "src"
        cov_out = cov_dir / "out"
        cov_dir.mkdir(parents=True, exist_ok=True)
        cov_out.mkdir(parents=True, exist_ok=True)
        try:
            kernel._materialize_source(state.spec, cov_src)
            cov_bin = cov_out / "target"
            try:
                shim_root = cov_dir / "shim-root"
                shim_root.mkdir(exist_ok=True)
                shim_dir = _write_shim_dir(
                    shim_root,
                    {
                        "cc": clang,
                        "cxx": clangxx or clang,
                        "driver": "",
                        "compile": ["-O0", "-g", "-fprofile-instr-generate", "-fcoverage-mapping", "-Wno-error", "-Wno-unused-command-line-argument"],
                        "link": ["-fprofile-instr-generate"],
                        "strip_sanitizers": True,
                    },
                )
                _target_build(state.spec, kernel, cov_src, cov_out, shim_dir)
            except Exception:
                pass
            if not cov_bin.is_file():
                c_files = [
                    p
                    for p in sorted(cov_src.rglob("*"))
                    if p.is_file()
                    and not p.is_symlink()
                    and p.suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}
                    and not is_cleanroom_excluded(p.relative_to(cov_src), exclude_markdown=True)
                    and not ({"test", "tests", "example", "examples", "fuzz"} & {part.lower() for part in p.relative_to(cov_src).parts})
                ]
                if c_files and len(c_files) <= 48:
                    has_cpp = any(p.suffix.lower() in {".cc", ".cpp", ".cxx"} for p in c_files)
                    cc = (clangxx or clang) if has_cpp else clang
                    includes = [f"-I{cov_src / d}" for d in (".", "include", "src") if (cov_src / d).is_dir()]
                    extra = ["-std=c++17", "-lstdc++"] if has_cpp else []
                    run_group(
                        [cc, "-O0", "-g", "-fprofile-instr-generate", "-fcoverage-mapping", *includes, *extra, *(str(p) for p in c_files), "-o", str(cov_bin), "-lm"],
                        cwd=cov_src,
                        env=os.environ.copy(),
                        timeout=30,
                        log_path=cov_dir / "compile.log",
                    )
            if cov_bin.is_file():
                prof_dir = cov_dir / "prof"
                prof_dir.mkdir(exist_ok=True)
                seeds = sorted((p for p in state.corpus_dir.iterdir() if p.is_file()), key=lambda p: (p.stat().st_size, p.name))[:32]
                if not seeds:
                    s0 = cov_dir / "seed0"
                    s0.write_bytes(state.spec.benign_baseline or b"ok\n")
                    seeds = [s0]
                for idx, seed in enumerate(seeds):
                    profraw = prof_dir / f"s{idx}.profraw"
                    penv = {**os.environ, "LLVM_PROFILE_FILE": str(profraw)}
                    argv = [str(cov_bin), *state.spec.ingress.argv]
                    if state.spec.ingress.kind == "file":
                        argv.append(str(seed))
                        run_group(argv, cwd=cov_dir, env=penv, timeout=3, log_path=cov_dir / "run.log")
                    else:
                        run_group(argv, cwd=cov_dir, env=penv, timeout=3, log_path=cov_dir / "run.log", stdin=seed)
                raws = sorted(prof_dir.glob("*.profraw"))
                profdata = cov_dir / "merged.profdata"
                if raws:
                    mrc, _ = run_group(
                        [llvm_profdata, "merge", "-sparse", *(str(r) for r in raws), "-o", str(profdata)],
                        cwd=cov_dir,
                        env=os.environ.copy(),
                        timeout=15,
                        log_path=cov_dir / "merge.log",
                    )
                    if mrc == 0 and profdata.is_file():
                        proc = subprocess.run(
                            [llvm_cov, "export", str(cov_bin), f"-instr-profile={profdata}"],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=20,
                        )
                        if proc.returncode == 0 and proc.stdout.strip():
                            doc = json.loads(proc.stdout)
                            total_inst = 0
                            total_exec = 0
                            err_ret_re = re.compile(r"\b(?:return\s+(?:-1|NULL|nullptr|false|0\s*;)|goto\s+(?:err|fail|cleanup|out)\w*)")
                            field_re = re.compile(r"\b([A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*)\b")
                            for datum in doc.get("data") or ():
                                for fobj in datum.get("files") or ():
                                    fpath = Path(str(fobj.get("filename") or ""))
                                    if not fpath.is_file() or fpath.name.startswith("krineon_harness."):
                                        continue
                                    try:
                                        rel = fpath.resolve().relative_to(cov_src.resolve()).as_posix()
                                    except ValueError:
                                        continue
                                    lines_txt = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                                    line_max: dict[int, int] = {}
                                    line_zero_branch: set[int] = set()
                                    cur_ln, cur_cnt, cur_has = 1, 0, False
                                    for seg in fobj.get("segments") or ():
                                        if len(seg) < 5:
                                            continue
                                        sln, cnt, has_cnt, is_entry = int(seg[0]), int(seg[2]), bool(seg[3]), bool(seg[4])
                                        if cur_has:
                                            for fill_ln in range(cur_ln, sln):
                                                line_max[fill_ln] = max(line_max.get(fill_ln, 0), cur_cnt)
                                        if has_cnt:
                                            line_max[sln] = max(line_max.get(sln, 0), cnt)
                                            if cnt == 0 and is_entry:
                                                line_zero_branch.add(sln)
                                        cur_ln, cur_cnt, cur_has = sln, cnt, has_cnt
                                    if line_max:
                                        exec_n = sum(1 for c in line_max.values() if c > 0)
                                        total_inst += len(line_max)
                                        total_exec += exec_n
                                        state.covered_files[rel] = round(100.0 * exec_n / len(line_max), 1)
                                    for ln in sorted(line_max):
                                        if ln > len(lines_txt):
                                            continue
                                        src_line = lines_txt[ln - 1].strip()
                                        if line_max[ln] > 0 and err_ret_re.search(src_line) and len(state.error_hot_spots) < 12:
                                            state.error_hot_spots.append(
                                                {"filePath": rel, "line": ln, "hits": line_max[ln], "code": src_line[:120]}
                                            )
                                        if len(blockers) >= max_blockers:
                                            continue
                                        if line_max[ln] <= 0:
                                            continue
                                        if not _FRONTIER_PRED_RE.match(src_line):
                                            continue
                                        unreached_ln = next(
                                            (
                                                cand
                                                for cand in range(ln + 1, min(len(lines_txt), ln + 4) + 1)
                                                if line_max.get(cand, -1) == 0 and lines_txt[cand - 1].strip() not in {"", "{", "}"}
                                            ),
                                            0,
                                        )
                                        if not unreached_ln and ln in line_zero_branch:
                                            unreached_ln = min(len(lines_txt), ln + 1) if ln < len(lines_txt) and line_max.get(ln + 1, -1) == 0 else ln
                                        if unreached_ln:
                                            blockers.append(
                                                {
                                                    "source": "llvm-cov",
                                                    "filePath": rel,
                                                    "startLine": ln,
                                                    "unreachedLine": unreached_ln,
                                                    "reachedCount": line_max[ln],
                                                    "enteringHits": line_max[ln],
                                                    "passedHits": 0,
                                                    "stateFields": sorted(set(field_re.findall(src_line)))[:8],
                                                    "blockingPredicate": src_line[:220],
                                                    "unreachedSnippet": lines_txt[unreached_ln - 1].strip()[:180],
                                                    "suggestedGrammarHint": _grammar_hint_for_predicate(src_line),
                                                }
                                            )
                            if total_inst > 0:
                                state.module_line_cov_pct = round(100.0 * total_exec / total_inst, 1)
        except Exception:
            pass

    # 2. Static guard fallback when llvm-cov could not build or produced no segments
    if not blockers:
        rank = {rel: idx for idx, rel in enumerate(state.lead_files)}
        ordered = sorted(src_root.rglob("*"), key=lambda p: (rank.get(p.relative_to(src_root).as_posix(), len(rank)), p))
        for path in ordered:
            if len(blockers) >= max_blockers:
                break
            if not path.is_file() or path.is_symlink() or path.suffix.lower() not in _SEED_SOURCE_SUFFIXES:
                continue
            rel = path.relative_to(src_root).as_posix()
            if is_cleanroom_excluded(rel, exclude_markdown=True):
                continue
            try:
                lines_txt = path.read_text(encoding="utf-8", errors="replace")[:65536].splitlines()
            except OSError:
                continue
            for ln, raw_line in enumerate(lines_txt, 1):
                if len(blockers) >= max_blockers:
                    break
                st = raw_line.strip()
                if _FRONTIER_PRED_RE.match(st) and any(
                    tok in st for tok in ("memcmp", "crc", "adler", "==", "!=", "<<", ">>", "len", "size")
                ):
                    blockers.append(
                        {
                            "source": "static-frontier",
                            "filePath": rel,
                            "startLine": ln,
                            "unreachedLine": min(len(lines_txt), ln + 1),
                            "reachedCount": None,
                            "blockingPredicate": st[:220],
                            "unreachedSnippet": lines_txt[min(len(lines_txt) - 1, ln)].strip()[:180] if ln < len(lines_txt) else "",
                            "suggestedGrammarHint": _grammar_hint_for_predicate(st),
                        }
                    )

    exported: list[dict[str, Any]] = []
    for item in blockers[:max_blockers]:
        key = f"{state.spec.spec_id}:{item['filePath']}:{item['startLine']}:{item['blockingPredicate']}"
        node_id = f"LEAD-FRONTIER-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}"
        payload = {
            "stage": "hunt-frontier",
            "ruleId": "coverage-frontier-blocker",
            "oracleId": "semantic-review",
            "specId": state.spec.spec_id,
            "priority": 78,
            "summary": f"Coverage frontier blocked at {item['filePath']}:{item['startLine']}: {item['blockingPredicate'][:140]}",
            **item,
        }
        store.upsert_node(node_id, "lead", fingerprint=node_id, payload=payload)
        exported.append({"nodeId": node_id, **item})
    return exported


def _lead_files(store: CampaignStore, source_root: Path) -> list[str]:
    """Source files named by recorded leads and CPG/static observations, highest priority first."""
    ranked: dict[str, int] = {}
    for kind in ("lead", "observation"):
        for node in list_nodes(store.conn, kind=kind):
            payload = node.get("payload") or {}
            if kind == "observation" and payload.get("category") not in {"cpg_evidence", "static_analysis", "subprocess_argv", "file_writer"}:
                continue
            rel = str(payload.get("filePath") or "")
            if Path(rel).suffix.lower() not in _SEED_SOURCE_SUFFIXES or not (source_root / rel).is_file():
                continue
            try:
                priority = int(payload.get("priority") or 100)  # analyst leads carry no score: rank them first
            except (TypeError, ValueError):
                priority = 100
            ranked[rel] = max(priority, ranked.get(rel, 0))
    return sorted(ranked, key=lambda rel: (-ranked[rel], rel))


def _prepare_target(
    store: CampaignStore,
    kernel: ProofKernel,
    spec: TargetSpec,
    oracle_id: OracleId,
    work_dir: Path,
    engine: str = "auto",
    allow_native_auto_targets: bool = False,
) -> _TargetState:
    state = _TargetState(spec=spec, work_dir=work_dir)
    state.corpus_dir.mkdir(parents=True)
    state.crash_dir.mkdir()
    source_root = Path(spec.source_uri)
    if spec.kind == TargetKind.GIT_BUILD and source_root.is_dir():
        state.lead_files = _lead_files(store, source_root)
        state.tokens = extract_seed_tokens(source_root, max_tokens=256, priority_files=state.lead_files)
    if allow_native_auto_targets and oracle_id in _MEMORY_ORACLES and is_go_target(spec):
        state.native = GoHunt(store, kernel, spec, work_dir)
        if state.native.targets:
            return state
        state.fuzz.reasons.append("the Go module has no fuzz function, and no exported function to generate one for")
        state.native = None
    elif allow_native_auto_targets and oracle_id in _MEMORY_ORACLES and is_rust_target(spec):
        rust, missing = rust_tools()
        if rust is None:
            state.fuzz.reasons.append(missing)
        else:
            state.native = RustHunt(store, kernel, spec, work_dir, rust)
            if state.native.targets:
                return state
            state.fuzz.reasons.append("the Rust source has no cargo-fuzz target, and no public function to generate one for")
            state.native = None
    elif oracle_id in _MEMORY_ORACLES:
        with ThreadPoolExecutor(2) as pool:
            fuzz = pool.submit(build_fuzzer, spec, kernel, oracle_id, work_dir / "fuzz") if engine != "afl" else None
            afl = pool.submit(build_afl, spec, kernel, oracle_id, work_dir) if engine != "libfuzzer" else None
            state.fuzz = fuzz.result() if fuzz else FuzzBuild(reasons=["libFuzzer was not asked for"])
            state.afl = afl.result() if afl else AflBuild()
    if state.fuzz.binary is not None or state.afl.binary is not None:
        state.costly = CostlyInputs(store, spec.spec_id)
        barrier = (
            extract_barrier_seeds(source_root, state.tokens, priority_files=state.lead_files)
            if spec.kind == TargetKind.GIT_BUILD and source_root.is_dir()
            else []
        )
        solved_init = (
            solve_guard_seeds(source_root, priority_files=state.lead_files, max_seeds=12)
            if spec.kind == TargetKind.GIT_BUILD and source_root.is_dir()
            else []
        )
        seeds = [spec.benign_baseline or b"ok\n", *barrier, *solved_init, *load_corpus(store, spec.spec_id)]
        write_corpus(state.corpus_dir, seeds)
        return state

    # Mutation fallback: build the pinned target once and reuse it for every round.
    src, out = work_dir / "ts-src", work_dir / "ts-out"
    try:
        if spec.kind == TargetKind.GIT_BUILD:
            kernel._materialize_source(spec, src)
            state.mutation_binary = kernel._run_build(spec, src, out)
        else:
            src.mkdir()
        state.mutation_src = src
    except Exception as exc:  # reported to the caller, never swallowed
        state.mutation_error = f"target could not be built: {exc}"
    return state


def _dictionary(state: _TargetState) -> Path | None:
    path = state.work_dir / "tokens.dict"
    if state.tokens and not path.is_file():
        lines = [f'tok{i}="{t.decode("latin1")}"\n' for i, t in enumerate(state.tokens)]
        path.write_text("".join(lines), encoding="utf-8")
    return path if state.tokens else None


def _search_round(state: _TargetState, *, seconds: int, workers: int, max_len: int | None) -> dict[str, Any]:
    """Run every engine that could be built at the same time, on one corpus."""
    dictionary = _dictionary(state)
    use_libfuzzer = state.fuzz.binary is not None and not (state.prefer_afl and state.afl.binary is not None)
    with ThreadPoolExecutor(3) as pool:
        fuzz = afl = None
        if use_libfuzzer:
            assert state.fuzz.binary is not None
            memory = pool.submit(
                memory_pass,
                state.fuzz.binary,
                state.corpus_dir,
                state.crash_dir,
                seconds=seconds,
                max_len=max_len,
                work_dir=state.work_dir,
                env=fuzz_env(state.work_dir, fork_isolate=state.fork_isolate),
            )
            fuzz = pool.submit(_fuzz_round, state, seconds=seconds, workers=workers, max_len=max_len)
        if state.afl.binary is not None and (seconds >= MIN_SECONDS or fuzz is None):
            afl = pool.submit(
                afl_round,
                state.afl,
                state.spec,
                work_dir=state.work_dir,
                corpus_dir=state.corpus_dir,
                crash_dir=state.crash_dir,
                seconds=seconds,
                max_len=max_len,
                dictionary=dictionary,
            )
        stats = fuzz.result() if fuzz else {"maxCov": 0, "executions": 0, "logTail": ""}
        if fuzz is not None:
            memory.result()
        if afl is not None:
            stats["afl"] = afl.result()
            if fuzz is None:  # AFL++ alone: its numbers are the round's numbers
                stats.update(maxCov=stats["afl"]["edges"], executions=stats["afl"]["executions"])
                stats["logTail"] = stats["afl"].get("error", "")
    return stats


def _fuzz_round(state: _TargetState, *, seconds: int, workers: int, max_len: int | None) -> dict[str, Any]:
    """Run one fork-mode libFuzzer round on the target's persistent corpus."""
    assert state.fuzz.binary is not None
    corpus_files = [p for p in state.corpus_dir.iterdir() if p.is_file()]
    largest = max((p.stat().st_size for p in corpus_files), default=0)
    length = min(MAX_INPUT_BYTES, max_len if max_len else max(4096, largest))
    cmd = [
        str(state.fuzz.binary),
        str(state.corpus_dir),
        f"-artifact_prefix={state.crash_dir}/",
        f"-max_total_time={seconds}",
        f"-max_len={length}",
        f"-fork={max(1, workers)}",
        "-ignore_crashes=1",
        "-ignore_timeouts=1",
        "-ignore_ooms=1",
        "-timeout=2",
        "-report_slow_units=1",
        "-use_value_profile=1",
        "-detect_leaks=0",
        "-close_fd_mask=3",
    ]
    dictionary = _dictionary(state)
    if dictionary is not None:
        cmd.append(f"-dict={dictionary}")
    scratch = state.work_dir / "cwd"
    scratch.mkdir(exist_ok=True)
    _, log = run_group(
        cmd,
        cwd=scratch,
        env=fuzz_env(state.work_dir, fork_isolate=state.fork_isolate),
        timeout=seconds + 15,
        log_path=state.work_dir / "fuzz.log",
    )
    return {
        "maxCov": max((int(v) for v in _COV_LINE_RE.findall(log)), default=0),
        "executions": max((int(v) for v in _EXEC_LINE_RE.findall(log)), default=0),
        "seedCorpusFiles": len(corpus_files),
        "maxLen": length,
        "logTail": " ".join(log.split())[-300:],
    }


def _collect_witnesses(
    store: CampaignStore, state: _TargetState, oracle_id: OracleId
) -> tuple[list[tuple[bytes, str]], dict[str, int], list[dict[str, Any]]]:
    """Triage new artifacts; return one witness per new signature, counts of the rest, and leads for costly inputs."""
    counts: dict[str, int] = {}

    def _triage(path: Path) -> CrashSignature:
        if path.name.startswith(CRASH_PREFIX):
            return triage_afl_crash(state.afl, state.spec, path, state.work_dir)
        assert state.fuzz.binary is not None
        return triage_crash(state.fuzz.binary, path, state.work_dir)

    fresh = [p for p in state.crash_dir.iterdir() if p.is_file() and p.name not in state.processed_artifacts]
    crashes = sorted((p for p in fresh if p.name.startswith("crash-")), key=lambda p: (p.stat().st_size, p.name))
    for path in fresh:
        if path not in crashes:  # timeout-*, oom-*, slow-unit-*: leads, not oracle witnesses
            label = path.name.rsplit("-", 1)[0]
            counts[label] = counts.get(label, 0) + 1
            state.processed_artifacts.add(path.name)
            store.put_blob(path.read_bytes())
    leads: list[dict[str, Any]] = []
    if state.costly is not None:
        spec, build = state.spec, state.fuzz.binary
        if build is not None:
            env = fuzz_env(state.work_dir, symbolize=True)
            replay = libfuzzer_replay(build, cwd=state.work_dir, env=env, log_path=state.work_dir / "costly.log")
            src_root = (state.work_dir / "fuzz" / "src").resolve()
        else:
            replay = afl_replay(state.afl, spec, state.work_dir)
            src_root = (state.work_dir / "afl" / "src").resolve()
        leads = state.costly.leads(
            [p for p in fresh if p not in crashes],
            replay,
            what=spec.spec_id,
            ordinary=spec.benign_baseline or b"ok\n",
            root=src_root,
            work_dir=state.work_dir,
        )
    # One shallow bug can produce hundreds of small duplicates: alternate small and large inputs
    # so the triage cap cannot starve a bug that needs a longer input.
    half = (len(crashes) + 1) // 2
    ordered = [p for pair in zip(crashes[:half], reversed(crashes[half:])) for p in pair]
    ordered += crashes[len(ordered) // 2 : half]
    batch = ordered[:_MAX_TRIAGE_PER_ROUND]
    with ThreadPoolExecutor(_TRIAGE_WORKERS) as pool:
        signatures = list(pool.map(_triage, batch))
    for path, signature in zip(batch, signatures):
        state.processed_artifacts.add(path.name)
        raw = path.read_bytes()
        if signature.kind != oracle_id.value:
            label = signature.key if signature.kind == "other" else signature.kind
            counts[label] = counts.get(label, 0) + 1
            store.put_blob(raw)
        elif signature.key in state.signatures:
            counts["duplicate"] = counts.get("duplicate", 0) + 1
        else:
            state.signatures.add(signature.key)
            state.pending.append((raw, signature.key))
    if len(crashes) > len(batch):
        counts["untriaged"] = len(crashes) - len(batch)
    witnesses = state.pending[:_MAX_SUBMISSIONS_PER_ROUND]
    state.pending = state.pending[_MAX_SUBMISSIONS_PER_ROUND:]
    return witnesses, counts, leads


def _generate_structured_candidates(
    baseline: bytes,
    tokens: list[bytes],
    *,
    oracle_id: OracleId,
    round_idx: int,
    max_candidates: int = 32,
) -> list[bytes]:
    """Generate dictionary, boundary, and mutation candidates for TargetSpec-native hunting."""
    rng = random.Random(0x4B524E00 + round_idx)
    candidates: list[bytes] = []
    seen: set[bytes] = set()

    def _add(blob: bytes) -> None:
        if blob and blob not in seen and len(candidates) < max_candidates:
            seen.add(blob)
            candidates.append(blob)

    # 1. Direct token & token-pair seeds
    for tok in tokens[:12]:
        _add(tok + b"\n")
        _add(tok + b" " + (baseline or b"ok"))
        if oracle_id == OracleId.NATIVE_PATH_ESCAPE:
            _add(b"{krineonProtectedDir}/" + tok + b"|{krineonNonce}\n")
            _add(b"../protected/" + tok + b"|{krineonNonce}\n")
        elif oracle_id == OracleId.NATIVE_INTEGRITY_BYPASS:
            _add(tok + b"|PAYLOAD={krineonNonce}\n")
        elif oracle_id == OracleId.NATIVE_COMMAND_EXEC:
            _add(tok + b":{krineonCanaryBin}\n")

    # 2. Boundary length & format mutations of baseline
    base = baseline or b"ok\n"
    for mult in (4, 16, 64):
        _add(base * mult)
    if tokens:
        for _ in range(min(12, max_candidates)):
            t = rng.choice(tokens)
            pos = rng.randint(0, len(base))
            _add(base[:pos] + t + base[pos:])
    if base:
        mutated = bytearray(base)
        idx = rng.randrange(len(mutated))
        mutated[idx] ^= 0xFF
        _add(bytes(mutated))

    return candidates


def _run_targetspec_mutation_round(
    state: _TargetState,
    kernel: ProofKernel,
    oracle_id: OracleId,
    *,
    round_idx: int,
    deadline: float,
) -> tuple[list[bytes], list[bytes], str]:
    """Fallback hunter for Rust/Go/boundary targets built via TargetSpec.build_command + buildEnv."""
    spec = state.spec
    if state.mutation_error or state.mutation_src is None:
        return [], [], state.mutation_error or "target was not built"
    driver = kernel.drivers.get(spec.kind)
    if driver is None:
        return [], [], f"no driver registered for {spec.kind.value}"
    tried: list[bytes] = []
    for cand in _generate_structured_candidates(
        spec.benign_baseline, state.tokens, oracle_id=oracle_id, round_idx=round_idx
    ):
        if time.monotonic() >= deadline:
            break
        tried.append(cand)
        try:
            tel = driver.execute(
                ExecutionRequest(
                    target_spec=spec,
                    work_dir=state.mutation_src,
                    binary_path=state.mutation_binary,
                    witness_bytes=cand,
                    nonce_hex=f"{round_idx:08x}{len(tried):08x}",
                    timeout_seconds=min(5.0, max(1.0, deadline - time.monotonic())),
                    observe_pc=(oracle_id == OracleId.CONTROLLED_PC),
                    observe_boundary=oracle_id in _BOUNDARY_ORACLES,
                    observe_command_exec=oracle_id == OracleId.NATIVE_COMMAND_EXEC,
                )
            )
        except Exception as exc:  # reported to the caller, never swallowed
            return tried, [], f"target could not be executed: {exc}"
        if evaluate_oracle(oracle_id, tel).violated:
            return tried, [cand], ""
    return tried, [], ""


def _checksum_transparent_pass(
    state: _TargetState,
    kernel: ProofKernel,
    oracle_id: OracleId,
    *,
    seconds: int = 4,
    max_len: int | None = None,
) -> tuple[list[tuple[bytes, str]], list[bytes]]:
    """Run checksum-relaxed exploration on a temp source copy, then repair checksums for the unmodified target."""
    if state.checksum_tried or state.spec.kind != TargetKind.GIT_BUILD or state.fuzz.binary is None:
        return [], []
    src_root = Path(state.spec.source_uri)
    gates = detect_integrity_gates(src_root)
    if not gates:
        seeds = sorted((p for p in state.corpus_dir.iterdir() if p.is_file()), key=lambda p: p.stat().st_size)
        if not seeds or not probe_checksum_sensitivity(state.fuzz.binary, seeds[0].read_bytes(), state.work_dir):
            state.checksum_tried = True
            return [], []
    state.checksum_tried = True
    fb, patched = build_checksum_transparent_fuzzer(state.spec, kernel, oracle_id, state.work_dir)
    if fb.binary is None or patched == 0:
        return [], []
    state.checksum_fuzz = fb
    cs_crashes = state.work_dir / "checksum-crashes"
    cs_crashes.mkdir(exist_ok=True)
    cap = max_len or max([4096, *(p.stat().st_size for p in state.corpus_dir.iterdir() if p.is_file())])
    env = fuzz_env(state.work_dir, fork_isolate=state.fork_isolate)
    cmd = [
        str(fb.binary),
        str(state.corpus_dir),
        f"-artifact_prefix={cs_crashes}/",
        f"-max_total_time={max(2, min(8, seconds))}",
        f"-max_len={min(cap, MAX_INPUT_BYTES)}",
        "-ignore_crashes=1",
        "-ignore_timeouts=1",
        "-ignore_ooms=1",
        "-timeout=2",
        "-use_value_profile=1",
        "-detect_leaks=0",
    ]
    run_group(cmd, cwd=state.work_dir, env=env, timeout=max(10, seconds + 15), log_path=state.work_dir / "checksum-fuzz.log")

    repaired_witnesses: list[tuple[bytes, str]] = []
    repaired_seeds: list[bytes] = []
    replay_dir = state.work_dir / "checksum-replay"
    replay_dir.mkdir(exist_ok=True)
    for artifact in sorted(cs_crashes.iterdir()):
        if not artifact.is_file() or not artifact.name.startswith("crash-"):
            continue
        raw = artifact.read_bytes()
        for idx, cand in enumerate([raw, *repair_witness_checksums(raw)]):
            cand_file = replay_dir / f"{artifact.name}.{idx}"
            cand_file.write_bytes(cand)
            sig = triage_crash(state.fuzz.binary, cand_file, state.work_dir)
            if sig.kind == oracle_id.value:
                if sig.key not in state.signatures:
                    state.signatures.add(sig.key)
                    repaired_witnesses.append((cand, sig.key))
                repaired_seeds.append(cand)
                break
    return repaired_witnesses, repaired_seeds


def run_budgeted_hunt(
    store: CampaignStore,
    kernel: ProofKernel,
    spec_ids: list[str],
    *,
    oracle_id: OracleId = OracleId.ASAN_FAULT,
    budget_minutes: float = 0.25,
    max_rounds: int = 3,
    require_sandbox: bool | None = None,
    max_len: int | None = None,
    workers: int = 1,
    engine: str = "auto",
    auto_solve: bool = False,
    allow_native_auto_targets: bool = False,
    tension_id: str = "",
    hypothesis_id: str = "",
) -> dict[str, Any]:
    """Run continuous budgeted compiler-native fuzzing across targets with plateau rotation."""
    if engine not in {"auto", "libfuzzer", "afl"}:
        raise ValueError("engine must be auto, libfuzzer or afl")
    for sid in spec_ids:
        sp = kernel.registry.get(sid)
        meta = sp.metadata or {}
        if meta.get("origin") == "auto-smoke" or (isinstance(meta.get("harness"), dict) and meta["harness"].get("origin") == "auto-smoke"):
            raise KernelError(
                f"hunt is strictly restricted to AI-authored targets: {sid!r} is tagged origin='auto-smoke'. "
                "Write a bespoke driver and promote it via `krineon probe --promote` or `krineon register-target`."
            )
    started = time.monotonic()
    budget_left = max(2.0, float(budget_minutes) * 60.0)
    total_rounds = max(1, int(max_rounds))

    confirmed_verdicts: list[dict[str, Any]] = []
    corpus_digests: set[str] = set()
    witness_digests: set[str] = set()
    round_history: list[dict[str, Any]] = []
    warnings: list[str] = []
    states: dict[str, _TargetState] = {}
    leads: dict[str, dict[str, Any]] = {}
    frontier_blockers: list[dict[str, Any]] = []
    spec_cursor = 0

    def _warn(message: str) -> None:
        if message not in warnings:
            warnings.append(message)

    with tempfile.TemporaryDirectory(prefix="krineon-hunt-") as tmp:
        for round_idx in range(1, total_rounds + 1 if spec_ids else 1):
            if budget_left <= 0.5:
                break
            spec_id = spec_ids[spec_cursor % len(spec_ids)]
            if spec_id not in states:
                states[spec_id] = _prepare_target(
                    store,
                    kernel,
                    kernel.registry.get(spec_id),
                    oracle_id,
                    Path(tmp) / f"target-{len(states)}",
                    engine,
                    allow_native_auto_targets=allow_native_auto_targets,
                )
                built = states[spec_id]
                if engine == "afl" and built.afl.reason:
                    _warn(f"{spec_id}: {built.afl.reason}")
                if oracle_id in _MEMORY_ORACLES and built.fuzz.binary is None and built.afl.binary is None and built.native is None:
                    _warn(
                        f"{spec_id}: no coverage-guided fuzzer, using a few blind mutations instead "
                        f"({'; '.join(states[spec_id].fuzz.reasons)})"
                    )
            state = states[spec_id]
            entry: dict[str, Any] = {"round": round_idx, "specId": spec_id}
            share = max(1.0, budget_left / (total_rounds - round_idx + 1))
            search_started = time.monotonic()
            witnesses: list[tuple[bytes, str]]

            if state.native is not None:
                stats = state.native.round(seconds=max(1, int(share)), workers=workers)
                budget_left -= max(1, int(share))  # the time spent fuzzing, without the builds
                leads.update((lead["leadId"], lead) for lead in stats["leads"])
                if stats.get("verdicts"):
                    confirmed_verdicts.extend(stats["verdicts"])
                entry.update(driverMode=state.native.mode, **stats)
                for note in stats.get("notes", []):
                    _warn(f"{spec_id}: {note}")
                for name, reason in state.native.broken.items():
                    if not any(reason in str(lead["summary"]) for lead in leads.values()):
                        _warn(f"{spec_id}: {name} did not run: {reason}")
                witnesses = []
            elif state.fuzz.binary is not None or state.afl.binary is not None:
                stats = _search_round(state, seconds=max(1, int(share)), workers=workers, max_len=max_len)
                budget_left -= time.monotonic() - search_started
                log_tail = stats.pop("logTail")
                mode = "libfuzzer" if state.fuzz.binary is not None else "afl"  # "afl" in stats: it ran beside libFuzzer
                entry.update(driverMode=mode, buildStrategy=state.fuzz.strategy or "target-build", **stats)
                if state.afl.reason:
                    entry["aflNote"] = state.afl.reason
                if state.fuzz.reasons:
                    entry["buildNotes"] = state.fuzz.reasons
                if stats["executions"] < _MIN_USEFUL_EXECUTIONS:
                    _warn(f"{spec_id}: round executed only {stats['executions']} inputs: {log_tail}")
                save_corpus(store, spec_id, state.corpus_dir, state.corpus_digests)
                corpus_digests.update(state.corpus_digests.values())
                witnesses, entry["otherArtifacts"], costly = _collect_witnesses(store, state, oracle_id)
                leads.update((lead["leadId"], lead) for lead in costly)
            else:
                tried, hits, error = _run_targetspec_mutation_round(
                    state, kernel, oracle_id, round_idx=round_idx, deadline=search_started + max(2.0, share)
                )
                budget_left -= time.monotonic() - search_started
                entry.update(driverMode="targetspec-mutation", maxCov=0, executions=len(tried))
                if state.fuzz.reasons:
                    entry["fallbackReasons"] = state.fuzz.reasons
                if error:
                    entry["error"] = error
                    _warn(f"{spec_id}: {error}")
                corpus_digests.update(store.put_blob(blob) for blob in tried)
                witnesses = [(blob, "") for blob in hits]

            plateau = entry["maxCov"] <= state.best_cov and round_idx > 1
            state.best_cov = max(state.best_cov, entry["maxCov"])
            if (
                (plateau or (round_idx == 1 and total_rounds == 1))
                and (state.fuzz.binary is not None or state.afl.binary is not None)
                and state.spec.kind == TargetKind.GIT_BUILD
            ):
                solved_seeds = _symcc_round(state, kernel)
                if solved_seeds:
                    write_corpus(state.corpus_dir, solved_seeds)
                    save_corpus(store, spec_id, state.corpus_dir, state.corpus_digests)
                    corpus_digests.update(state.corpus_digests.values())
                    entry["concolicSeedsAdded"] = len(solved_seeds)
                if not witnesses and state.fuzz.binary is not None and not state.checksum_tried:
                    cs_wits, cs_seeds = _checksum_transparent_pass(
                        state, kernel, oracle_id, seconds=max(2, min(6, int(share))), max_len=max_len
                    )
                    if cs_seeds:
                        write_corpus(state.corpus_dir, cs_seeds)
                        save_corpus(store, spec_id, state.corpus_dir, state.corpus_digests)
                        corpus_digests.update(state.corpus_digests.values())
                        entry["checksumRepairedSeeds"] = len(cs_seeds)
                    if cs_wits:
                        witnesses.extend(cs_wits)
                        entry["checksumRepairedWitnesses"] = len(cs_wits)

            # Persist candidate witnesses in CAS and submit directly to ProofKernel
            round_confirmed = 0
            for raw, signature in witnesses:
                w_sha = store.put_blob(raw)
                if w_sha in witness_digests:
                    continue
                witness_digests.add(w_sha)
                store.upsert_node(
                    f"WIT-{w_sha[:16]}",
                    "witness",
                    fingerprint=w_sha,
                    payload={
                        "specId": spec_id,
                        "oracleId": oracle_id.value,
                        "round": round_idx,
                        "crashSignature": signature,
                    },
                    blob_sha256=w_sha,
                )
                receipt = kernel.verify(
                    spec_id, oracle_id, raw, repetitions=2, require_sandbox=require_sandbox
                ).to_dict()
                if receipt.get("status") == VerdictStatus.REFUTED.value and (
                    receipt.get("differentialMatrix") or {}
                ).get("witnessRuns"):
                    # The fuzzer saw this input crash: it may be a race rather than a false alarm.
                    receipt = kernel.verify(
                        spec_id,
                        oracle_id,
                        raw,
                        repetitions=_INTERMITTENT_RUNS,
                        min_violations=2,
                        require_sandbox=require_sandbox,
                    ).to_dict()
                verdict_row = store.record_receipt(receipt)
                if receipt.get("status") == VerdictStatus.CONFIRMED.value:
                    round_confirmed += 1
                    confirmed_verdicts.append(
                        {
                            "verdictId": verdict_row["id"],
                            "specId": spec_id,
                            "oracleId": oracle_id.value,
                            "witnessSha256": w_sha,
                            "crashSignature": signature,
                            "proofTier": receipt.get("proofTier"),
                            "derivationSha256": receipt.get("derivationSha256"),
                            "reproduction": (receipt.get("differentialMatrix") or {}).get("reproduction"),
                        }
                    )
                else:
                    entry.setdefault("unconfirmed", []).append(
                        {"witnessSha256": w_sha, "status": receipt.get("status"), "reason": receipt.get("reason")}
                    )
                    if receipt.get("status") == VerdictStatus.REFUTED.value and state.fuzz.binary is not None and not state.fork_isolate:
                        state.fork_isolate = True
                        if state.afl.binary is not None:
                            state.prefer_afl = True
                        entry["forkIsolationEnabled"] = True
                    if receipt.get("status") == VerdictStatus.NOT_VERIFIED.value:
                        _warn(f"{spec_id}: a witness could not be verified: {str(receipt.get('reason'))[:300]}")

            if (plateau or (round_idx == total_rounds and round_confirmed == 0 and not confirmed_verdicts)) and (
                state.fuzz.binary is not None or state.afl.binary is not None
            ):
                exported = export_coverage_frontier(store, kernel, state)
                if exported:
                    frontier_blockers.extend(exported)
                    entry["coverageFrontierAdded"] = len(exported)

            entry.update(plateauRotated=plateau, confirmed=round_confirmed)
            round_history.append(entry)
            if plateau or round_confirmed > 0 or len(spec_ids) > 1:
                spec_cursor += 1
            if round_confirmed > 0 and len(spec_ids) == 1:
                break

    for spec_id, state in states.items():
        for raw, _ in state.pending:
            store.put_blob(raw)
        if state.pending:
            _warn(f"{spec_id}: {len(state.pending)} distinct crashes were not verified, run more rounds")

    dag_solver_result: dict[str, Any] | None = None
    if auto_solve:
        src_hint: Path | None = None
        if len(spec_ids) == 1 and spec_ids[0] in states and states[spec_ids[0]].spec.kind == TargetKind.GIT_BUILD:
            cand_src = Path(states[spec_ids[0]].spec.source_uri)
            if cand_src.is_dir():
                src_hint = cand_src
        dag_solver_result = solve_and_promote_dag(
            store,
            kernel,
            source_root=src_hint,
            require_sandbox=bool(require_sandbox),
        )
        for v in dag_solver_result.get("promotedVerdicts") or ():
            confirmed_verdicts.append(v)
        for v in dag_solver_result.get("cpgBridgedVerdicts") or ():
            confirmed_verdicts.append(v)

    # P0-4: Socratic "Why You Stalled" requiredFollowUps + persist dynamic hunt_run observations
    measured_pcts = [st.module_line_cov_pct for st in states.values() if st.module_line_cov_pct is not None]
    overall_cov_pct = round(sum(measured_pcts) / len(measured_pcts), 1) if measured_pcts else None
    merged_covered_files: dict[str, float] = {}
    all_hot_spots: list[dict[str, Any]] = []
    hunt_obs_ids: list[str] = []
    for sid, st in states.items():
        merged_covered_files.update(st.covered_files)
        all_hot_spots.extend(st.error_hot_spots)
        origin = str(st.spec.metadata.get("origin") or ("auto-smoke" if (st.spec.metadata.get("harness") or {}).get("origin") == "auto-smoke" else "ai-bespoke"))
        obs_fp = hashlib.sha256(f"{sid}|{oracle_id.value}|{len(round_history)}|{time.time_ns()}".encode("utf-8")).hexdigest()
        obs_id = f"OBS-HUNT-{obs_fp[:14]}"
        store.upsert_node(
            obs_id,
            "observation",
            fingerprint=obs_fp,
            payload={
                "category": "hunt_run",
                "origin": origin,
                "specId": sid,
                "oracleId": oracle_id.value,
                "roundsCompleted": len(round_history),
                "executions": sum(int(r.get("executions") or 0) for r in round_history if r.get("specId") == sid),
                "moduleLineCoveragePct": st.module_line_cov_pct,
                "coveredFiles": dict(st.covered_files),
                "confirmedCount": sum(1 for v in confirmed_verdicts if v.get("specId") == sid),
                "frontierBlockerCount": len(frontier_blockers),
                "tensionId": tension_id or None,
                "hypothesisId": hypothesis_id or None,
            },
        )
        if tension_id:
            store.link_if_exists(obs_id, tension_id, "tests")
        if hypothesis_id:
            store.link_if_exists(obs_id, hypothesis_id, "tests")
        hunt_obs_ids.append(obs_id)

    all_hot_spots.sort(key=lambda h: (-int(h.get("hits") or 0), str(h.get("filePath") or "")))
    top_guards = [
        {
            "filePath": b.get("filePath"),
            "line": b.get("startLine"),
            "predicate": b.get("blockingPredicate") or b.get("predicate"),
            "enteringHits": b.get("enteringHits", b.get("reachedCount")),
            "passedHits": b.get("passedHits", 0),
            "stateFields": b.get("stateFields") or [],
            "hint": b.get("suggestedGrammarHint") or b.get("hint"),
        }
        for b in frontier_blockers[:5]
    ]
    stalled = (not confirmed_verdicts) or (overall_cov_pct is not None and overall_cov_pct < 80.0) or bool(top_guards)
    # Mutation-rejection odometer: detect when early framing/CRC guards reject >=90% of raw mutations
    total_execs = sum(int(r.get("executions") or 0) for r in round_history)
    rejection_odometer: dict[str, Any] = {"highEarlyBailout": False, "earlyBailoutRatePct": None, "advice": ""}
    if top_guards:
        lead_g = top_guards[0]
        ent = int(lead_g.get("enteringHits") or 0)
        pas = int(lead_g.get("passedHits") or 0)
        if ent > 0 and pas == 0:
            denom = max(ent, 1)
            bail_pct = round(100.0 * (denom - pas) / denom, 1)
            rejection_odometer = {
                "highEarlyBailout": True,
                "earlyBailoutRatePct": bail_pct,
                "blockingGuard": f"{lead_g.get('filePath')}:{lead_g.get('line')}",
                "predicate": lead_g.get("predicate"),
                "advice": (
                    f"{bail_pct}% of inputs exited before {lead_g.get('filePath')}:{lead_g.get('line')} "
                    f"(`{lead_g.get('predicate')}`) — write a structured Action serializer or "
                    "LLVMFuzzerCustomMutator (`#include \"krineon_fuzz.h\"` provides `kr_crc32`/`kr_adler32`)."
                ),
            }
    elif all_hot_spots and total_execs > 20:
        hs = all_hot_spots[0]
        bail_pct = min(99.9, round(100.0 * int(hs.get("hits") or 0) / max(1, total_execs), 1))
        if bail_pct >= 85.0:
            rejection_odometer = {
                "highEarlyBailout": True,
                "earlyBailoutRatePct": bail_pct,
                "blockingGuard": f"{hs.get('filePath')}:{hs.get('line')}",
                "predicate": hs.get("code"),
                "advice": (
                    f"{bail_pct}% of mutations bailed out early at {hs.get('filePath')}:{hs.get('line')} — "
                    "switch to a structured Action serializer or LLVMFuzzerCustomMutator."
                ),
            }

    required_follow_ups: dict[str, Any] = {
        "stalled": stalled,
        "moduleLineCoveragePct": overall_cov_pct,
        "coveredFiles": merged_covered_files,
        "topBlockingGuards": top_guards,
        "mutationRejectionOdometer": rejection_odometer,
        "nearMissSignals": {
            "errorReturnHotSpots": all_hot_spots[:5],
            "costlyLeads": sum(1 for ld in leads.values() if "slow" in str(ld.get("summary") or "").lower() or "memory" in str(ld.get("summary") or "").lower()),
            "otherArtifacts": {
                k: sum(int((r.get("otherArtifacts") or {}).get(k, 0)) for r in round_history)
                for k in sorted({kk for r in round_history for kk in (r.get("otherArtifacts") or {})})
            },
        },
        "socraticChallenge": (
            f"0 confirmed verdicts is NOT proof of safety"
            + (f" (measured module line coverage: {overall_cov_pct}%)" if overall_cov_pct is not None else "")
            + (
                f". Top blocking guard: {top_guards[0]['filePath']}:{top_guards[0]['line']} `{top_guards[0]['predicate']}` "
                "— record a `krineon hypothesize` and run a bespoke `krineon probe` / `krineon experiment` to break past this frontier."
                if top_guards
                else ". Inspect unexamined code paths, record a cross-layer `krineon hypothesize`, and test it with `krineon experiment`."
            )
            if stalled
            else "All tracked lines reached and verdicts confirmed."
        ),
    }

    return {
        "stage": "hunt",
        "backends": probe_compiler_backends(),
        "roundsCompleted": len(round_history),
        "rounds": round_history,
        "corpusBlobsStored": len(corpus_digests),
        "witnessesSubmitted": len(witness_digests),
        "confirmedVerdicts": confirmed_verdicts,
        "leads": list(leads.values()),
        "coverageFrontier": frontier_blockers,
        "huntObservationIds": hunt_obs_ids,
        "requiredFollowUps": required_follow_ups,
        "dagSolver": dag_solver_result,
        "leadFilesUsed": {sid: st.lead_files[:20] for sid, st in states.items() if st.lead_files},
        "degraded": bool(warnings),
        "warnings": warnings,
        "elapsedSeconds": round(time.monotonic() - started, 3),
    }
