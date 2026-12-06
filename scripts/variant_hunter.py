#!/usr/bin/env python3
"""Variant hunting across a codebase and patch-as-proof regression verification."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    from .crash_triage import first_fault
except ImportError:
    from crash_triage import first_fault


IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "build", "dist",
    "target", "__pycache__", "worktrees", ".krineon",
}

NATIVE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}
SCRIPT_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".go", ".rs", ".java"}
ALL_SUFFIXES = NATIVE_SUFFIXES | SCRIPT_SUFFIXES


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iter_source_files(root: Path, suffixes: set[str]) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.lower() in suffixes else []
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in suffixes:
            files.append(path)
    return files


def _tokenize(code: str) -> set[str]:
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*|->|<<|>>|<=|>=|==|!=", code))


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _scan_uaf_variants(path: Path, lines: list[str], rel: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    free_re = re.compile(r"\b(?:free|kfree|kvfree|g_free|av_free)\s*\(\s*([A-Za-z_][A-Za-z0-9_>.-]*)\s*\)|\bdelete(?:\[\])?\s+([A-Za-z_][A-Za-z0-9_>.-]*)\s*;")
    for idx, line in enumerate(lines, 1):
        m = free_re.search(line)
        if not m:
            continue
        ptr = (m.group(1) or m.group(2) or "").strip()
        if not ptr:
            continue
        ptr_escaped = re.escape(ptr)
        reassigned_re = re.compile(rf"\b{ptr_escaped}\s*=\s*")
        use_re = re.compile(rf"\b{ptr_escaped}\s*(?:->|\[)|(?:\*\s*{ptr_escaped}\b)|\b(?:free|delete|memcpy|memmove|strcpy|write_slot)\s*\([^;\n]*\b{ptr_escaped}\b")
        brace_depth = 0
        for follow in range(idx + 1, min(len(lines) + 1, idx + 25)):
            frow = lines[follow - 1]
            brace_depth += frow.count("{") - frow.count("}")
            if brace_depth < 0:
                break
            if reassigned_re.search(frow):
                break
            if use_re.search(frow):
                is_double = bool(free_re.search(frow))
                hits.append({
                    "file": rel,
                    "line": follow,
                    "freeLine": idx,
                    "symbol": ptr,
                    "kind": "double-free-variant" if is_double else "uaf-variant",
                    "code": frow.strip()[:200],
                    "reason": f"'{ptr}' used at line {follow} after free/delete at line {idx} without intervening reassignment",
                    "baseScore": 86 if is_double else 90,
                })
                break
            if re.match(r"^\s*return\b", frow):
                break
    return hits


def _scan_integer_truncation_variants(path: Path, lines: list[str], rel: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    narrow_decl_re = re.compile(
        r"\b(?:uint8_t|uint16_t|uint32_t|int16_t|int32_t|unsigned\s+short|short|int)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);"
    )
    alloc_sink_re = re.compile(r"\b(?:malloc|calloc|realloc|kmalloc|kzalloc|memcpy|memmove|strncpy|new\s+[A-Za-z0-9_:]+\s*\[)\s*\(?([^;)\n]+)")
    for idx, line in enumerate(lines, 1):
        m = narrow_decl_re.search(line)
        if m:
            var_name, rhs = m.group(1), m.group(2)
            if any(op in rhs for op in ("*", "+", "<<", "static_cast", "(uint16_t)", "(uint32_t)", "(uint8_t)", "(short)", "(int)")):
                for follow in range(idx + 1, min(len(lines) + 1, idx + 15)):
                    frow = lines[follow - 1]
                    if alloc_sink_re.search(frow) and re.search(rf"\b{re.escape(var_name)}\b", frow):
                        hits.append({
                            "file": rel,
                            "line": follow,
                            "castLine": idx,
                            "symbol": var_name,
                            "kind": "integer-truncation-variant",
                            "code": frow.strip()[:200],
                            "reason": f"narrowed arithmetic '{var_name}' from line {idx} flows into allocation/copy sink at line {follow}",
                            "baseScore": 88,
                        })
                        break
        # Direct inline cast/mul inside malloc/memcpy
        inline_m = re.search(
            r"\b(?:malloc|realloc|kmalloc|memcpy|memmove)\s*\([^;\n]*(?:\(\s*(?:uint16_t|uint32_t|uint8_t|int|short)\s*\)|static_cast<\s*(?:uint16_t|uint32_t|uint8_t|int|short)\s*>|\*|\+)",
            line,
        )
        if inline_m and not any(h["line"] == idx for h in hits):
            hits.append({
                "file": rel,
                "line": idx,
                "symbol": "",
                "kind": "integer-truncation-variant",
                "code": line.strip()[:200],
                "reason": "inline arithmetic or narrowing cast passed directly to allocation/copy sink",
                "baseScore": 84,
            })
    return hits


def _scan_oob_copy_variants(path: Path, lines: list[str], rel: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    copy_re = re.compile(r"\b(memcpy|memmove|strcpy|strcat|sprintf|vsprintf|gets)\s*\(([^;]+)\)")
    for idx, line in enumerate(lines, 1):
        m = copy_re.search(line)
        if not m:
            continue
        callee = m.group(1)
        args = [a.strip() for a in m.group(2).split(",")]
        len_expr = args[2] if len(args) >= 3 else ""
        # Check preceding 6 lines for a bounds comparison referencing length expression
        window = "\n".join(lines[max(0, idx - 7) : idx - 1])
        has_guard = bool(
            len_expr
            and re.search(r"\bif\s*\([^)]*(?:<|<=|>|>=)", window)
            and any(tok in window for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", len_expr) if len(tok) > 1)
        )
        if callee in {"strcpy", "strcat", "sprintf", "vsprintf", "gets"} or not has_guard:
            hits.append({
                "file": rel,
                "line": idx,
                "symbol": callee,
                "kind": "buffer-oob-variant",
                "code": line.strip()[:200],
                "reason": f"unguarded {callee}() copy sink without visible dominating length check",
                "baseScore": 87 if callee in {"strcpy", "sprintf", "gets"} else 83,
            })
    return hits


def _scan_format_or_command_variants(path: Path, lines: list[str], rel: str, pattern: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if pattern == "format-string":
        fmt_re = re.compile(r'\b(?:printf|fprintf|snprintf|syslog)\s*\(([^;\n]+)\)')
        for idx, line in enumerate(lines, 1):
            m = fmt_re.search(line)
            if m and '"' not in m.group(1):
                hits.append({
                    "file": rel,
                    "line": idx,
                    "symbol": "format",
                    "kind": "format-string-variant",
                    "code": line.strip()[:200],
                    "reason": "format-string sink invoked without a string literal format argument",
                    "baseScore": 88,
                })
    else:
        cmd_re = re.compile(r'\b(?:system|popen|execve|execvp|os\.system|subprocess\.(?:Popen|run|call))\s*\(([^;\n]+)\)')
        for idx, line in enumerate(lines, 1):
            m = cmd_re.search(line)
            if m and ('shell=True' in m.group(1) or '"' not in m.group(1) or '+' in m.group(1) or 'f"' in m.group(1)):
                hits.append({
                    "file": rel,
                    "line": idx,
                    "symbol": "exec",
                    "kind": "command-injection-variant",
                    "code": line.strip()[:200],
                    "reason": "dynamic command execution sink with non-constant argument",
                    "baseScore": 89,
                })
    return hits


def _scan_orm_filter_variants(path: Path, lines: list[str], rel: str) -> list[dict[str, Any]]:
    """Scan Go/Python/JS/TS/Java source for ORM filter exposure, delimiter shadowing, operator oracles, and object coercion."""
    hits: list[dict[str, Any]] = []
    seen_lines: set[tuple[int, str]] = set()

    def _add(line_no: int, kind: str, symbol: str, code: str, reason: str, base_score: int) -> None:
        key = (line_no, kind)
        if key in seen_lines:
            return
        seen_lines.add(key)
        hits.append({
            "file": rel,
            "line": line_no,
            "symbol": symbol,
            "kind": kind,
            "code": code.strip()[:200],
            "reason": reason,
            "baseScore": base_score,
        })

    split_re = re.compile(
        r"(?:strings\.Split\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*[\"']__[\"']\s*\)|"
        r"([A-Za-z_][A-Za-z0-9_.]*)\.split\s*\(\s*[\"']__[\"']\s*\))"
    )
    orm_sink_re = re.compile(
        r"\.\s*(?:Filter|filter|filter_by|exclude|And|Or|Where|where|OrderBy|order_by)\s*\(([^)\n]*)\)"
    )
    dynamic_unpack_re = re.compile(
        r"\b(?:filter|filter_by|exclude|Q)\s*\(\s*\*\*\s*([A-Za-z_{][A-Za-z0-9_.{}\s:,\[\]\"']*)\)"
    )
    dynamic_js_where_re = re.compile(
        r"\b(?:where|orderBy)\s*:\s*\{\s*\[([^\]]+)\]\s*:"
    )
    req_value_in_where_re = re.compile(
        r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(req\.(?:body|query|cookies|params)(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]]+\]))"
    )
    op_map_re = re.compile(
        r"(?:=~\s*|__startswith|__contains|__icontains|__gt\b|__lt\b|[\"'](?:gt|lt|gte|lte|not|contains|startswith)[\"'])"
    )

    for idx, line in enumerate(lines, 1):
        # 1. Relation-delimiter shadowing: allowlist inspects only split("__")[0], then passes unsplit key to ORM sink
        sm = split_re.search(line)
        if sm:
            var_name = (sm.group(1) or sm.group(2) or "").strip()
            if var_name and ("[0]" in line or ".head" in line or "parts[0]" in "\n".join(lines[idx - 1 : min(len(lines), idx + 6)])):
                var_esc = re.escape(var_name)
                for follow in range(idx + 1, min(len(lines) + 1, idx + 22)):
                    frow = lines[follow - 1]
                    om = orm_sink_re.search(frow)
                    if om and re.search(rf"\b{var_esc}\b", om.group(1)):
                        _add(
                            follow,
                            "orm-relation-delimiter-shadowing",
                            var_name,
                            frow,
                            f"'{var_name}' split on '__' at line {idx} (only leading segment checked) before unsplit key reaches ORM filter at line {follow}",
                            93,
                        )
                        break

        # 2. Dynamic **dict / Q(**...) ORM filter unpacking (Django / SQLAlchemy)
        dm = dynamic_unpack_re.search(line)
        if dm:
            arg = dm.group(1).strip()
            _add(
                idx,
                "orm-dynamic-filter-exposure",
                arg[:48],
                line,
                f"dynamic keyword filter unpacking '**{arg[:40]}' allows caller-controlled ORM column/lookup traversal",
                88,
            )

        # 3. Dynamic computed property inside JS/TS ORM where/orderBy (Prisma / Sequelize / TypeORM)
        jm = dynamic_js_where_re.search(line)
        if jm:
            key_expr = jm.group(1).strip()
            _add(
                idx,
                "orm-dynamic-filter-exposure",
                key_expr[:48],
                line,
                f"computed ORM query key '[{key_expr[:40]}]' allows filtering/sorting on unallowlisted model columns",
                87,
            )

        # 4. Non-literal field name passed into ORM Filter/Where (Beego / GORM)
        om = orm_sink_re.search(line)
        if om:
            first_arg = om.group(1).split(",", 1)[0].strip()
            if first_arg and not first_arg.startswith(('"', "'", "`")) and re.match(r"^[A-Za-z_][A-Za-z0-9_.\[\]]*$", first_arg):
                window = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 4)])
                if any(tok in window for tok in ("Query", "query", "Param", "param", "q=", "filter", "Filter", "__", "=~")):
                    _add(
                        idx,
                        "orm-dynamic-filter-exposure",
                        first_arg,
                        line,
                        f"non-literal filter key '{first_arg}' passed into ORM query builder near request/query handling",
                        86,
                    )

        # 5. Scalar-to-operator object coercion in ORM where clauses (Prisma / Mongoose / Sequelize)
        rm = req_value_in_where_re.search(line)
        if rm:
            col_name, req_expr = rm.group(1), rm.group(2)
            pre_window = "\n".join(lines[max(0, idx - 8) : idx])
            if re.search(r"\bwhere\s*:", pre_window) or re.search(r"\.(?:findFirst|findUnique|findMany|findOne|find|update|delete)\s*\(", pre_window):
                has_type_guard = bool(
                    re.search(
                        rf"(?:typeof\s+{re.escape(req_expr)}\s*[!=]==?\s*[\"']string[\"']|String\s*\(\s*{re.escape(req_expr)}\s*\)|z\.string\s*\(\))",
                        pre_window,
                    )
                )
                if not has_type_guard:
                    _add(
                        idx,
                        "orm-object-operator-coercion",
                        col_name,
                        line,
                        f"unvalidated request value '{req_expr}' passed directly into ORM where.{col_name}; bracket syntax or JSON cookies may coerce string into operator object",
                        91,
                    )

        # 6. Comparison / fuzzy lookup operator mapping on dynamic query filters
        if op_map_re.search(line):
            near = "\n".join(lines[max(0, idx - 5) : min(len(lines), idx + 6)])
            if orm_sink_re.search(near) or dynamic_unpack_re.search(near) or re.search(r"\b(?:q=|filter|Filter|where|Where)\b", near):
                if any(tok in near for tok in ("Query", "query", "req.", "request.", "Param", "Split", "split")):
                    _add(
                        idx,
                        "orm-comparison-operator-oracle",
                        "operator",
                        line,
                        "query-controlled comparison/fuzzy ORM lookup operator may enable boolean differential oracle on non-public columns",
                        85,
                    )

    return hits


def generate_joern_variant_query(bug_pattern: str, seed_code: str = "") -> str:
    """Emit a reusable Joern CPGQL query tailored to hunt variants of this bug class."""
    callees = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", seed_code)
    sink_filter = "|".join(sorted(set(callees))) if callees else "memcpy|memmove|malloc|realloc|free"
    if bug_pattern == "uaf-lifetime":
        return (
            "// Auto-generated Krineon Joern variant query (uaf-lifetime)\n"
            "cpg.call.name(\"free|kfree|operator delete.*\").map(f => (f.file.name.headOption, f.lineNumber, f.argument(1).code)).l\n"
        )
    if bug_pattern == "integer-truncation":
        return (
            "// Auto-generated Krineon Joern variant query (integer-truncation)\n"
            f"cpg.call.name(\"{sink_filter}\").argument.reachableBy(cpg.call.name(\"<operator>.(cast|multiplication|addition)\")).l\n"
        )
    if bug_pattern in {"orm-query-filter", "orm-filter-exposure", "orm-object-injection", "query-filter-bypass"}:
        return (
            "// Auto-generated Krineon Joern variant query (orm-query-filter)\n"
            "cpg.call.name(\"Filter|filter|filter_by|exclude|Where|where|findFirst|findMany|findUnique|findOne\").argument.reachableBy(cpg.method.parameter).l\n"
        )
    return (
        f"// Auto-generated Krineon Joern variant query ({bug_pattern})\n"
        f"cpg.call.name(\"{sink_filter}\").argument.reachableBy(cpg.method.parameter).l\n"
    )


def hunt_variants(
    source_root: Path,
    *,
    bug_pattern: str,
    seed_file: str | None = None,
    seed_line: int | None = None,
    seed_code: str = "",
    max_variants: int = 50,
) -> dict[str, Any]:
    """Sweep ``source_root`` for sibling vulnerabilities matching a confirmed bug pattern."""
    root = source_root.expanduser().resolve()
    seed_tokens = _tokenize(seed_code)
    normalized_seed_file = Path(seed_file).as_posix() if seed_file else ""
    candidates: list[dict[str, Any]] = []

    orm_patterns = {"orm-query-filter", "orm-filter-exposure", "orm-object-injection", "query-filter-bypass"}
    target_suffixes = (
        SCRIPT_SUFFIXES
        if bug_pattern in orm_patterns
        else ALL_SUFFIXES
        if bug_pattern in {"command-injection", "format-string"}
        else NATIVE_SUFFIXES
    )
    for file_path in _iter_source_files(root, target_suffixes):
        rel = file_path.name if root.is_file() else file_path.relative_to(root).as_posix()
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if bug_pattern in {"uaf-lifetime", "use-after-free", "heap-use-after-free", "double-free"}:
            found = _scan_uaf_variants(file_path, lines, rel)
        elif bug_pattern in {"integer-truncation", "integer-overflow"}:
            found = _scan_integer_truncation_variants(file_path, lines, rel)
        elif bug_pattern in {"heap-oob-write", "heap-oob-read", "buffer-overflow", "out-of-bounds"}:
            found = _scan_oob_copy_variants(file_path, lines, rel)
        elif bug_pattern in {"format-string", "command-injection"}:
            found = _scan_format_or_command_variants(file_path, lines, rel, bug_pattern)
        elif bug_pattern in orm_patterns:
            found = _scan_orm_filter_variants(file_path, lines, rel)
        else:
            found = (
                _scan_uaf_variants(file_path, lines, rel)
                + _scan_integer_truncation_variants(file_path, lines, rel)
                + _scan_oob_copy_variants(file_path, lines, rel)
            )
        for item in found:
            # Exclude exact original seed site so results are genuine sibling variants
            if (
                normalized_seed_file
                and (rel == normalized_seed_file or normalized_seed_file.endswith(rel))
                and seed_line is not None
                and abs(int(item["line"]) - int(seed_line)) <= 1
            ):
                continue
            sim = _jaccard(seed_tokens, _tokenize(str(item.get("code") or "")))
            score = min(98, int(item.pop("baseScore", 82)) + int(round(sim * 10)))
            item["similarityScore"] = round(sim, 3)
            item["priorityScore"] = score
            item["location"] = f"{item['file']}:{item['line']}"
            item["tool"] = "variant-hunter"
            item["runtimeValidated"] = False
            candidates.append(item)

    candidates.sort(key=lambda c: (-int(c["priorityScore"]), -float(c["similarityScore"]), c["location"]))
    return {
        "schemaVersion": 1,
        "producer": "krineon-variant-hunter",
        "createdAt": utc_now(),
        "sourceRoot": str(root),
        "bugPattern": bug_pattern,
        "seedLocation": f"{normalized_seed_file}:{seed_line}" if normalized_seed_file and seed_line else None,
        "variantCount": len(candidates[:max_variants]),
        "totalMatched": len(candidates),
        "variants": candidates[:max_variants],
        "joernVariantQuery": generate_joern_variant_query(bug_pattern, seed_code),
        "claimBoundary": "static-variant-candidates-runtime-confirmation-required",
    }


def _run_step(cmd: list[str], cwd: Path, timeout: int) -> dict[str, Any]:
    completed = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    combined = (completed.stderr or "") + "\n" + (completed.stdout or "")
    fault = first_fault(combined, None, completed.returncode)
    return {
        "command": cmd,
        "returnCode": completed.returncode,
        "stdout": completed.stdout[-8192:],
        "stderr": completed.stderr[-8192:],
        "fault": fault,
    }


_FORBIDDEN_PATCH_DIRS = frozenset(
    {"test", "tests", "spec", "specs", "__tests__", ".github", ".gitlab"}
)
_FORBIDDEN_PATCH_FILES = frozenset(
    {"CMakeLists.txt", "Makefile", "GNUmakefile", "meson.build", "pyproject.toml", "setup.py"}
)


def _is_forbidden_patch_target(rel_path: Path) -> bool:
    parts = [part.lower() for part in rel_path.parts]
    if any(part in _FORBIDDEN_PATCH_DIRS for part in parts[:-1]):
        return True
    name = rel_path.name
    lower_name = name.lower()
    if name in _FORBIDDEN_PATCH_FILES:
        return True
    if lower_name.startswith("test_") or ".test." in lower_name or lower_name.endswith("_test" + rel_path.suffix.lower()):
        return True
    return False


def _validate_confined_patch(
    work: Path,
    patch_path: Path,
    *,
    allow_test_edits: bool = False,
) -> tuple[bool, str, list[str]]:
    """Reject path traversal, symlinks, and test/build edits before applying a unified diff."""
    work_root = work.resolve()
    try:
        raw_text = patch_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return False, f"unsafe patch: unreadable diff ({exc})", []

    touched: list[str] = []
    for line in raw_text.splitlines():
        if re.match(r"^(?:new|old) file mode 120000\b", line):
            return False, "unsafe patch: symlink mode (120000) is forbidden", []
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
            if "\x00" in raw_target:
                return False, "unsafe patch: NUL byte in diff path", []
            stripped = raw_target
            if stripped.startswith(("a/", "b/")):
                stripped = stripped[2:]
            if not stripped or stripped.startswith(("/", "\\", "~")) or re.match(r"^[A-Za-z]:[\\/]", stripped):
                return False, f"unsafe patch: absolute path forbidden ({raw_target})", []
            rel = Path(stripped)
            if ".." in rel.parts:
                return False, f"unsafe patch: path traversal forbidden ({raw_target})", []
            # Walk components to ensure no existing symlink redirects outside work_root
            cursor = work_root
            for part in rel.parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    return False, f"unsafe patch: symlink target forbidden ({raw_target})", []
            resolved = (work_root / rel).resolve()
            try:
                resolved.relative_to(work_root)
            except ValueError:
                return False, f"unsafe patch: path escapes work directory ({raw_target})", []
            if not allow_test_edits and _is_forbidden_patch_target(rel):
                return False, f"unsafe patch: modifying test or build file is forbidden ({rel.as_posix()})", []
            posix_rel = rel.as_posix()
            if posix_rel not in touched:
                touched.append(posix_rel)

    if not touched:
        return False, "unsafe patch: diff touches no valid paths", []
    return True, "", touched


def verify_patch_fix(
    source_root: Path,
    *,
    patch_file: Path,
    build_command: list[str],
    repro_command: list[str],
    test_command: list[str] | None = None,
    timeout_seconds: int = 120,
    allow_test_edits: bool = False,
) -> dict[str, Any]:
    """Verify in an isolated copy that a candidate patch fixes the reproducer with zero regressions."""
    src = source_root.expanduser().resolve()
    patch_path = patch_file.expanduser().resolve()
    if not src.is_dir():
        raise RuntimeError(f"source_root is not a directory: {src}")
    if not patch_path.is_file():
        raise RuntimeError(f"patch file does not exist: {patch_path}")

    with tempfile.TemporaryDirectory(prefix="krineon-patch-verify-") as tmp:
        work = Path(tmp) / "work"
        shutil.copytree(src, work, ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules"))

        def _expand(argv: list[str]) -> list[str]:
            return [tok.replace("{work}", str(work)) for tok in argv]

        # 0. Validate unified diff confinement before building or applying
        patch_safe, patch_err, touched_files = _validate_confined_patch(
            work, patch_path, allow_test_edits=allow_test_edits
        )
        if not patch_safe:
            return {
                "schemaVersion": 1,
                "producer": "krineon-patch-verifier",
                "verified": False,
                "patchApplied": False,
                "rootCauseConfirmedByPatch": False,
                "error": patch_err,
                "patchSha256": sha256_file(patch_path),
            }

        # 1. Confirm unpatched build + reproducer actually fails/crashes
        unpatched_build = _run_step(_expand(build_command), work, timeout_seconds)
        if unpatched_build["returnCode"] != 0:
            return {
                "schemaVersion": 1,
                "producer": "krineon-patch-verifier",
                "verified": False,
                "patchApplied": False,
                "rootCauseConfirmedByPatch": False,
                "error": "unpatched baseline build failed",
                "unpatchedBuild": unpatched_build,
            }
        unpatched_repro = _run_step(_expand(repro_command), work, timeout_seconds)
        baseline_reproduced = (
            unpatched_repro["returnCode"] != 0
            or unpatched_repro["fault"]["memorySafety"] is True
        )

        # 2. Apply validated path-confined patch cleanly (never --unsafe-paths)
        apply_res: dict[str, Any]
        patch_bin = shutil.which("patch")
        git_bin = shutil.which("git")
        if patch_bin:
            apply_res = _run_step(
                [patch_bin, "-p1", "--batch", "--no-backup-if-mismatch", "-i", str(patch_path)],
                work,
                30,
            )
        elif git_bin:
            apply_res = _run_step([git_bin, "apply", str(patch_path)], work, 30)
        else:
            raise RuntimeError("neither patch nor git is installed to apply unified diffs")
        if apply_res["returnCode"] != 0:
            return {
                "schemaVersion": 1,
                "producer": "krineon-patch-verifier",
                "verified": False,
                "patchApplied": False,
                "rootCauseConfirmedByPatch": False,
                "error": "patch failed to apply cleanly",
                "patchSha256": sha256_file(patch_path),
                "applyResult": apply_res,
            }

        # 3. Rebuild patched tree and confirm reproducer is fixed + pinned regression tests pass
        patched_build = _run_step(_expand(build_command), work, timeout_seconds)
        patched_repro = (
            _run_step(_expand(repro_command), work, timeout_seconds)
            if patched_build["returnCode"] == 0
            else None
        )
        patched_tests = (
            _run_step(_expand(test_command), work, timeout_seconds)
            if (test_command and patched_build["returnCode"] == 0)
            else None
        )
        repro_eliminated = bool(
            patched_repro is not None
            and patched_repro["returnCode"] == 0
            and patched_repro["fault"]["memorySafety"] is False
        )
        tests_provided = bool(test_command)
        tests_passed = bool(patched_tests is not None and patched_tests["returnCode"] == 0)
        verified = (
            baseline_reproduced
            and patched_build["returnCode"] == 0
            and repro_eliminated
            and tests_provided
            and tests_passed
        )

        result: dict[str, Any] = {
            "schemaVersion": 1,
            "producer": "krineon-patch-verifier",
            "verifiedAt": utc_now(),
            "patch": {
                "path": str(patch_path),
                "sha256": sha256_file(patch_path),
                "touchedFiles": touched_files,
            },
            "baselineReproduced": baseline_reproduced,
            "patchApplied": True,
            "patchedBuildPassed": patched_build["returnCode"] == 0,
            "reproducerEliminated": repro_eliminated,
            "regressionTestsProvided": tests_provided,
            "regressionTestsPassed": tests_passed,
            "rootCauseConfirmedByPatch": verified,
            "verified": verified,
            "unpatchedRepro": unpatched_repro,
            "patchedRepro": patched_repro,
            "patchedTests": patched_tests,
        }
        if not tests_provided:
            result["error"] = "test_command is required to prevent patch-as-NOP bypass"
        return result


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)

    hunt = sub.add_parser("hunt", help="sweep codebase for sibling variants of a confirmed bug")
    hunt.add_argument("--source-root", required=True, type=Path)
    hunt.add_argument("--pattern", required=True)
    hunt.add_argument("--seed-file")
    hunt.add_argument("--seed-line", type=int)
    hunt.add_argument("--seed-code", default="")
    hunt.add_argument("--max-variants", type=int, default=50)
    hunt.add_argument("--output", type=Path)

    verify = sub.add_parser("verify-patch", help="prove patch fixes reproducer with zero regressions")
    verify.add_argument("--source-root", required=True, type=Path)
    verify.add_argument("--patch", required=True, type=Path)
    verify.add_argument("--build-command-json", required=True)
    verify.add_argument("--repro-command-json", required=True)
    verify.add_argument("--test-command-json")
    verify.add_argument("--timeout-seconds", type=int, default=120)
    verify.add_argument("--output", type=Path)
    return root


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "hunt":
            result = hunt_variants(
                args.source_root,
                bug_pattern=args.pattern,
                seed_file=args.seed_file,
                seed_line=args.seed_line,
                seed_code=args.seed_code,
                max_variants=args.max_variants,
            )
        else:
            result = verify_patch_fix(
                args.source_root,
                patch_file=args.patch,
                build_command=json.loads(args.build_command_json),
                repro_command=json.loads(args.repro_command_json),
                test_command=json.loads(args.test_command_json) if args.test_command_json else None,
                timeout_seconds=args.timeout_seconds,
            )
        text = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
        print(text, end="")
        return 0 if (args.command == "hunt" or result.get("verified")) else 1
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
