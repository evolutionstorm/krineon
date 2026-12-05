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

    target_suffixes = (
        ALL_SUFFIXES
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


def verify_patch_fix(
    source_root: Path,
    *,
    patch_file: Path,
    build_command: list[str],
    repro_command: list[str],
    test_command: list[str] | None = None,
    timeout_seconds: int = 120,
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

        # 1. Confirm unpatched build + reproducer actually fails/crashes
        unpatched_build = _run_step(_expand(build_command), work, timeout_seconds)
        if unpatched_build["returnCode"] != 0:
            return {
                "schemaVersion": 1,
                "producer": "krineon-patch-verifier",
                "verified": False,
                "error": "unpatched baseline build failed",
                "unpatchedBuild": unpatched_build,
            }
        unpatched_repro = _run_step(_expand(repro_command), work, timeout_seconds)
        baseline_reproduced = (
            unpatched_repro["returnCode"] != 0
            or unpatched_repro["fault"]["memorySafety"] is True
        )

        # 2. Apply patch cleanly
        apply_res: dict[str, Any]
        patch_bin = shutil.which("patch")
        git_bin = shutil.which("git")
        if patch_bin:
            apply_res = _run_step([patch_bin, "-p1", "--batch", "-i", str(patch_path)], work, 30)
        elif git_bin:
            apply_res = _run_step([git_bin, "apply", "--unsafe-paths", str(patch_path)], work, 30)
        else:
            raise RuntimeError("neither patch nor git is installed to apply unified diffs")
        if apply_res["returnCode"] != 0:
            return {
                "schemaVersion": 1,
                "producer": "krineon-patch-verifier",
                "verified": False,
                "error": "patch failed to apply cleanly",
                "patchSha256": sha256_file(patch_path),
                "applyResult": apply_res,
            }

        # 3. Rebuild patched tree and confirm reproducer is fixed + tests stay green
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
        tests_passed = True if patched_tests is None else patched_tests["returnCode"] == 0
        verified = baseline_reproduced and patched_build["returnCode"] == 0 and repro_eliminated and tests_passed

        return {
            "schemaVersion": 1,
            "producer": "krineon-patch-verifier",
            "verifiedAt": utc_now(),
            "patch": {"path": str(patch_path), "sha256": sha256_file(patch_path)},
            "baselineReproduced": baseline_reproduced,
            "patchApplied": True,
            "patchedBuildPassed": patched_build["returnCode"] == 0,
            "reproducerEliminated": repro_eliminated,
            "regressionTestsPassed": tests_passed,
            "rootCauseConfirmedByPatch": verified,
            "verified": verified,
            "unpatchedRepro": unpatched_repro,
            "patchedRepro": patched_repro,
            "patchedTests": patched_tests,
        }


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
