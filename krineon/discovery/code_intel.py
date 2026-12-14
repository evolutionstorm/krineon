"""Stateless call-graph distance analysis and sibling variant sweep.

Migrated and slimmed from ``scripts/directed_fuzzing.py`` and
``scripts/code_intel_service.py`` with zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import re
from collections import deque
from pathlib import Path
from typing import Any

_IGNORED_DIRS = frozenset(
    {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target", "cargo-target"}
)

_C_FUNC_DEF_RE = re.compile(
    r"^[A-Za-z_][\w\s\*&<>:]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{",
    re.MULTILINE,
)
_CALL_TOKEN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_C_KEYWORDS = frozenset({"if", "for", "while", "switch", "return", "sizeof", "catch", "else"})
_DIFF_NOISE_TOKENS = frozenset(
    {
        "if", "for", "while", "switch", "match", "return", "sizeof", "catch", "else",
        "fn", "def", "func", "function", "pub", "let", "mut", "var", "const", "type",
        "Some", "None", "Ok", "Err", "Path", "PathBuf", "Vec", "String", "Box", "Arc",
        "len", "new", "default", "clone", "into", "from", "as_ref", "as_str", "as_bytes",
        "to_string", "to_owned", "display", "unwrap", "expect", "is_ok", "is_err",
        "is_some", "is_none", "map", "map_err", "and_then", "or_else", "wrap_err",
        "wrap_err_with", "iter", "into_iter", "next", "collect", "push", "extend",
        "format", "println", "eprintln", "info", "warn", "debug", "error", "trace",
        "bail", "ensure", "assert", "assert_eq", "assert_ne", "matches", "vec",
        "print", "len", "str", "int", "bool", "dict", "list", "set", "tuple", "range",
    }
)
_SIBLING_EXTENSIONS = frozenset(
    {
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
        ".rs", ".go", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
        ".java", ".kt", ".rb", ".php", ".cs", ".sh",
    }
)
_LANG_FALLBACK_TOKENS: dict[str, tuple[str, ...]] = {
    ".c": ("memcpy", "memmove", "strcpy", "free"),
    ".cc": ("memcpy", "memmove", "strcpy", "free"),
    ".cpp": ("memcpy", "memmove", "strcpy", "free"),
    ".cxx": ("memcpy", "memmove", "strcpy", "free"),
    ".h": ("memcpy", "memmove", "strcpy", "free"),
    ".hpp": ("memcpy", "memmove", "strcpy", "free"),
    ".rs": ("from_raw_parts", "transmute", "set_len", "get_unchecked"),
    ".go": ("Command", "Eval", "Join"),
    ".py": ("loads", "eval", "exec", "system", "Popen"),
    ".js": ("eval", "exec", "execSync", "spawnSync"),
    ".ts": ("eval", "exec", "execSync", "spawnSync"),
}
_HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


def parse_patch_metadata(patch_diff: str | bytes) -> tuple[list[str], dict[str, list[tuple[int, int]]]]:
    """Extract call tokens and touched line ranges (1-based, original file) from a unified diff."""
    text = patch_diff.decode("utf-8", errors="replace") if isinstance(patch_diff, bytes) else patch_diff
    tokens: list[str] = []
    seen: set[str] = set()
    touched_ranges: dict[str, list[tuple[int, int]]] = {}
    cur_file = ""

    for line in text.splitlines():
        if line.startswith("+++ ") or line.startswith("diff --git "):
            continue
        if line.startswith("--- "):
            raw_path = line[4:].strip().split("\t", 1)[0]
            if raw_path.startswith(("a/", "b/")):
                raw_path = raw_path[2:]
            cur_file = "" if raw_path == "/dev/null" else raw_path
            continue
        m_hunk = _HUNK_RE.match(line)
        if m_hunk and cur_file:
            old_start = int(m_hunk.group(1))
            old_count = int(m_hunk.group(2) or "1")
            end = max(old_start, old_start + max(old_count, 1) - 1)
            touched_ranges.setdefault(cur_file, []).append((old_start, end))
            continue
        # Prioritize context and removed lines (the unpatched call sites), then added lines
        if line.startswith((" ", "-")):
            body = line[1:]
            for tok in _CALL_TOKEN_RE.findall(body):
                if len(tok) < 3 or tok in _DIFF_NOISE_TOKENS or tok in seen:
                    continue
                seen.add(tok)
                tokens.append(tok)

    return tokens, touched_ranges


def function_distances(
    call_graph: dict[str, set[str]],
    targets: list[str],
) -> dict[str, int]:
    """Compute shortest reverse-call-graph distances from every caller to any target."""
    reverse: dict[str, set[str]] = {}
    for caller, callees in call_graph.items():
        reverse.setdefault(caller, set())
        for callee in callees:
            reverse.setdefault(callee, set()).add(caller)

    distances: dict[str, int] = {}
    queue: deque[str] = deque()
    for tgt in targets:
        if tgt in reverse or tgt in call_graph:
            distances[tgt] = 0
            queue.append(tgt)
    while queue:
        cur = queue.popleft()
        cur_d = distances[cur]
        for caller in reverse.get(cur, ()):
            if caller not in distances:
                distances[caller] = cur_d + 1
                queue.append(caller)
    return distances


def build_source_call_graph(source_root: Path) -> dict[str, set[str]]:
    """Build a lightweight source-level C/C++ call graph across a repository."""
    root = source_root.expanduser().resolve()
    graph: dict[str, set[str]] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in _IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        matches = list(_C_FUNC_DEF_RE.finditer(text))
        for idx, match in enumerate(matches):
            fn_name = match.group(1)
            if fn_name in _C_KEYWORDS:
                continue
            body_start = match.end()
            body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            body = text[body_start:body_end]
            callees = {
                tok
                for tok in _CALL_TOKEN_RE.findall(body)
                if tok not in _C_KEYWORDS and tok != fn_name
            }
            graph.setdefault(fn_name, set()).update(callees)
    return graph


def sweep_sibling_variants(
    source_root: Path,
    *,
    exclude_files: set[str] | None = None,
    keywords: list[str] | None = None,
    patch_diff: str | bytes | None = None,
    max_results: int = 30,
) -> dict[str, Any]:
    """Sweep sibling call sites with blind positive-control calibration on patched hunks."""
    root = source_root.expanduser().resolve()
    excluded = {p.strip() for p in (exclude_files or set())}

    diff_tokens: list[str] = []
    patched_ranges: dict[str, list[tuple[int, int]]] = {}
    if patch_diff is not None:
        diff_tokens, patched_ranges = parse_patch_metadata(patch_diff)

    if keywords is not None:
        tokens = [tok.strip() for tok in keywords if tok.strip()]
    else:
        fallback: list[str] = []
        exts = {Path(p).suffix.lower() for p in (excluded | set(patched_ranges))}
        if exts:
            for ext in sorted(exts):
                for tok in _LANG_FALLBACK_TOKENS.get(ext, ()):
                    if tok not in fallback:
                        fallback.append(tok)
        if not fallback:
            fallback = ["memcpy", "memmove", "strcpy", "free"]
        tokens = list(dict.fromkeys([*diff_tokens, *fallback]))

    if not tokens:
        return {
            "tokens": [],
            "diffTokens": diff_tokens,
            "calibrationPassed": False if patched_ranges else None,
            "calibrationHits": [],
            "siblingCount": 0,
            "siblings": [],
        }

    diff_token_set = set(diff_tokens)
    pattern = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in tokens) + r")\s*\(")
    def_re = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:fn|def|func|function)\s+([A-Za-z_]\w*)\s*[<(]")
    touched_prefixes = {
        Path(p).parts[0]
        for p in (excluded | set(patched_ranges))
        if len(Path(p).parts) > 1
    }

    def _in_patched_hunk(rel_path: str, lineno: int) -> bool:
        for lo, hi in patched_ranges.get(rel_path, ()):
            if lo <= lineno <= hi:
                return True
        return False

    per_symbol_cap = max(8, max_results // max(1, min(len(tokens), 4)))
    symbol_counts: dict[str, int] = {}
    ranked_hits: list[tuple[int, int, str, int, dict[str, Any]]] = []
    calibration_hits: list[dict[str, Any]] = []
    patched_targets_present = False

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel_path = path.relative_to(root)
        rel = rel_path.as_posix()
        if rel in excluded or any(part in _IGNORED_DIRS for part in rel_path.parts):
            continue
        if path.suffix.lower() not in _SIBLING_EXTENSIONS:
            continue
        if rel in patched_ranges:
            patched_targets_present = True
        same_pkg = 0 if (touched_prefixes and len(rel_path.parts) > 1 and rel_path.parts[0] in touched_prefixes) else 1
        for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            match = pattern.search(line)
            if not match:
                continue
            sym = match.group(0).rstrip("( ").strip()
            m_def = def_re.match(line)
            if m_def and m_def.group(1) == sym:
                continue
            from_patch = sym in diff_token_set
            hit = {
                "filePath": rel,
                "line": lineno,
                "symbol": sym,
                "snippet": line.strip()[:160],
                "matchedFromPatch": from_patch,
            }
            if _in_patched_hunk(rel, lineno):
                calibration_hits.append(hit)
                continue
            cap_key = f"{same_pkg}:{sym}"
            if symbol_counts.get(cap_key, 0) >= per_symbol_cap:
                continue
            symbol_counts[cap_key] = symbol_counts.get(cap_key, 0) + 1
            ranked_hits.append((0 if from_patch else 1, same_pkg, rel, lineno, hit))

    sym_totals: dict[str, int] = {}
    for item in ranked_hits:
        sym = str(item[4]["symbol"])
        sym_totals[sym] = sym_totals.get(sym, 0) + 1
    ranked_hits.sort(
        key=lambda item: (item[0], item[1], sym_totals.get(str(item[4]["symbol"]), 999), item[2], item[3])
    )
    siblings = [item[4] for item in ranked_hits[:max_results]]
    calibration_passed: bool | None = (
        bool(calibration_hits) if (patched_ranges and patched_targets_present) else None
    )
    return {
        "tokens": tokens,
        "diffTokens": diff_tokens,
        "calibrationPassed": calibration_passed,
        "calibrationHits": calibration_hits,
        "siblingCount": len(siblings),
        "siblings": siblings,
    }


def find_sibling_patterns(
    source_root: Path,
    *,
    exclude_files: set[str] | None = None,
    keywords: list[str] | None = None,
    patch_diff: str | bytes | None = None,
    max_results: int = 30,
) -> list[dict[str, Any]]:
    """Sweep sibling source files (and unpatched regions of touched files) for matching call families."""
    return list(
        sweep_sibling_variants(
            source_root,
            exclude_files=exclude_files,
            keywords=keywords,
            patch_diff=patch_diff,
            max_results=max_results,
        )["siblings"]
    )
