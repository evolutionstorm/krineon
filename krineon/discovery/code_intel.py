"""Stateless call-graph distance analysis and sibling variant sweep.

Migrated and slimmed from ``scripts/directed_fuzzing.py`` and
``scripts/code_intel_service.py`` with zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import re
from collections import deque
from pathlib import Path
from typing import Any

_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist"})

_C_FUNC_DEF_RE = re.compile(
    r"^[A-Za-z_][\w\s\*&<>:]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{",
    re.MULTILINE,
)
_CALL_TOKEN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_C_KEYWORDS = frozenset({"if", "for", "while", "switch", "return", "sizeof", "catch", "else"})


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


def find_sibling_patterns(
    source_root: Path,
    *,
    exclude_files: set[str] | None = None,
    keywords: list[str] | None = None,
    max_results: int = 30,
) -> list[dict[str, Any]]:
    """Sweep sibling source files for matching call/pattern families after patch verification."""
    root = source_root.expanduser().resolve()
    excluded = {p.strip() for p in (exclude_files or set())}
    tokens = [tok.strip() for tok in (keywords or ["memcpy", "memmove", "strcpy", "free"]) if tok.strip()]
    if not tokens:
        return []
    pattern = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in tokens) + r")\s*\(")

    hits: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if len(hits) >= max_results:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in excluded or any(part in _IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".js", ".ts"}:
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            match = pattern.search(line)
            if match:
                hits.append(
                    {
                        "filePath": rel,
                        "line": lineno,
                        "symbol": match.group(0).rstrip("( ").strip(),
                        "snippet": line.strip()[:160],
                    }
                )
                if len(hits) >= max_results:
                    break
    return hits
