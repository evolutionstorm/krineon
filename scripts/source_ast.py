#!/usr/bin/env python3
"""Small, dependency-isolated Tree-sitter facade for Krineon extractors.

The analysis scripts deliberately import Tree-sitter through this module so a
missing grammar is visible as a degraded capability instead of silently
falling back to a hand-written lexer while claiming AST provenance.
"""

from __future__ import annotations

import ast as py_ast
from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Iterator


LANGUAGE_BY_SUFFIX = {
    ".c": "c",
    ".h": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".c++": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".go": "go",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".mts": "typescript",
    ".cts": "typescript",
    ".py": "python",
    ".rs": "rust",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rb": "ruby",
    ".dart": "dart",
    ".sol": "solidity",
}


class AstUnavailable(RuntimeError):
    """Tree-sitter or a requested grammar is not installed."""


@dataclass(frozen=True)
class ParsedSource:
    source: bytes
    tree: Any
    language: str
    provider: str = "tree-sitter-language-pack"

    @property
    def root(self) -> Any:
        return self.tree.root_node

    def text(self, node: Any) -> str:
        return self.source[node.start_byte : node.end_byte].decode(
            "utf-8", errors="replace"
        )

    def line(self, node: Any) -> int:
        return int(node.start_point[0]) + 1


def language_for_path(path: Path | str) -> str | None:
    return LANGUAGE_BY_SUFFIX.get(Path(path).suffix.lower())


def parse_source(
    source: str | bytes, *, language: str, path: Path | str | None = None
) -> ParsedSource:
    provider = "tree-sitter-language-pack"
    try:
        from tree_sitter_language_pack import get_parser
    except ImportError:
        try:
            from tree_sitter_languages import get_parser  # type: ignore[no-redef]
            provider = "tree-sitter-languages"
        except ImportError as exc:  # pragma: no cover - minimal installs.
            raise AstUnavailable(
                "neither tree_sitter_language_pack nor tree_sitter_languages is installed"
            ) from exc
    try:
        parser = get_parser(language)
    except Exception as exc:
        label = f" for {path}" if path else ""
        raise AstUnavailable(f"Tree-sitter grammar {language!r} unavailable{label}") from exc
    data = source.encode("utf-8") if isinstance(source, str) else source
    return ParsedSource(
        source=data, tree=parser.parse(data), language=language, provider=provider
    )


def parse_path(path: Path, *, language: str | None = None) -> ParsedSource:
    selected = language or language_for_path(path)
    if selected is None:
        raise AstUnavailable(f"no Tree-sitter language mapping for {path.suffix}")
    return parse_source(path.read_bytes(), language=selected, path=path)


def walk(node: Any) -> Iterator[Any]:
    """Yield nodes in source order without relying on recursive Python depth."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def descendants(node: Any, *types: str) -> Iterator[Any]:
    wanted = set(types)
    for child in walk(node):
        if child is not node and child.type in wanted:
            yield child


def ancestors(node: Any) -> Iterator[Any]:
    current = node.parent
    while current is not None:
        yield current
        current = current.parent


def first_descendant(node: Any, *types: str) -> Any | None:
    return next(descendants(node, *types), None)


def named_leaf_nodes(node: Any) -> Iterator[Any]:
    for current in walk(node):
        if current.is_named and not current.named_children:
            yield current


_TS_GUARD_TYPES = {
    "if_statement",
    "while_statement",
    "do_statement",
    "for_statement",
    "switch_statement",
    "conditional_expression",
    "match_expression",
    "match_statement",
}

_CLANG_GUARD_KINDS = {
    "IfStmt": "if_statement",
    "WhileStmt": "while_statement",
    "DoStmt": "do_statement",
    "ForStmt": "for_statement",
    "SwitchStmt": "switch_statement",
    "ConditionalOperator": "conditional_expression",
}

_CLANG_AST_CACHE: dict[tuple[str, int, int], dict[str, Any] | None] = {}


def _clang_ast_for_file(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    cache_key = (str(path.resolve()), int(st.st_mtime_ns), int(st.st_size))
    if cache_key in _CLANG_AST_CACHE:
        return _CLANG_AST_CACHE[cache_key]
    suffix = path.suffix.lower()
    clang_bin = (
        shutil.which("clang++")
        if suffix in {".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp"}
        else shutil.which("clang")
    )
    if not clang_bin:
        _CLANG_AST_CACHE[cache_key] = None
        return None
    try:
        completed = subprocess.run(
            [clang_bin, "-Xclang", "-ast-dump=json", "-fsyntax-only", str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        parsed = json.loads(completed.stdout) if completed.stdout.strip().startswith("{") else None
    except (OSError, json.JSONDecodeError, subprocess.TimeoutExpired):
        parsed = None
    _CLANG_AST_CACHE[cache_key] = parsed if isinstance(parsed, dict) else None
    return _CLANG_AST_CACHE[cache_key]


def _balanced_paren_condition(text: str, start_idx: int) -> str | None:
    pos = text.find("(", start_idx)
    if pos < 0:
        return None
    depth = 0
    in_str: str | None = None
    escape = False
    for idx in range(pos, len(text)):
        ch = text[idx]
        if escape:
            escape = False
            continue
        if in_str is not None:
            if ch == "\\":
                escape = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in {'"', "'"}:
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[pos + 1 : idx].strip()
    return None


def _extract_guard_from_clang(path: Path, line: int, lines: list[str]) -> dict[str, Any] | None:
    ast_root = _clang_ast_for_file(path)
    if ast_root is None:
        return None
    last_line = [0]
    target_path = path.resolve()
    last_file: list[Path | None] = [target_path]
    best: dict[str, Any] | None = None

    def _loc_line(loc_obj: Any) -> int:
        if not isinstance(loc_obj, dict):
            return last_line[0] if last_file[0] == target_path else 0
        exp = loc_obj.get("expansionLoc") if isinstance(loc_obj.get("expansionLoc"), dict) else {}
        spelling = loc_obj.get("spellingLoc") if isinstance(loc_obj.get("spellingLoc"), dict) else {}
        file_value = loc_obj.get("file") or exp.get("file") or spelling.get("file")
        if isinstance(file_value, str) and file_value:
            candidate = Path(file_value)
            if not candidate.is_absolute():
                candidate = (path.parent / candidate)
            try:
                last_file[0] = candidate.resolve()
            except OSError:
                last_file[0] = candidate.absolute()
        if last_file[0] != target_path:
            return 0
        val = loc_obj.get("line") or exp.get("line")
        if isinstance(val, int) and val > 0:
            last_line[0] = val
            return val
        return last_line[0]

    def _slice_range(range_obj: Any, fallback_line: int) -> tuple[str, int, int]:
        if not isinstance(range_obj, dict):
            return "", fallback_line, fallback_line
        begin = range_obj.get("begin", {})
        end = range_obj.get("end", {})
        b_line = _loc_line(begin) or fallback_line
        b_col = begin.get("col") or (begin.get("expansionLoc") or {}).get("col") or 1
        e_line = _loc_line(end) or b_line
        e_col = end.get("col") or (end.get("expansionLoc") or {}).get("col")
        tok_len = int(end.get("tokLen") or (end.get("expansionLoc") or {}).get("tokLen") or 1)
        if not (1 <= b_line <= len(lines) and 1 <= e_line <= len(lines) and b_line <= e_line):
            return "", b_line, e_line
        if b_line == e_line:
            row = lines[b_line - 1]
            if isinstance(b_col, int) and isinstance(e_col, int):
                return row[max(0, b_col - 1) : e_col - 1 + tok_len].strip(), b_line, e_line
            return row.strip(), b_line, e_line
        chunk = [lines[b_line - 1][max(0, int(b_col) - 1) :]]
        for mid in range(b_line + 1, e_line):
            chunk.append(lines[mid - 1])
        tail = lines[e_line - 1]
        chunk.append(tail[: (int(e_col) - 1 + tok_len)] if isinstance(e_col, int) else tail)
        return "\n".join(chunk).strip(), b_line, e_line

    def walk_clang(node: dict[str, Any], current_fn: str | None) -> None:
        nonlocal best
        saved_line = last_line[0]
        saved_file = last_file[0]
        rng = node.get("range")
        if isinstance(rng, dict):
            _loc_line(rng.get("begin"))
        if isinstance(node.get("loc"), dict):
            _loc_line(node.get("loc"))
        start_ln = last_line[0]
        kind = str(node.get("kind") or "")
        fn_name = current_fn
        if kind in {"FunctionDecl", "CXXMethodDecl"} and node.get("name"):
            fn_name = str(node["name"])
        in_target_file = last_file[0] == target_path
        if in_target_file and kind in _CLANG_GUARD_KINDS and isinstance(rng, dict):
            guard_slice, b_ln, e_ln = _slice_range(rng, start_ln)
            if b_ln <= line <= e_ln:
                inner = [c for c in node.get("inner", []) if isinstance(c, dict)]
                cond_expr = ""
                if inner:
                    cond_idx = 1 if kind == "ForStmt" and len(inner) > 1 else 0
                    cond_expr, _, _ = _slice_range(inner[cond_idx].get("range"), b_ln)
                if not cond_expr:
                    cond_expr = _balanced_paren_condition(guard_slice, 0) or guard_slice
                span = (e_ln - b_ln, len(guard_slice))
                if best is None or span < best["_span"]:
                    best = {
                        "expression": cond_expr[:4096],
                        "sourceSlice": guard_slice[:8192],
                        "provider": "clang-ast-json",
                        "astNode": _CLANG_GUARD_KINDS[kind],
                        "enclosingFunction": fn_name,
                        "_span": span,
                    }
        for child in node.get("inner", []) if isinstance(node.get("inner"), list) else []:
            if isinstance(child, dict):
                walk_clang(child, fn_name)
        last_line[0] = saved_line
        last_file[0] = saved_file

    walk_clang(ast_root, None)
    if best is None:
        return None
    best.pop("_span", None)
    return best


def _extract_guard_from_python(path: Path, line: int, source_text: str) -> dict[str, Any] | None:
    try:
        tree = py_ast.parse(source_text, filename=str(path))
    except SyntaxError:
        return None
    best: dict[str, Any] | None = None

    def walk_py(node: py_ast.AST, current_fn: str | None) -> None:
        nonlocal best
        fn_name = current_fn
        if isinstance(node, (py_ast.FunctionDef, py_ast.AsyncFunctionDef)):
            fn_name = node.name
        if isinstance(node, (py_ast.If, py_ast.While, py_ast.Assert, py_ast.IfExp)):
            b_ln = int(getattr(node, "lineno", 0) or 0)
            e_ln = int(getattr(node, "end_lineno", b_ln) or b_ln)
            if b_ln <= line <= e_ln:
                expr_node = node.test
                expr_text = py_ast.get_source_segment(source_text, expr_node) or py_ast.unparse(expr_node)
                slice_text = py_ast.get_source_segment(source_text, node) or expr_text
                span = (e_ln - b_ln, len(slice_text))
                if best is None or span < best["_span"]:
                    best = {
                        "expression": expr_text.strip()[:4096],
                        "sourceSlice": slice_text.strip()[:8192],
                        "provider": "python-stdlib-ast",
                        "astNode": type(node).__name__.lower(),
                        "enclosingFunction": fn_name,
                        "_span": span,
                    }
        for child in py_ast.iter_child_nodes(node):
            walk_py(child, fn_name)

    walk_py(tree, None)
    if best is None:
        return None
    best.pop("_span", None)
    return best


def _extract_guard_from_source_lines(line: int, lines: list[str]) -> dict[str, Any] | None:
    if not (1 <= line <= len(lines)):
        return None
    # Scan upward briefly to recover enclosing function signature and guard expression
    enclosing_fn: str | None = None
    for scan in range(line - 1, max(-1, line - 80), -1):
        m = re.match(
            r"^\s*(?:(?:static|inline|extern|virtual|constexpr|pub|async|export|def|func|fn)\s+)*"
            r"(?:[A-Za-z_][A-Za-z0-9_:*&<> ]+\s+)?([A-Za-z_][A-Za-z0-9_:]*)\s*\([^;]*\)\s*(?:const\s*)?(?:\{|->|:)",
            lines[scan],
        )
        if m and m.group(1) not in {"if", "while", "for", "switch", "catch", "match"}:
            enclosing_fn = m.group(1)
            break

    window_start = max(1, line - 2)
    window_end = min(len(lines), line + 2)
    snippet = "\n".join(lines[window_start - 1 : window_end])
    for target_idx in (line - 1, max(0, line - 2)):
        row = lines[target_idx]
        kw = re.search(r"\b(else\s+if|if|while|switch|for)\b", row)
        if kw:
            joined = "\n".join(lines[target_idx : min(len(lines), target_idx + 4)])
            cond = _balanced_paren_condition(joined, kw.start())
            if cond is None:
                # Rust/Go/Python style `if cond {` or `if cond:`
                tail = row[kw.end() :].strip()
                cond = re.split(r"[{:]", tail, maxsplit=1)[0].strip() or None
            if cond:
                if kw.group(1) == "for" and ";" in cond:
                    parts = cond.split(";")
                    if len(parts) >= 2 and parts[1].strip():
                        cond = parts[1].strip()
                return {
                    "expression": cond[:4096],
                    "sourceSlice": joined.strip()[:8192],
                    "provider": "source-line-guard",
                    "astNode": f"{kw.group(1).split()[-1]}_statement",
                    "enclosingFunction": enclosing_fn,
                }
        tern = re.search(r"([^?;=]+)\?", row)
        if tern and ":" in row[tern.end() :]:
            return {
                "expression": tern.group(1).strip()[:4096],
                "sourceSlice": snippet.strip()[:8192],
                "provider": "source-line-guard",
                "astNode": "conditional_expression",
                "enclosingFunction": enclosing_fn,
            }
    return {
        "expression": lines[line - 1].strip()[:4096] or None,
        "sourceSlice": snippet.strip()[:8192],
        "provider": "source-line-guard",
        "astNode": "statement",
        "enclosingFunction": enclosing_fn,
    }


def extract_guard_at_line(path: Path, line: int) -> dict[str, Any] | None:
    """Extract the smallest guard expression covering ``line`` with explicit provider provenance.

    Prefers Tree-sitter when installed, then falls back transparently to Clang
    AST JSON (for C/C++), Python stdlib ``ast`` (for Python), and balanced
    source-line guard extraction so coverage barriers are never silently blank.
    """
    lang = language_for_path(path)
    try:
        source_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lines = source_text.splitlines()
    if not (1 <= line <= len(lines)):
        return None

    # 1. Tree-sitter primary path
    if lang is not None:
        try:
            parsed = parse_path(path, language=lang)
            target = max(0, line - 1)
            matches = [
                node
                for node in walk(parsed.root)
                if node.type in _TS_GUARD_TYPES
                and int(node.start_point[0]) <= target <= int(node.end_point[0])
            ]
            if matches:
                guard = min(matches, key=lambda n: int(n.end_byte) - int(n.start_byte))
                cond = (
                    guard.child_by_field_name("condition")
                    or guard.child_by_field_name("value")
                    or guard.child_by_field_name("predicate")
                )
                enclosing_fn = None
                for anc in ancestors(guard):
                    if anc.type in {"function_definition", "method_definition", "function_item", "function_declaration"}:
                        name_node = anc.child_by_field_name("declarator") or anc.child_by_field_name("name")
                        if name_node is not None:
                            enclosing_fn = parsed.text(name_node).split("(")[0].strip()
                            break
                return {
                    "expression": parsed.text(cond or guard).strip()[:4096],
                    "sourceSlice": parsed.text(guard).strip()[:8192],
                    "provider": parsed.provider,
                    "astNode": guard.type,
                    "enclosingFunction": enclosing_fn,
                }
        except (OSError, AstUnavailable):
            pass

    # 2. Clang AST JSON fallback for C/C++
    if lang in {"c", "cpp"}:
        clang_res = _extract_guard_from_clang(path, line, lines)
        if clang_res is not None:
            return clang_res

    # 3. Python stdlib AST fallback
    if lang == "python":
        py_res = _extract_guard_from_python(path, line, source_text)
        if py_res is not None:
            return py_res

    # 4. Degraded source-line guard fallback (explicitly tagged)
    return _extract_guard_from_source_lines(line, lines)
