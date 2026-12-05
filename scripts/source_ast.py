#!/usr/bin/env python3
"""Small, dependency-isolated Tree-sitter facade for Krineon extractors.

The analysis scripts deliberately import Tree-sitter through this module so a
missing grammar is visible as a degraded capability instead of silently
falling back to a hand-written lexer while claiming AST provenance.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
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
