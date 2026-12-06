"""Stateless compiler-context and Clang AST function signature discovery.

Migrated and slimmed from ``scripts/compile_context.py`` with zero imports from
legacy ``scripts/``.
"""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any


def load_compile_database(database_path: Path) -> list[dict[str, Any]]:
    """Load entries from a ``compile_commands.json`` database."""
    raw = json.loads(database_path.read_text(encoding="utf-8"))
    return [entry for entry in raw if isinstance(entry, dict)] if isinstance(raw, list) else []


def find_compile_entry(database_path: Path, source_file: Path) -> dict[str, Any] | None:
    """Locate the compile_commands entry matching ``source_file``."""
    target = source_file.expanduser().resolve()
    for entry in load_compile_database(database_path):
        directory = Path(str(entry.get("directory") or database_path.parent))
        candidate = Path(str(entry.get("file") or ""))
        if not candidate.is_absolute():
            candidate = directory / candidate
        if candidate.expanduser().resolve() == target:
            return entry
    return None


def extract_semantic_flags(entry: dict[str, Any], source_file: Path | None = None) -> list[str]:
    """Extract include, macro, and language standard flags from a compile entry."""
    directory = Path(str(entry.get("directory") or "."))
    args = entry.get("arguments")
    if not isinstance(args, list):
        args = shlex.split(str(entry.get("command") or ""))
    flags: list[str] = []
    idx = 1  # skip compiler executable
    while idx < len(args):
        tok = str(args[idx])
        if tok in {"-I", "-isystem", "-iquote", "-include"} and idx + 1 < len(args):
            inc = Path(str(args[idx + 1]))
            resolved = str((directory / inc).resolve()) if not inc.is_absolute() else str(inc)
            flags.extend([tok, resolved])
            idx += 2
            continue
        if tok.startswith(("-I", "-D", "-U", "-std=")):
            if tok.startswith("-I") and len(tok) > 2:
                inc = Path(tok[2:])
                resolved = str((directory / inc).resolve()) if not inc.is_absolute() else str(inc)
                flags.append("-I" + resolved)
            else:
                flags.append(tok)
        idx += 1
    if source_file is not None and source_file.suffix.lower() in {".cc", ".cpp", ".cxx"}:
        if not any(f.startswith("-std=") for f in flags):
            flags.append("-std=c++17")
    return flags


def discover_c_functions(
    source_root: Path,
    source_file: Path,
    *,
    compile_commands: Path | None = None,
) -> list[dict[str, Any]]:
    """Use Clang AST JSON dump to enumerate top-level function definitions and parameters."""
    clang = shutil.which("clang")
    if not clang:
        return []
    resolved = source_file.expanduser().resolve()
    flags: list[str] = [f"-I{source_root.resolve()}"]
    if compile_commands and compile_commands.is_file():
        entry = find_compile_entry(compile_commands, resolved)
        if entry is not None:
            flags.extend(extract_semantic_flags(entry, resolved))
    cmd = [clang, "-Xclang", "-ast-dump=json", "-fsyntax-only", *flags, str(resolved)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        ast_root = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    found: list[dict[str, Any]] = []
    target_str = str(resolved)
    for node in ast_root.get("inner", []):
        if not isinstance(node, dict) or node.get("kind") != "FunctionDecl":
            continue
        loc = node.get("loc") or {}
        if loc.get("file") and Path(str(loc["file"])).resolve() != resolved:
            continue
        # Only functions with a CompoundStmt body
        inner = node.get("inner") or []
        if not any(isinstance(c, dict) and c.get("kind") == "CompoundStmt" for c in inner):
            continue
        params = [
            {
                "name": str(c.get("name") or f"arg{i}"),
                "type": str((c.get("type") or {}).get("qualType") or "int"),
            }
            for i, c in enumerate(inner)
            if isinstance(c, dict) and c.get("kind") == "ParmVarDecl"
        ]
        found.append(
            {
                "name": str(node.get("name") or ""),
                "file": target_str,
                "line": int(loc.get("line") or 1),
                "parameters": params,
            }
        )
    return found
