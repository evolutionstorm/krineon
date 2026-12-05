#!/usr/bin/env python3
"""Reuse exact compile-database context for AST analysis and harness builds."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterator


_PAIR_FLAGS = {"-I", "-isystem", "-iquote", "-include", "-imacros", "-D", "-U", "-x", "-target", "--sysroot"}
_PREFIX_FLAGS = ("-I", "-D", "-U", "-std=", "--sysroot=", "-isystem", "-iquote")
_DROP_PAIR = {"-o", "-MF", "-MT", "-MQ", "-MJ", "-Xclang"}
_DROP_SINGLE = {"-c", "-MD", "-MMD", "-MP", "-pipe"}


def _absolute_prefixed_flag(value: str, directory: Path) -> str:
    for prefix in ("-isystem", "-iquote", "-include", "-imacros", "-I"):
        if value.startswith(prefix) and len(value) > len(prefix):
            operand = value[len(prefix) :]
            path = Path(operand)
            if not path.is_absolute():
                operand = str((directory / path).resolve())
            return prefix + operand
    if value.startswith("--sysroot="):
        operand = Path(value.split("=", 1)[1])
        if not operand.is_absolute():
            operand = (directory / operand).resolve()
        return "--sysroot=" + str(operand)
    return value


def _arguments(entry: dict[str, Any]) -> list[str]:
    raw = entry.get("arguments")
    if isinstance(raw, list):
        return [str(value) for value in raw]
    return shlex.split(str(entry.get("command") or ""))


def compile_database_path(
    source_root: Path,
    *,
    explicit: Path | None = None,
    frozen_manifest: Path | None = None,
) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(explicit)
    if frozen_manifest and frozen_manifest.is_file():
        manifest = json.loads(frozen_manifest.read_text(encoding="utf-8"))
        record = manifest.get("compileCommands")
        if isinstance(record, dict) and record.get("path"):
            raw = Path(str(record["path"]))
            candidates.append(raw if raw.is_absolute() else frozen_manifest.parent / raw)
    candidates.extend((source_root / "compile_commands.json", source_root / "build" / "compile_commands.json"))
    for candidate in candidates:
        path = candidate.expanduser().resolve()
        if path.is_file() and not path.is_symlink():
            return path
    return None


def compile_entry(database: Path, source: Path) -> dict[str, Any] | None:
    entries = json.loads(database.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        return None
    target = source.resolve()
    basename: dict[str, Any] | None = None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        directory = Path(str(entry.get("directory") or database.parent)).resolve()
        raw = Path(str(entry.get("file") or ""))
        candidate = (directory / raw).resolve() if not raw.is_absolute() else raw.resolve()
        if candidate == target:
            return entry
        if candidate.name == target.name and basename is None:
            basename = entry
    return basename


def semantic_flags(entry: dict[str, Any], source: Path) -> list[str]:
    """Keep preprocessor/language flags; discard outputs, inputs, and instrumentation."""
    args = _arguments(entry)
    directory = Path(str(entry.get("directory") or source.parent)).resolve()
    result: list[str] = []
    index = 1 if args else 0
    while index < len(args):
        value = args[index]
        if value in _DROP_PAIR and index + 1 < len(args):
            index += 2
            continue
        if value in _DROP_SINGLE or value.startswith(("-o", "-MF", "-MT", "-MQ", "-MJ")):
            index += 1
            continue
        if value in _PAIR_FLAGS and index + 1 < len(args):
            operand = args[index + 1]
            if value in {"-I", "-isystem", "-iquote", "-include", "-imacros", "--sysroot"}:
                operand_path = Path(operand)
                if not operand_path.is_absolute():
                    operand = str((directory / operand_path).resolve())
            result.extend((value, operand))
            index += 2
            continue
        if value.startswith(_PREFIX_FLAGS) or value.startswith(("-fno-", "-fms-", "-m")):
            if not value.startswith(("-fsanitize", "-fprofile", "-fcoverage")):
                result.append(_absolute_prefixed_flag(value, directory))
            index += 1
            continue
        try:
            possible = (directory / value).resolve() if not Path(value).is_absolute() else Path(value).resolve()
        except OSError:
            possible = Path(value)
        if possible == source.resolve() or value == str(entry.get("file") or ""):
            index += 1
            continue
        index += 1
    return result


def clang_ast(source: Path, entry: dict[str, Any], *, timeout: int = 60) -> dict[str, Any] | None:
    args = _arguments(entry)
    preferred = "clang++" if source.suffix.lower() in {".cc", ".cpp", ".cxx", ".mm"} else "clang"
    compiler = shutil.which(preferred)
    if compiler is None:
        return None
    command = [
        compiler,
        *semantic_flags(entry, source),
        "-Xclang",
        "-ast-dump=json",
        "-fsyntax-only",
        str(source),
    ]
    completed = subprocess.run(
        command,
        cwd=str(Path(str(entry.get("directory") or source.parent)).resolve()),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if completed.returncode != 0 or not completed.stdout.lstrip().startswith("{"):
        return None
    value = json.loads(completed.stdout)
    return value if isinstance(value, dict) else None


def _walk(node: dict[str, Any], parents: tuple[str, ...] = ()) -> Iterator[tuple[dict[str, Any], tuple[str, ...]]]:
    yield node, parents
    name = str(node.get("name") or "")
    kind = str(node.get("kind") or "")
    next_parents = parents + ((name,) if name and kind in {"NamespaceDecl", "CXXRecordDecl", "ClassTemplateDecl"} else ())
    for child in node.get("inner", []):
        if isinstance(child, dict):
            yield from _walk(child, next_parents)


def declarations(ast: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    functions: list[dict[str, Any]] = []
    classes: dict[str, dict[str, Any]] = {}
    for node, parents in _walk(ast):
        kind = str(node.get("kind") or "")
        name = str(node.get("name") or "")
        if not name or node.get("isImplicit"):
            continue
        qualified = "::".join((*parents, name)) if parents else name
        params = [
            {
                "name": str(child.get("name") or f"arg{index}"),
                "type": str((child.get("type") or {}).get("qualType") or ""),
            }
            for index, child in enumerate(node.get("inner", []))
            if isinstance(child, dict) and child.get("kind") == "ParmVarDecl"
        ]
        if kind == "FunctionDecl":
            if node.get("storageClass") != "static":
                functions.append({"function": qualified, "parameters": params, "returnType": str((node.get("type") or {}).get("qualType") or "").split("(", 1)[0].strip()})
        elif kind == "CXXMethodDecl" and parents:
            cls = "::".join(parents)
            classes.setdefault(cls, {"class": cls, "methods": []})["methods"].append(
                {"name": name, "parameters": params, "returnType": str((node.get("type") or {}).get("qualType") or "").split("(", 1)[0].strip()}
            )
    return {"functions": functions, "classes": list(classes.values())}


def discover_abi(
    source_root: Path,
    source: Path,
    *,
    function: str = "",
    target_class: str = "",
    compile_commands: Path | None = None,
    frozen_manifest: Path | None = None,
) -> dict[str, Any] | None:
    database = compile_database_path(source_root, explicit=compile_commands, frozen_manifest=frozen_manifest)
    if database is None:
        return None
    entry = compile_entry(database, source)
    if entry is None:
        return None
    ast = clang_ast(source, entry)
    if ast is None:
        return None
    values = declarations(ast)
    headers = [source.relative_to(source_root).as_posix()] if source.suffix.lower() in {".h", ".hh", ".hpp", ".hxx"} else []
    if not headers:
        for suffix in (".h", ".hh", ".hpp", ".hxx"):
            matches = sorted(source_root.rglob(source.stem + suffix))
            if matches:
                headers = [matches[0].relative_to(source_root).as_posix()]
                break
    if target_class:
        for item in values["classes"]:
            if item["class"] == target_class or item["class"].endswith("::" + target_class):
                return {**item, "headers": headers, "compileFlags": semantic_flags(entry, source), "abiProvider": "clang-ast"}
    if function:
        for item in values["functions"]:
            if item["function"] == function or item["function"].endswith("::" + function):
                return {**item, "headers": headers, "compileFlags": semantic_flags(entry, source), "abiProvider": "clang-ast", "cLinkageHeaders": headers if source.suffix.lower() == ".c" else []}
    if values["functions"]:
        item = values["functions"][0]
        return {**item, "headers": headers, "compileFlags": semantic_flags(entry, source), "abiProvider": "clang-ast", "cLinkageHeaders": headers if source.suffix.lower() == ".c" else []}
    return None


def find_frozen_manifest(campaign: Path, source_root: Path) -> Path | None:
    for candidate in sorted(campaign.glob("components/**/frozen-component.json")):
        try:
            value = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if Path(str(value.get("sourceRoot") or "")).resolve() == source_root.resolve():
            return candidate
    return None
