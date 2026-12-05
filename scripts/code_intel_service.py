#!/usr/bin/env python3
"""Warm LSP and Joern/CPG query service for large source campaigns."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, BinaryIO

try:
    from cpg_query_service import graph_query, joern_http_query
except ModuleNotFoundError:
    from scripts.cpg_query_service import graph_query, joern_http_query


class LSPError(RuntimeError):
    pass


class LSPClient:
    def __init__(self, command: list[str], root: Path):
        self.root = root.resolve()
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.next_id = 1
        self.request(
            "initialize",
            {
                "processId": os.getpid(),
                "rootUri": self.root.as_uri(),
                "capabilities": {"textDocument": {"definition": {"linkSupport": True}}},
                "workspaceFolders": [{"uri": self.root.as_uri(), "name": self.root.name}],
            },
        )
        self.notify("initialized", {})

    @property
    def stdin(self) -> BinaryIO:
        if self.process.stdin is None:
            raise LSPError("language server stdin is unavailable")
        return self.process.stdin

    @property
    def stdout(self) -> BinaryIO:
        if self.process.stdout is None:
            raise LSPError("language server stdout is unavailable")
        return self.process.stdout

    def _write(self, value: dict[str, Any]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        self.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        self.stdin.flush()

    def _read(self) -> dict[str, Any]:
        length = None
        while True:
            line = self.stdout.readline()
            if not line:
                raise LSPError("language server closed unexpectedly")
            if line in {b"\r\n", b"\n"}:
                break
            name, _, raw = line.decode("ascii", "replace").partition(":")
            if name.lower() == "content-length":
                length = int(raw.strip())
        if length is None or not 0 <= length <= 32 * 1024 * 1024:
            raise LSPError("invalid LSP Content-Length")
        value = json.loads(self.stdout.read(length))
        if not isinstance(value, dict):
            raise LSPError("language server returned a non-object")
        return value

    def request(self, method: str, params: dict[str, Any]) -> Any:
        identifier = self.next_id
        self.next_id += 1
        self._write({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
        while True:
            value = self._read()
            if value.get("id") != identifier:
                continue
            if value.get("error"):
                raise LSPError(str(value["error"]))
            return value.get("result")

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params})

    def definition(self, path: Path, line: int, column: int) -> Any:
        source = path.resolve()
        source.relative_to(self.root)
        text = source.read_text(encoding="utf-8", errors="replace")
        self.notify(
            "textDocument/didOpen",
            {
                "textDocument": {
                    "uri": source.as_uri(),
                    "languageId": language_id(source),
                    "version": 1,
                    "text": text,
                }
            },
        )
        return self.request(
            "textDocument/definition",
            {"textDocument": {"uri": source.as_uri()}, "position": {"line": line, "character": column}},
        )

    def close(self) -> None:
        try:
            self.request("shutdown", {})
            self.notify("exit", {})
        except (LSPError, BrokenPipeError):
            pass
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()


def language_id(path: Path) -> str:
    return {
        ".c": "c",
        ".h": "c",
        ".cc": "cpp",
        ".cpp": "cpp",
        ".hpp": "cpp",
        ".go": "go",
        ".rs": "rust",
        ".py": "python",
    }.get(path.suffix.lower(), "plaintext")


def server_command(path: Path, compile_commands: Path | None) -> list[str]:
    suffix = path.suffix.lower()
    if suffix in {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp"}:
        binary = shutil.which("clangd")
        command = [binary, "--background-index"] if binary else []
        if command and compile_commands:
            command.append(f"--compile-commands-dir={compile_commands.parent.resolve()}")
        return command
    if suffix == ".go" and shutil.which("gopls"):
        return [str(shutil.which("gopls"))]
    if suffix == ".rs" and shutil.which("rust-analyzer"):
        return [str(shutil.which("rust-analyzer"))]
    if suffix == ".py" and shutil.which("pyright-langserver"):
        return [str(shutil.which("pyright-langserver")), "--stdio"]
    return []


class WarmCodeIntel:
    def __init__(self, root: Path, *, database: Path | None, joern_endpoint: str | None, compile_commands: Path | None):
        self.root = root.resolve()
        self.database = database.resolve() if database else None
        self.joern_endpoint = joern_endpoint
        self.compile_commands = compile_commands.resolve() if compile_commands else None
        self.lsp: dict[tuple[str, ...], LSPClient] = {}

    def query(self, request: dict[str, Any]) -> dict[str, Any]:
        kind = str(request.get("kind") or "")
        if kind == "definition":
            path = (self.root / str(request.get("file") or "")).resolve()
            path.relative_to(self.root)
            command = server_command(path, self.compile_commands)
            if not command:
                raise LSPError(f"no language server is installed for {path.suffix}")
            key = tuple(command)
            client = self.lsp.get(key)
            if client is None:
                client = self.lsp[key] = LSPClient(command, self.root)
            return {
                "kind": kind,
                "file": path.relative_to(self.root).as_posix(),
                "result": client.definition(path, int(request.get("line", 0)), int(request.get("column", 0))),
                "server": command[0],
            }
        target = str(request.get("target") or "")
        depth = int(request.get("depth", 6))
        if self.joern_endpoint:
            return joern_http_query(self.joern_endpoint, kind, target, depth)
        if self.database:
            return graph_query(self.database, kind, target, depth)
        raise LSPError("graph query requires --database or --joern-endpoint")

    def close(self) -> None:
        for client in self.lsp.values():
            client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--joern-endpoint")
    parser.add_argument("--compile-commands", type=Path)
    args = parser.parse_args(argv)
    service = WarmCodeIntel(
        args.root,
        database=args.database,
        joern_endpoint=args.joern_endpoint,
        compile_commands=args.compile_commands,
    )
    try:
        for line in sys.stdin:
            try:
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise LSPError("request must be an object")
                response = {"ok": True, "result": service.query(request)}
            except Exception as exc:
                response = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            print(json.dumps(response, separators=(",", ":")), flush=True)
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
