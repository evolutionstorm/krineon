#!/usr/bin/env python3
"""Extract workerd/V8 lifetime hypotheses and concrete runtime trace plans.

This is a candidate generator, not a vulnerability classifier. Every emitted
candidate names source locations, the state transition to instrument, and the
runtime event sequence needed to falsify or confirm the hypothesis.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable

try:
    from .source_ast import AstUnavailable, ancestors, descendants, parse_source, walk
except ImportError:  # Direct script execution.
    from source_ast import AstUnavailable, ancestors, descendants, parse_source, walk


SOURCE_SUFFIXES = {".c++", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"}
TRACED_TYPE = re.compile(
    r"\b(?:jsg::(?:V8Ref|JsRef|V8RefTo)|v8::(?:TracedReference|Global|Persistent))"
    r"\s*<[^;>{}]+>\s+(\w+)\s*(?:[;={])"
)
MOVE = re.compile(r"\b(?:kj::mv|std::move)\s*\(\s*(\w+)\s*\)")
BORROW = re.compile(
    r"\b(?:auto|const\s+auto|[\w:<>]+\s*\*|[\w:<>]+\s*&?)\s+(\w+)\s*=\s*"
    r"([^;\n]+?\.(?:get|data|begin|GetBackingStore|Data)\s*\([^;\n]*\))"
)
REENTRY = re.compile(
    r"\b(?:runMicrotasks|PerformMicrotaskCheckpoint|jsg::Lock|lock\.run|"
    r"callback|invoke|call|then|resolve|reject)\b"
)
BUFFER_CHANGE = re.compile(r"\b(?:Detach|Resize|Transfer|Reallocate|Neuter)\s*\(")
CALLBACK = re.compile(r"\b(?:then|catch_|onCancel|onDisconnect|addListener|queueMicrotask)\s*\(")


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def balanced_spans(text: str, declaration: re.Pattern[str]) -> Iterable[tuple[re.Match[str], int, int]]:
    for match in declaration.finditer(text):
        opening = text.find("{", match.end() - 1)
        if opening < 0:
            continue
        depth = 0
        for index in range(opening, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    yield match, opening, index + 1
                    break


def function_spans(text: str) -> Iterable[tuple[str, int, int]]:
    declaration = re.compile(
        r"(?m)^\s*(?:template\s*<[^;{}]+>\s*)?(?:[\w:<>~*&]+\s+)+"
        r"([~\w:]+)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{"
    )
    for match, start, end in balanced_spans(text, declaration):
        yield match.group(1), start, end


def source(path: Path, line: int) -> str:
    return f"{path.as_posix()}:{line}"


def candidate(
    *,
    family: str,
    path: Path,
    line: int,
    symbol: str,
    observation: str,
    instrumentation: list[dict[str, Any]],
    oracle_events: list[str],
    analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    identity = hashlib.sha256(
        json.dumps([family, path.as_posix(), line, symbol], separators=(",", ":")).encode()
    ).hexdigest()[:18]
    value = {
        "id": "WL-" + identity,
        "family": family,
        "status": "source-candidate-runtime-oracle-required",
        "symbol": symbol,
        "source": source(path, line),
        "observation": observation,
        "instrumentation": instrumentation,
        "oracle": {
            "producer": "krineon-workerd-lifetime-trace",
            "requiredEvents": oracle_events,
            "verifier": "scripts/workerd_lifetime_oracle.py",
            "verdictBoundary": "runtime invariant violation, not vulnerability or RCE",
        },
    }
    if analysis:
        value["analysis"] = analysis
    return value


def _analyze_file_lexical(relative: Path, text: str) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    class_decl = re.compile(r"\b(?:class|struct)\s+(\w+)[^{;]*\{")
    for class_match, opening, end in balanced_spans(text, class_decl):
        body = text[opening:end]
        fields = list(TRACED_TYPE.finditer(body))
        if not fields:
            continue
        visitors = [
            span for span in function_spans(body)
            if any(name in span[0] for name in ("visitForGc", "visitForMemoryInfo", "trace"))
        ]
        visitor_text = "\n".join(body[start:finish] for _, start, finish in visitors)
        for field in fields:
            name = field.group(1)
            if re.search(rf"\b{re.escape(name)}\b", visitor_text):
                continue
            absolute = opening + field.start()
            values.append(candidate(
                family="missing-gc-visitation",
                path=relative,
                line=line_number(text, absolute),
                symbol=f"{class_match.group(1)}::{name}",
                observation="a traced V8 handle is not named by any class GC visitor candidate",
                instrumentation=[
                    {"at": source(relative, line_number(text, absolute)), "emit": "register-traced"},
                    {"at": f"{class_match.group(1)}::visitForGc", "emit": "gc-visit"},
                    {"at": "post-GC use", "emit": "handle-use"},
                ],
                oracle_events=["register-traced", "gc-begin", "gc-visit", "gc-end", "handle-use"],
            ))

    for function, start, end in function_spans(text):
        body = text[start:end]
        base_line = line_number(text, start)
        for match in MOVE.finditer(body):
            name = match.group(1)
            remainder = body[match.end():]
            later = re.search(rf"\b{re.escape(name)}\b", remainder)
            if later:
                values.append(candidate(
                    family="traced-handle-move",
                    path=relative,
                    line=base_line + body.count("\n", 0, match.start()),
                    symbol=function,
                    observation=f"moved-from handle {name} is referenced later in the same function",
                    instrumentation=[
                        {"at": source(relative, base_line + body.count("\n", 0, match.start())), "emit": "handle-move"},
                        {"at": source(relative, base_line + body.count("\n", 0, match.end() + later.start())), "emit": "handle-use"},
                    ],
                    oracle_events=["handle-register", "handle-move", "handle-use"],
                ))

        for match in BORROW.finditer(body):
            name = match.group(1)
            remainder = body[match.end():]
            reentry = REENTRY.search(remainder)
            if not reentry:
                continue
            after = remainder[reentry.end():]
            use = re.search(rf"\b{re.escape(name)}\b", after)
            if not use:
                continue
            family = (
                "arraybuffer-detach-resize-ownership"
                if re.search(r"ArrayBuffer|BackingStore|\.Data\s*\(", match.group(2))
                or BUFFER_CHANGE.search(remainder[: reentry.end() + use.end()])
                else "borrowed-pointer-js-reentry"
            )
            borrow_line = base_line + body.count("\n", 0, match.start())
            use_line = base_line + body.count(
                "\n", 0, match.end() + reentry.end() + use.start()
            )
            values.append(candidate(
                family=family,
                path=relative,
                line=borrow_line,
                symbol=function,
                observation=f"borrowed value {name} survives a possible JavaScript reentry before reuse",
                instrumentation=[
                    {"at": source(relative, borrow_line), "emit": "pointer-acquire" if family.startswith("arraybuffer") else "borrow"},
                    {"at": source(relative, base_line + body.count("\n", 0, match.end() + reentry.start())), "emit": "js-reentry"},
                    {"at": source(relative, use_line), "emit": "pointer-use"},
                ],
                oracle_events=(
                    [
                        "buffer-register",
                        "pointer-acquire",
                        "buffer-detach-or-resize or post-acquisition buffer-generation",
                        "pointer-use",
                    ]
                    if family.startswith("arraybuffer")
                    else ["owner-register", "borrow", "js-reentry", "owner-generation", "pointer-use"]
                ),
            ))

        if (function.startswith("~") or "cancel" in function.lower() or "disconnect" in function.lower()) and CALLBACK.search(body):
            values.append(candidate(
                family="cancellation-destructor-ordering",
                path=relative,
                line=base_line,
                symbol=function,
                observation="a cancellation or destructor path schedules or enters a callback",
                instrumentation=[
                    {"at": source(relative, base_line), "emit": "cancel-or-destroy"},
                    {"at": "scheduled callback entry", "emit": "callback-enter"},
                ],
                oracle_events=["object-register", "cancel-or-destroy", "callback-enter"],
            ))

        if "IoContext" in body and CALLBACK.search(body):
            explicit = re.search(
                r"IoContext::current|runInContext|withIoContext|kj::Own\s*<\s*IoContext",
                body,
            )
            if not explicit:
                values.append(candidate(
                    family="iocontext-affinity",
                    path=relative,
                    line=base_line,
                    symbol=function,
                    observation="an asynchronous callback uses IoContext without an explicit affinity transfer candidate",
                    instrumentation=[
                        {"at": source(relative, base_line), "emit": "io-schedule"},
                        {"at": "callback entry", "emit": "callback-enter"},
                    ],
                    oracle_events=[
                        "io-context-register",
                        "io-schedule",
                        "callback-enter with context and explicitTransfer",
                    ],
                ))
    return values


CPP_FUNCTIONS = {"function_definition", "lambda_expression"}
CPP_IDENTIFIERS = {
    "identifier", "field_identifier", "type_identifier", "namespace_identifier",
    "destructor_name", "operator_name",
}


def _owned_descendants(node: Any, *types: str) -> Iterable[Any]:
    """Walk a function body without attributing nested lambda facts to it."""
    wanted = set(types)
    stack = list(reversed(node.children))
    while stack:
        current = stack.pop()
        if current.type in CPP_FUNCTIONS:
            continue
        if current.type in wanted:
            yield current
        stack.extend(reversed(current.children))


def _function_name(parsed: Any, node: Any, index: int) -> str:
    declarator = node.child_by_field_name("declarator")
    target = declarator or node
    while target is not None and target.child_by_field_name("declarator") is not None:
        target = target.child_by_field_name("declarator")
    identifiers = [
        parsed.text(item) for item in walk(target or node)
        if item.type in CPP_IDENTIFIERS
    ]
    if identifiers:
        return identifiers[0]
    if node.type == "lambda_expression":
        owner = next((p for p in ancestors(node) if p.type == "function_definition"), None)
        return f"{_function_name(parsed, owner, index) if owner else '<global>'}::<lambda@{parsed.line(node)}>"
    return f"<function@{index}>"


def _call_target(parsed: Any, call: Any) -> str:
    function = call.child_by_field_name("function")
    text = parsed.text(function or call).strip()
    names = re.findall(r"[A-Za-z_~][A-Za-z0-9_~]*", text)
    return "::".join(names[-2:]) if names else text[:160]


def _function_graph(parsed: Any) -> tuple[list[dict[str, Any]], dict[str, set[str]]]:
    records: list[dict[str, Any]] = []
    by_node: dict[int, str] = {}
    for index, node in enumerate(n for n in walk(parsed.root) if n.type in CPP_FUNCTIONS):
        name = _function_name(parsed, node, index)
        # Give lambdas a stable qualified identity even if the parser exposes a
        # capture identifier as its first named child.
        if node.type == "lambda_expression":
            owner = next((p for p in ancestors(node) if p.type == "function_definition"), None)
            owner_name = by_node.get(id(owner), _function_name(parsed, owner, index) if owner else "<global>")
            name = f"{owner_name}::<lambda@{parsed.line(node)}>"
        by_node[id(node)] = name
        calls = [_call_target(parsed, call) for call in _owned_descendants(node, "call_expression")]
        capture = node.child_by_field_name("captures")
        if capture is None and node.type == "lambda_expression":
            capture = next((c for c in node.children if c.type == "lambda_capture_specifier"), None)
        records.append({
            "name": name, "node": node, "line": parsed.line(node), "calls": calls,
            "captures": parsed.text(capture) if capture is not None else "",
            "body": parsed.text(node),
        })
    names = {record["name"] for record in records}
    short_names = {name.split("::")[-1]: name for name in names}
    graph: dict[str, set[str]] = {name: set() for name in names}
    for record in records:
        for call in record["calls"]:
            final = call.split("::")[-1]
            if call in names:
                graph[record["name"]].add(call)
            elif final in short_names:
                graph[record["name"]].add(short_names[final])
    return records, graph


def _reentry_path(
    start: str, graph: dict[str, set[str]], direct_reentry: set[str], max_depth: int = 6
) -> list[str] | None:
    queue: list[list[str]] = [[start]]
    seen = {start}
    while queue:
        path = queue.pop(0)
        current = path[-1]
        if current in direct_reentry and len(path) > 1:
            return path
        if len(path) > max_depth:
            continue
        for child in sorted(graph.get(current, set())):
            if child not in seen:
                seen.add(child)
                queue.append(path + [child])
    return None


def _ast_field_name(parsed: Any, node: Any) -> str | None:
    fields = list(descendants(node, "field_identifier"))
    return parsed.text(fields[-1]) if fields else None


def _analyze_file_ast(relative: Path, text: str) -> list[dict[str, Any]]:
    parsed = parse_source(text, language="cpp", path=relative)
    values: list[dict[str, Any]] = []
    records, graph = _function_graph(parsed)
    record_by_name = {record["name"]: record for record in records}
    direct_reentry = {
        record["name"] for record in records
        if any(
            marker in call or marker in record["body"]
            for marker in (
                "jsg::Lock", "v8::Function::Call", "PerformMicrotaskCheckpoint",
                "runMicrotasks", "lock.run",
            )
            for call in record["calls"] + [""]
        )
    }

    for owner in (node for node in walk(parsed.root) if node.type in {"class_specifier", "struct_specifier"}):
        owner_name = next(
            (parsed.text(node) for node in descendants(owner, "type_identifier")),
            "<anonymous>",
        )
        fields: list[tuple[str, Any]] = []
        for declaration in descendants(owner, "field_declaration"):
            declaration_text = parsed.text(declaration)
            if not re.search(r"jsg::(?:V8Ref|JsRef|V8RefTo)|v8::(?:TracedReference|Global|Persistent)", declaration_text):
                continue
            name = _ast_field_name(parsed, declaration)
            if name:
                fields.append((name, declaration))
        visitors = [
            record for record in records
            if record["node"].start_byte >= owner.start_byte
            and record["node"].end_byte <= owner.end_byte
            and any(term in record["name"] for term in ("visitForGc", "visitForMemoryInfo", "trace"))
        ]
        visitor_text = "\n".join(record["body"] for record in visitors)
        for name, declaration in fields:
            if re.search(rf"\b{re.escape(name)}\b", visitor_text):
                continue
            values.append(candidate(
                family="missing-gc-visitation", path=relative,
                line=parsed.line(declaration), symbol=f"{owner_name}::{name}",
                observation="a traced V8 handle is not referenced by a syntax-resolved class GC visitor",
                instrumentation=[
                    {"at": source(relative, parsed.line(declaration)), "emit": "register-traced"},
                    {"at": f"{owner_name}::visitForGc", "emit": "gc-visit"},
                    {"at": "post-GC use", "emit": "handle-use"},
                ],
                oracle_events=["register-traced", "gc-begin", "gc-visit", "gc-end", "handle-use"],
                analysis={"provider": parsed.provider, "owner": owner_name, "visitorMethods": [r["name"] for r in visitors]},
            ))

    for record in records:
        node = record["node"]
        body = record["body"]
        function = record["name"]
        base_line = record["line"]

        # AST call nodes distinguish actual move calls from comments and strings.
        for call in _owned_descendants(node, "call_expression"):
            call_text = parsed.text(call)
            if not ("kj::mv" in call_text or "std::move" in call_text):
                continue
            if any(
                parent.type == "lambda_capture_specifier"
                for parent in ancestors(call)
                if parent is not node
            ):
                continue
            args = call.child_by_field_name("arguments")
            identifiers = list(descendants(args or call, "identifier"))
            if not identifiers:
                continue
            moved = parsed.text(identifiers[0])
            later_uses = [
                item for item in _owned_descendants(node, "identifier")
                if item.start_byte > call.end_byte and parsed.text(item) == moved
            ]
            if later_uses:
                values.append(candidate(
                    family="traced-handle-move", path=relative, line=parsed.line(call),
                    symbol=function,
                    observation=f"moved-from handle {moved} is referenced later in the same AST function",
                    instrumentation=[
                        {"at": source(relative, parsed.line(call)), "emit": "handle-move"},
                        {"at": source(relative, parsed.line(later_uses[0])), "emit": "handle-use"},
                    ], oracle_events=["handle-register", "handle-move", "handle-use"],
                    analysis={"provider": parsed.provider},
                ))

        declarations = [
            declaration for declaration in _owned_descendants(
                node, "declaration", "init_declarator", "lexical_declaration"
            )
            if re.search(r"\.(?:get|data|begin|GetBackingStore|Data)\s*\(", parsed.text(declaration))
        ]
        for declaration in declarations:
            identifiers = list(descendants(declaration, "identifier"))
            if not identifiers:
                continue
            borrowed = parsed.text(identifiers[0])
            path = _reentry_path(function, graph, direct_reentry)
            direct_call = next(
                (call for call in _owned_descendants(node, "call_expression")
                 if call.start_byte > declaration.end_byte and REENTRY.search(parsed.text(call))),
                None,
            )
            if path is None and direct_call is None:
                continue
            boundary = direct_call.end_byte if direct_call is not None else declaration.end_byte
            uses = [
                use for use in _owned_descendants(node, "identifier")
                if use.start_byte > boundary and parsed.text(use) == borrowed
            ]
            if not uses:
                continue
            is_buffer = bool(re.search(r"ArrayBuffer|BackingStore|\.Data\s*\(", parsed.text(declaration)))
            family = "arraybuffer-detach-resize-ownership" if is_buffer else "borrowed-pointer-js-reentry"
            values.append(candidate(
                family=family, path=relative, line=parsed.line(declaration), symbol=function,
                observation=f"borrowed value {borrowed} remains live across {' -> '.join(path) if path else 'a direct JavaScript reentry'}",
                instrumentation=[
                    {"at": source(relative, parsed.line(declaration)), "emit": "pointer-acquire" if is_buffer else "borrow"},
                    {"at": " -> ".join(path) if path else source(relative, parsed.line(direct_call)), "emit": "js-reentry"},
                    {"at": source(relative, parsed.line(uses[0])), "emit": "pointer-use"},
                ],
                oracle_events=(
                    ["buffer-register", "pointer-acquire", "buffer-detach-or-resize or post-acquisition buffer-generation", "pointer-use"]
                    if is_buffer else ["owner-register", "borrow", "js-reentry", "owner-generation", "pointer-use"]
                ),
                analysis={"provider": parsed.provider, "callPath": path or [function, "<direct-reentry>"], "maxTraversalDepth": 6},
            ))

        then_calls = [
            call for call in _owned_descendants(node, "call_expression")
            if re.search(r"(?:\.|->)then\s*\(", parsed.text(call))
        ]
        for call in then_calls:
            lambdas = list(descendants(call, "lambda_expression"))
            for continuation in lambdas:
                capture = next(
                    (child for child in continuation.children if child.type == "lambda_capture_specifier"),
                    None,
                )
                capture_text = parsed.text(capture) if capture is not None else ""
                if "this" in capture_text or "&" in capture_text:
                    values.append(candidate(
                        family="async-continuation-capture", path=relative,
                        line=parsed.line(continuation), symbol=function,
                        observation=f"kj::Promise continuation captures {capture_text or '<implicit>'} across suspension",
                        instrumentation=[
                            {"at": source(relative, parsed.line(call)), "emit": "promise-suspend"},
                            {"at": source(relative, parsed.line(continuation)), "emit": "continuation-enter"},
                        ],
                        oracle_events=["owner-register", "promise-suspend", "owner-release-or-generation", "continuation-enter"],
                        analysis={"provider": parsed.provider, "capture": capture_text, "continuation": _function_name(parsed, continuation, 0)},
                    ))
                enclosing_text = parsed.text(node)[: max(0, call.start_byte - node.start_byte)]
                ownership = re.findall(r"(?:kj::Own|jsg::Ref)\s*<[^>]+>\s+(\w+)", enclosing_text)
                transferred = [name for name in ownership if re.search(rf"\b{re.escape(name)}\b", parsed.text(continuation))]
                if transferred:
                    values.append(candidate(
                        family="async-ownership-transfer", path=relative,
                        line=parsed.line(continuation), symbol=function,
                        observation=f"owned values {', '.join(transferred)} cross a kj::Promise suspension boundary",
                        instrumentation=[
                            {"at": source(relative, parsed.line(call)), "emit": "ownership-suspend"},
                            {"at": source(relative, parsed.line(continuation)), "emit": "ownership-resume"},
                        ], oracle_events=["owner-register", "ownership-suspend", "owner-generation", "ownership-resume"],
                        analysis={"provider": parsed.provider, "ownedValues": transferred, "capture": capture_text},
                    ))

        if (function.startswith("~") or "cancel" in function.lower() or "disconnect" in function.lower()) and any(
            CALLBACK.search(parsed.text(call)) for call in _owned_descendants(node, "call_expression")
        ):
            values.append(candidate(
                family="cancellation-destructor-ordering", path=relative, line=base_line,
                symbol=function, observation="a cancellation or destructor AST path schedules or enters a callback",
                instrumentation=[{"at": source(relative, base_line), "emit": "cancel-or-destroy"}, {"at": "scheduled callback entry", "emit": "callback-enter"}],
                oracle_events=["object-register", "cancel-or-destroy", "callback-enter"],
                analysis={"provider": parsed.provider},
            ))
        if "IoContext" in body and any(
            CALLBACK.search(parsed.text(call)) for call in _owned_descendants(node, "call_expression")
        ) and not re.search(r"IoContext::current|runInContext|withIoContext|kj::Own\s*<\s*IoContext", body):
            values.append(candidate(
                family="iocontext-affinity", path=relative, line=base_line,
                symbol=function, observation="an asynchronous AST callback uses IoContext without an explicit affinity transfer candidate",
                instrumentation=[{"at": source(relative, base_line), "emit": "io-schedule"}, {"at": "callback entry", "emit": "callback-enter"}],
                oracle_events=["io-context-register", "io-schedule", "callback-enter with context and explicitTransfer"],
                analysis={"provider": parsed.provider},
            ))
    return values


def analyze_file(relative: Path, text: str) -> list[dict[str, Any]]:
    try:
        values = _analyze_file_ast(relative, text)
    except AstUnavailable:
        values = _analyze_file_lexical(relative, text)
    return list({value["id"]: value for value in values}.values())


def run(args: argparse.Namespace) -> int:
    checkout = Path(args.checkout).expanduser().resolve()
    output = Path(args.output).expanduser().resolve()
    if not checkout.is_dir():
        raise RuntimeError("workerd checkout is absent")
    candidates: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    for path in sorted(checkout.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if any(part in {"node_modules", ".git", "bazel-out", "out"} for part in path.parts):
            continue
        relative = path.relative_to(checkout)
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            parse_source(text, language="cpp", path=relative)
            frontend = "tree-sitter-cpp"
        except AstUnavailable:
            frontend = "lexical-fallback"
        found = analyze_file(relative, text)
        candidates.extend(found)
        files.append({
            "path": relative.as_posix(), "sha256": sha256_file(path),
            "candidates": len(found), "frontend": frontend,
        })
    record = {
        "schemaVersion": 1,
        "producer": "krineon-workerd-lifetime-analysis",
        "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "checkout": str(checkout),
        "files": files,
        "candidates": candidates,
        "families": sorted({value["family"] for value in candidates}),
        "vulnerabilityVerdictsProduced": False,
        "limitations": [
            "source candidates require the emitted runtime trace plan",
            "the AST call graph is bounded to six in-checkout callees and unresolved virtual dispatch remains unknown",
            "absence of a named visitor or affinity helper is not itself a defect",
            "runtime invariant violations still require independent replay and impact analysis",
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"analysis": str(output), "files": len(files), "candidates": len(candidates)}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
