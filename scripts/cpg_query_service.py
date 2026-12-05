#!/usr/bin/env python3
"""Build and query a persistent, provenance-bound code property graph index.

The service accepts generic JSON/JSONL exports (including AISEC CPG exports),
stores a compact graph in SQLite, and exposes stable queries to both humans and
the coordinator SDK.  ``serve`` keeps the database warm and accepts one JSON
request per line on stdin.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Iterable

try:
    from aisec_cpg_adapter import edge_family, graph_records, labels, load_export, properties
except ModuleNotFoundError:
    from scripts.aisec_cpg_adapter import edge_family, graph_records, labels, load_export, properties


SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(
  id TEXT PRIMARY KEY, labels TEXT NOT NULL, symbol TEXT, code TEXT,
  file TEXT, line INTEGER, properties TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS edges(
  id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, target TEXT NOT NULL,
  family TEXT NOT NULL, label TEXT NOT NULL, properties TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS edges_source ON edges(source, family);
CREATE INDEX IF NOT EXISTS edges_target ON edges(target, family);
CREATE INDEX IF NOT EXISTS nodes_symbol ON nodes(symbol);
"""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def endpoint(record: dict[str, Any], names: Iterable[str]) -> str | None:
    for name in names:
        value = record.get(name)
        if isinstance(value, dict):
            value = value.get("@id", value.get("id"))
        if value is not None:
            return str(value)
    return None


def node_id(record: dict[str, Any], index: int) -> str:
    value = record.get("@id", record.get("id"))
    if value is not None:
        return str(value)
    stable = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return f"anonymous-{index}-{hashlib.sha256(stable.encode()).hexdigest()[:16]}"


def first(props: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = props.get(name)
        if value not in (None, ""):
            return value
    return None


def build_index(input_path: Path, database: Path, *, provider: str = "generic-cpg", replace: bool = True) -> dict[str, Any]:
    input_path = input_path.resolve()
    database.parent.mkdir(parents=True, exist_ok=True)
    raw = load_export(input_path)
    nodes, edges = graph_records(raw)
    if replace and database.exists():
        database.unlink()
    with sqlite3.connect(database) as connection:
        connection.executescript(SCHEMA)
        for index, record in enumerate(nodes):
            props = properties(record)
            current_labels = labels(record)
            symbol = first(props, "fullName", "name", "qualifiedName", "symbol")
            code = first(props, "code", "text", "value", "signature")
            file_name = first(props, "file", "fileName", "path", "sourceFile")
            line_value = first(props, "line", "lineNumber", "startLine")
            try:
                line = int(line_value) if line_value is not None else None
            except (TypeError, ValueError):
                line = None
            connection.execute(
                "INSERT OR REPLACE INTO nodes VALUES(?,?,?,?,?,?,?)",
                (node_id(record, index), json.dumps(current_labels), symbol, code,
                 file_name, line, json.dumps(props, sort_keys=True)),
            )
        inserted_edges = 0
        for record in edges:
            source = endpoint(record, ("@out", "source", "start", "from"))
            target = endpoint(record, ("@in", "target", "end", "to"))
            if source is None or target is None:
                continue
            current_labels = labels(record)
            label = current_labels[0] if current_labels else "OTHER"
            connection.execute(
                "INSERT INTO edges(source,target,family,label,properties) VALUES(?,?,?,?,?)",
                (source, target, edge_family(current_labels), label,
                 json.dumps(properties(record), sort_keys=True)),
            )
            inserted_edges += 1
        metadata = {
            "provider": provider,
            "input": str(input_path),
            "inputSha256": sha256_file(input_path),
            "nodeCount": len(nodes),
            "edgeCount": inserted_edges,
        }
        connection.executemany(
            "INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)",
            [(key, json.dumps(value)) for key, value in metadata.items()],
        )
        connection.commit()
    return {**metadata, "database": str(database.resolve())}


def rows(connection: sqlite3.Connection, statement: str, values: tuple[Any, ...]) -> list[dict[str, Any]]:
    connection.row_factory = sqlite3.Row
    return [dict(row) for row in connection.execute(statement, values)]


def matching_nodes(connection: sqlite3.Connection, target: str) -> list[dict[str, Any]]:
    like = f"%{target}%"
    result = rows(
        connection,
        "SELECT * FROM nodes WHERE id=? OR symbol=? OR symbol LIKE ? OR code LIKE ? ORDER BY id LIMIT 200",
        (target, target, like, like),
    )
    for item in result:
        item["labels"] = json.loads(item["labels"])
        item["properties"] = json.loads(item["properties"])
    return result


def nodes_by_ids(connection: sqlite3.Connection, identifiers: list[str]) -> list[dict[str, Any]]:
    unique_ids = list(dict.fromkeys(str(identifier) for identifier in identifiers if identifier))
    if not unique_ids:
        return []
    placeholders = ",".join("?" for _ in unique_ids)
    result = rows(
        connection,
        f"SELECT * FROM nodes WHERE id IN ({placeholders}) ORDER BY id",
        tuple(unique_ids),
    )
    for item in result:
        item["labels"] = json.loads(item["labels"])
        item["properties"] = json.loads(item["properties"])
    return result


def adjacent(connection: sqlite3.Connection, identifiers: list[str], *, incoming: bool,
             families: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    if not identifiers:
        return []
    endpoint_name = "target" if incoming else "source"
    placeholders = ",".join("?" for _ in identifiers)
    values: list[Any] = list(identifiers)
    clause = ""
    if families:
        clause = " AND family IN (" + ",".join("?" for _ in families) + ")"
        values.extend(families)
    return rows(connection, f"SELECT * FROM edges WHERE {endpoint_name} IN ({placeholders}){clause}", tuple(values))


def graph_query(database: Path, kind: str, target: str, depth: int = 6) -> dict[str, Any]:
    with sqlite3.connect(database) as connection:
        seeds = matching_nodes(connection, target)
        seed_ids = [item["id"] for item in seeds]
        if kind in {"callers", "callees"}:
            edges = adjacent(connection, seed_ids, incoming=kind == "callers", families=("call",))
            peer_ids = [edge["source" if kind == "callers" else "target"] for edge in edges]
            peers = nodes_by_ids(connection, peer_ids)
            return {"kind": kind, "target": target, "seeds": seeds, "edges": edges, "nodes": peers}
        if kind in {"aliases", "guards"}:
            families = ("dfg", "ast") if kind == "aliases" else ("cdg", "cfg")
            edges = adjacent(connection, seed_ids, incoming=True, families=families)
            candidates = [edge["source"] for edge in edges]
            nodes = nodes_by_ids(connection, candidates)
            if kind == "guards":
                nodes = [item for item in nodes if re.search(r"\b(if|switch|case|while|for)\b", str(item.get("code") or ""), re.I)
                         or any("CONTROL" in label.upper() for label in item.get("labels", []))]
            return {"kind": kind, "target": target, "seeds": seeds, "edges": edges, "nodes": nodes}
        if kind == "slice":
            has_semantic_edges = bool(
                rows(connection, "SELECT 1 FROM edges WHERE family IN ('dfg', 'cdg', 'call') LIMIT 1", ())
            )
            slice_families = ("dfg", "cdg", "call") if has_semantic_edges else ("dfg", "call", "cdg", "ast", "cfg")
            queue = deque((identifier, [identifier], 0) for identifier in seed_ids)
            visited = set(seed_ids)
            paths: list[list[str]] = []
            all_edges: list[dict[str, Any]] = []
            while queue:
                identifier, path, level = queue.popleft()
                if level >= depth:
                    paths.append(path)
                    continue
                incoming = adjacent(connection, [identifier], incoming=True, families=slice_families)
                all_edges.extend(incoming)
                if not incoming:
                    paths.append(path)
                for edge in incoming:
                    predecessor = edge["source"]
                    if predecessor not in visited:
                        visited.add(predecessor)
                        queue.append((predecessor, [predecessor, *path], level + 1))
            nodes = nodes_by_ids(connection, sorted(visited))
            guards = [item for item in nodes if re.search(r"\b(if|switch|case)\b", str(item.get("code") or ""), re.I)
                      or any("CONTROL" in label.upper() for label in item.get("labels", []))]
            return {"kind": kind, "target": target, "depth": depth, "seeds": seeds,
                    "paths": paths, "nodes": nodes, "edges": all_edges, "dominatingGuards": guards}
        if kind in {"paired-consumers", "integer-narrowing"}:
            all_nodes = rows(connection, "SELECT * FROM nodes", ())
            decoded = []
            for item in all_nodes:
                item["labels"] = json.loads(item["labels"])
                item["properties"] = json.loads(item["properties"])
                decoded.append(item)
            if kind == "paired-consumers":
                matches = [item for item in decoded if target.lower() in json.dumps(item, sort_keys=True).lower()]
                return {"kind": kind, "target": target, "consumers": matches,
                        "distinctGuardSets": sorted({str(item["properties"].get("guards", "")) for item in matches})}
            narrowing_pattern = re.compile(
                r"(?:u?int)(8|16|32)_t|\b(?:u|i)(8|16|32)\b|\(\s*(?:unsigned\s+)?(?:short|int|char)\s*\)|\btrunc\b",
                re.I,
            )
            narrowing_candidates = [
                item
                for item in decoded
                if narrowing_pattern.search(" ".join((str(item.get("code") or ""), json.dumps(item["properties"]))))
            ]
            if not target or target in {"*", "all"}:
                return {"kind": kind, "target": target, "flows": narrowing_candidates}
            target_ids = set(seed_ids)
            lowered_target = target.lower()
            matched_flows: list[dict[str, Any]] = []
            for candidate in narrowing_candidates:
                blob = " ".join((str(candidate.get("code") or ""), str(candidate.get("symbol") or ""), json.dumps(candidate["properties"]))).lower()
                if lowered_target in blob or candidate["id"] in target_ids:
                    matched_flows.append(candidate)
                    continue
                # Check forward data/call reachability from narrowing cast to target consumer
                frontier = deque([(candidate["id"], 0)])
                seen = {candidate["id"]}
                reaches_target = False
                while frontier:
                    curr_id, hop = frontier.popleft()
                    if curr_id in target_ids:
                        reaches_target = True
                        break
                    if hop >= depth:
                        continue
                    for edge in adjacent(connection, [curr_id], incoming=False, families=("dfg", "call")):
                        nxt = edge["target"]
                        if nxt not in seen:
                            seen.add(nxt)
                            frontier.append((nxt, hop + 1))
                if reaches_target:
                    matched_flows.append(candidate)
            return {"kind": kind, "target": target, "flows": matched_flows}
    raise RuntimeError(f"unsupported query kind: {kind}")


def backward_slice(database: Path, sink_symbol: str, depth: int = 6) -> dict[str, Any]:
    return graph_query(database, "slice", sink_symbol, depth)


def find_paired_consumers(database: Path, struct_or_field: str) -> dict[str, Any]:
    return graph_query(database, "paired-consumers", struct_or_field)


def integer_narrowing_flows(database: Path, target: str = "") -> dict[str, Any]:
    return graph_query(database, "integer-narrowing", target)


def joern_expression(kind: str, target: str, depth: int) -> str:
    """Return a bounded Joern query for a warm ``joern --server`` instance."""
    literal = json.dumps(target)
    seeds = f"(cpg.method.fullNameExact({literal}) ++ cpg.method.nameExact({literal}) ++ cpg.call.nameExact({literal}))"
    expressions = {
        "callers": f"{seeds}.caller.dedup.map(m => Map(\"name\" -> m.fullName, \"file\" -> m.filename, \"line\" -> m.lineNumber)).l",
        "callees": f"{seeds}.callee.dedup.map(m => Map(\"name\" -> m.fullName, \"file\" -> m.filename, \"line\" -> m.lineNumber)).l",
        "guards": f"{seeds}.controlledBy.dedup.map(n => Map(\"code\" -> n.code, \"line\" -> n.lineNumber)).l",
        "aliases": f"{seeds}.reachableBy(cpg.identifier).take(500).map(n => Map(\"code\" -> n.code, \"line\" -> n.lineNumber)).l",
        "slice": f"{seeds}.reachableByFlows(cpg.method.parameter).take({max(1, min(depth * 100, 1000))}).p",
        "paired-consumers": f"cpg.fieldAccess.code({json.dumps('.*' + re.escape(target) + '.*')}).method.dedup.map(m => Map(\"name\" -> m.fullName, \"code\" -> m.code)).l",
        "integer-narrowing": "cpg.cast.code(\".*(?:int16|uint16|int32|uint32|trunc).*\").take(500).map(n => Map(\"code\" -> n.code, \"line\" -> n.lineNumber)).l",
    }
    if kind not in expressions:
        raise RuntimeError(f"unsupported Joern query kind: {kind}")
    return expressions[kind]


def joern_http_query(endpoint: str, kind: str, target: str, depth: int = 6,
                     timeout: int = 60) -> dict[str, Any]:
    url = endpoint.rstrip("/") + "/query-sync"
    expression = joern_expression(kind, target, depth)
    request = urllib.request.Request(
        url,
        data=json.dumps({"query": expression}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=max(1, timeout)) as response:
        payload = json.loads(response.read().decode("utf-8"))
    return {"kind": kind, "target": target, "depth": depth,
            "provider": "joern-server", "endpoint": endpoint,
            "querySha256": hashlib.sha256(expression.encode()).hexdigest(),
            "result": payload}


def serve(database: Path | None, joern_endpoint: str | None = None) -> int:
    for line in sys.stdin:
        try:
            request = json.loads(line)
            if joern_endpoint:
                result = joern_http_query(joern_endpoint, str(request["kind"]), str(request["target"]), int(request.get("depth", 6)))
            elif database:
                result = graph_query(database, str(request["kind"]), str(request["target"]), int(request.get("depth", 6)))
            else:
                raise RuntimeError("serve requires a SQLite database or Joern endpoint")
            print(json.dumps({"ok": True, "result": result}), flush=True)
        except Exception as exc:  # service boundary: return a structured error
            print(json.dumps({"ok": False, "error": str(exc)}), flush=True)
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("--input", required=True, type=Path)
    build.add_argument("--database", required=True, type=Path)
    build.add_argument("--provider", default="generic-cpg")
    query = sub.add_parser("query")
    query.add_argument("--database", type=Path)
    query.add_argument("--joern-endpoint")
    query.add_argument("--kind", required=True, choices=("slice", "callers", "callees", "aliases", "guards", "paired-consumers", "integer-narrowing"))
    query.add_argument("--target", required=True)
    query.add_argument("--depth", type=int, default=6)
    service = sub.add_parser("serve")
    service.add_argument("--database", type=Path)
    service.add_argument("--joern-endpoint")
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "build":
        result = build_index(args.input, args.database, provider=args.provider)
    elif args.command == "query":
        if args.joern_endpoint:
            result = joern_http_query(args.joern_endpoint, args.kind, args.target, args.depth)
        elif args.database:
            result = graph_query(args.database, args.kind, args.target, args.depth)
        else:
            raise SystemExit("query requires --database or --joern-endpoint")
    else:
        return serve(args.database, args.joern_endpoint)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
