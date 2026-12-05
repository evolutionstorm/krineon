#!/usr/bin/env python3
"""Ergonomic, transactional façade over Krineon's evidence and execution gates."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

try:
    from cpg_query_service import build_index, graph_query, joern_http_query
    from experiment_control import (atomic_json, ensure_authority, sha256_file,
                                    sign_file, verify_controlled_observation,
                                    control_public_key, verify_file)
    from reality_evidence import validate_attestation
except ModuleNotFoundError:
    from scripts.cpg_query_service import build_index, graph_query, joern_http_query
    from scripts.experiment_control import (atomic_json, ensure_authority, sha256_file,
                                            sign_file, verify_controlled_observation,
                                            control_public_key, verify_file)
    from scripts.reality_evidence import validate_attestation


PROJECT = Path(__file__).resolve().parents[1]
REALITY_RUNNER = PROJECT / "scripts" / "reality_runner.py"


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def campaign_root(value: Path) -> Path:
    root = value.expanduser().resolve()
    path = root / "campaign.json"
    if not path.is_file():
        raise RuntimeError(f"not a Krineon campaign: {root}")
    campaign = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(campaign, dict):
        raise RuntimeError("campaign.json is not an object")
    return root


def campaign_binding(root: Path) -> dict[str, str]:
    path = root / "campaign.json"
    campaign = json.loads(path.read_text(encoding="utf-8"))
    digest = sha256_file(path)
    epoch = str(campaign.get("observationEpoch") or campaign.get("commit") or digest)
    return {"campaignSha256": digest, "observationEpoch": epoch}


def safe_path(root: Path, value: str) -> Path:
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError(f"campaign path must be relative: {value}")
    resolved = (root / relative).resolve()
    resolved.relative_to(root)
    return resolved


def database(root: Path) -> sqlite3.Connection:
    path = root / "tools" / "coordinator.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.executescript("""
      PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS observations(
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL,
        claim TEXT NOT NULL, record_path TEXT NOT NULL, record_sha256 TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS hypotheses(
        id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, created_at TEXT NOT NULL,
        mechanism TEXT NOT NULL, recipe_path TEXT NOT NULL, recipe_sha256 TEXT NOT NULL,
        signature_path TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS executions(
        id TEXT PRIMARY KEY, hypothesis_id TEXT NOT NULL, created_at TEXT NOT NULL,
        replay INTEGER NOT NULL, observation_path TEXT NOT NULL,
        observation_sha256 TEXT NOT NULL, passed INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS code_queries(
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL,
        target TEXT NOT NULL, database_path TEXT NOT NULL, result_path TEXT NOT NULL
      );
    """)
    return connection


def json_write(path: Path, value: Any) -> None:
    atomic_json(path, value)


def content_address(root: Path, source: Path) -> dict[str, Any]:
    digest = sha256_file(source)
    destination = root / "evidence" / "cas" / "sha256" / digest[:2] / digest
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
        shutil.copyfile(source, temporary)
        os.replace(temporary, destination)
    return {
        "path": destination.relative_to(root).as_posix(),
        "sha256": digest,
        "size": source.stat().st_size,
    }


def parse_source(value: str) -> tuple[Path, int, int]:
    path_value, separator, range_value = value.rpartition(":")
    if not separator or not path_value:
        raise RuntimeError("--source must be FILE:LINE or FILE:START-END")
    if "-" in range_value:
        start_value, end_value = range_value.split("-", 1)
    else:
        start_value = end_value = range_value
    start, end = int(start_value), int(end_value)
    if start < 1 or end < start:
        raise RuntimeError("source line range is invalid")
    path = Path(path_value).expanduser().resolve()
    if not path.is_file():
        raise RuntimeError(f"source file does not exist: {path}")
    return path, start, end


def git_ancestry(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, arguments in (
        ("root", ["rev-parse", "--show-toplevel"]),
        ("commit", ["rev-parse", "HEAD"]),
    ):
        completed = subprocess.run(["git", "-C", str(path.parent), *arguments], check=False,
                                   capture_output=True, text=True)
        if completed.returncode == 0:
            result[key] = completed.stdout.strip()
    if result.get("root"):
        try:
            result["path"] = path.relative_to(Path(result["root"])).as_posix()
        except ValueError:
            pass
    return result


def observe(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign)
    source, start, end = parse_source(args.source)
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    if end > len(lines):
        raise RuntimeError(f"source ends at line {len(lines)}")
    snippet = "".join(lines[start - 1:end]).encode()
    identifier = "OBS-" + hashlib.sha256(
        json.dumps([args.kind, str(source), start, end, args.claim, sha256_file(source)]).encode()
    ).hexdigest()[:20]
    record = {
        "schemaVersion": 1, "producer": "krineon-sdk", "id": identifier,
        "createdAt": utc_now(), "kind": args.kind, "claim": args.claim,
        "source": {"path": str(source), "startLine": start, "endLine": end,
                   "fileSha256": sha256_file(source),
                   "snippetSha256": hashlib.sha256(snippet).hexdigest(),
                   "ancestry": git_ancestry(source)},
        "contentAddressedSource": content_address(root, source),
        "campaignBinding": campaign_binding(root),
    }
    path = root / "evidence" / "observations" / f"{identifier}.json"
    json_write(path, record)
    with database(root) as connection:
        connection.execute("INSERT OR REPLACE INTO observations VALUES(?,?,?,?,?,?)",
                           (identifier, record["createdAt"], args.kind, args.claim,
                            path.relative_to(root).as_posix(), sha256_file(path)))
    print(json.dumps({"id": identifier, "record": path.relative_to(root).as_posix()}, indent=2))
    return 0


def find_query_database(root: Path, explicit: Path | None) -> Path:
    if explicit:
        value = explicit.expanduser().resolve()
        if not value.is_file():
            raise RuntimeError(f"query database is absent: {value}")
        return value
    values = sorted((root / "tools" / "static").glob("**/*cpg-index.sqlite"), key=lambda path: path.stat().st_mtime)
    if not values:
        raise RuntimeError("no CPG query index exists; run the static pipeline first")
    return values[-1]


def query_code(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign)
    query_db = None if args.joern_endpoint else find_query_database(root, args.database)
    result = (
        joern_http_query(args.joern_endpoint, args.kind, args.target, args.depth)
        if args.joern_endpoint
        else graph_query(query_db, args.kind, args.target, args.depth)
    )
    identifier = "QUERY-" + uuid.uuid4().hex[:20]
    record = {"schemaVersion": 1, "producer": "krineon-sdk", "id": identifier,
              "createdAt": utc_now(), "database": str(query_db) if query_db else None,
              "databaseSha256": sha256_file(query_db) if query_db else None,
              "joernEndpoint": args.joern_endpoint,
              "campaignBinding": campaign_binding(root), "result": result}
    path = root / "evidence" / "code-queries" / f"{identifier}.json"
    json_write(path, record)
    with database(root) as connection:
        connection.execute("INSERT INTO code_queries VALUES(?,?,?,?,?,?)",
                           (identifier, record["createdAt"], args.kind, args.target,
                            str(query_db or args.joern_endpoint), path.relative_to(root).as_posix()))
    print(json.dumps(record, indent=2))
    return 0


def index_code(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign)
    source = args.input.expanduser().resolve()
    if not source.is_file():
        raise RuntimeError(f"CPG export is absent: {source}")
    digest = sha256_file(source)
    output = (
        args.database.expanduser().resolve()
        if args.database
        else root / "tools" / "static" / "indexes" / f"{digest[:20]}-cpg-index.sqlite"
    )
    result = build_index(source, output, provider=args.provider)
    result["campaignBinding"] = campaign_binding(root)
    print(json.dumps(result, indent=2))
    return 0


def status(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign)
    coordinator = root / "tools" / "coordinator.db"
    counts = {name: 0 for name in ("observations", "hypotheses", "executions", "code_queries")}
    if coordinator.is_file():
        with database(root) as connection:
            for name in counts:
                counts[name] = int(connection.execute(f"SELECT count(*) FROM {name}").fetchone()[0])
    indexes = sorted((root / "tools" / "static").glob("**/*cpg-index.sqlite")) if (root / "tools" / "static").is_dir() else []
    leads_path = root / "tools" / "static-leads.json"
    lead_count = 0
    if leads_path.is_file():
        leads = json.loads(leads_path.read_text(encoding="utf-8"))
        lead_count = len(leads.get("leads", [])) if isinstance(leads, dict) else 0
    print(json.dumps({"campaign": str(root), "binding": campaign_binding(root),
                      "coordinator": counts, "queryIndexCount": len(indexes),
                      "staticLeadCount": lead_count}, indent=2))
    return 0


def load_case(value: str, name: str) -> dict[str, Any]:
    path = Path(value).expanduser()
    if path.is_file():
        case = json.loads(path.read_text(encoding="utf-8"))
    else:
        case = json.loads(value)
    if not isinstance(case, dict):
        raise RuntimeError(f"{name} case is not a JSON object")
    case = dict(case)
    case["name"] = name
    if not isinstance(case.get("command"), list) or not isinstance(case.get("assertions"), list):
        raise RuntimeError(f"{name} requires command and assertions arrays")
    return case


def authority(root: Path) -> dict[str, str]:
    value = ensure_authority(root)
    campaign_path = root / "campaign.json"
    campaign = json.loads(campaign_path.read_text(encoding="utf-8"))
    expected = {key: value[key] for key in ("algorithm", "publicKey", "publicKeySha256")}
    if campaign.get("experimentAuthority") != expected:
        campaign["experimentAuthority"] = expected
        json_write(campaign_path, campaign)
    return value


def hypothesize(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign)
    target_paths = list(dict.fromkeys(args.target_artifact))
    if args.subject_artifact not in target_paths:
        raise RuntimeError("--subject-artifact must also be a --target-artifact")
    campaign = json.loads((root / "campaign.json").read_text(encoding="utf-8"))
    frozen = {str(item.get("path")): str(item.get("sha256")) for item in campaign.get("frozenTargetArtifacts", []) if isinstance(item, dict)}
    for value in target_paths:
        path = safe_path(root, value)
        if not path.is_file() or frozen.get(value) != sha256_file(path):
            raise RuntimeError(f"target is not coordinator-frozen at its current hash: {value}")
    control = authority(root)
    finding_id = args.finding_id or ("experiment-" + uuid.uuid4().hex[:12])
    identifier = "HYP-" + uuid.uuid4().hex[:20]
    recipe = {
        "schemaVersion": 1, "findingId": finding_id, "mechanism": args.mechanism,
        "createdAt": utc_now(), "targetArtifacts": target_paths,
        "campaignBinding": campaign_binding(root),
        "subjectArtifact": args.subject_artifact,
        "subjectArgvIndex": args.subject_argv_index,
        "cases": [load_case(args.baseline, "baseline"), load_case(args.negative, "negative"), load_case(args.positive, "positive")],
    }
    recipe_path = root / "evidence" / "recipes" / f"{identifier}.json"
    json_write(recipe_path, recipe)
    signature = recipe_path.with_suffix(".sig")
    sign_file(Path(control["privateKey"]), recipe_path, signature)
    with database(root) as connection:
        connection.execute("INSERT INTO hypotheses VALUES(?,?,?,?,?,?,?)",
                           (identifier, finding_id, recipe["createdAt"], args.mechanism,
                            recipe_path.relative_to(root).as_posix(), sha256_file(recipe_path),
                            signature.relative_to(root).as_posix()))
    print(json.dumps({"id": identifier, "findingId": finding_id,
                      "recipe": recipe_path.relative_to(root).as_posix(),
                      "recipeSha256": sha256_file(recipe_path),
                      "signature": signature.relative_to(root).as_posix()}, indent=2))
    return 0


def hypothesis(root: Path, identifier: str) -> dict[str, Any]:
    with database(root) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute("SELECT * FROM hypotheses WHERE id=? OR finding_id=? ORDER BY created_at DESC LIMIT 1",
                                 (identifier, identifier)).fetchone()
    if row is None:
        raise RuntimeError(f"unknown hypothesis/finding: {identifier}")
    return dict(row)


def execute(args: argparse.Namespace, *, replay: bool) -> int:
    root = campaign_root(args.campaign)
    hypothesis_record = hypothesis(root, args.id)
    recipe_path = safe_path(root, hypothesis_record["recipe_path"])
    signature_path = safe_path(root, hypothesis_record["signature_path"])
    if sha256_file(recipe_path) != hypothesis_record["recipe_sha256"] or not verify_file(
        control_public_key(root), recipe_path, signature_path
    ):
        raise RuntimeError("hypothesis recipe hash or coordinator signature is invalid")
    recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
    control = authority(root)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    approval_path = root / "evidence" / "coordinator-approvals" / f"{recipe['findingId']}-{stamp}.json"
    approval = {
        "schemaVersion": 1, "producer": "krineon-coordinator", "taskId": recipe["findingId"],
        "approvedAt": utc_now(),
        "recipe": {"path": recipe_path.relative_to(root).as_posix(), "sha256": sha256_file(recipe_path)},
        "subjectArtifact": recipe["subjectArtifact"], "subjectArgvIndex": recipe["subjectArgvIndex"],
        "targetArtifacts": [{"path": value, "sha256": sha256_file(safe_path(root, value))} for value in recipe["targetArtifacts"]],
        "repetitions": args.repetitions, "caseTimeoutSeconds": args.timeout,
    }
    json_write(approval_path, approval)
    approval_signature = approval_path.with_suffix(".sig")
    sign_file(Path(control["privateKey"]), approval_path, approval_signature)
    completed = subprocess.run(
        [sys.executable, str(REALITY_RUNNER), str(root), recipe["findingId"],
         "--recipe", recipe_path.relative_to(root).as_posix(), "--worker-id", "coordinator",
         "--role", "coordinator", "--repetitions", str(args.repetitions), "--timeout", str(args.timeout)],
        check=False, capture_output=True, text=True,
        timeout=(3 * args.repetitions * args.timeout) + 30,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"controlled experiment failed: {completed.stderr[-2000:]}")
    output = json.loads(completed.stdout)
    attestation_path = safe_path(root, output["attestation"])
    validation = validate_attestation(root, attestation_path,
                                      expected_finding_id=recipe["findingId"],
                                      expected_worker_id="coordinator", expected_role="coordinator")
    if not validation["passed"]:
        raise RuntimeError("attestation failed: " + ", ".join(validation["errors"]))
    raw_artifacts: list[dict[str, Any]] = []
    for case_runs in validation["record"].get("cases", {}).values():
        for case_run in case_runs if isinstance(case_runs, list) else []:
            raw = case_run.get("raw") if isinstance(case_run, dict) else None
            if not isinstance(raw, dict):
                continue
            for field in ("stdoutPath", "stderrPath"):
                value = raw.get(field)
                if not isinstance(value, str):
                    continue
                path = safe_path(root, value)
                raw_artifacts.append({"path": value, "sha256": sha256_file(path)})
    observation_path = approval_path.with_name(approval_path.stem + "-observation.json")
    observation = {
        "schemaVersion": 1, "producer": "krineon-controlled-runner", "taskId": recipe["findingId"],
        "observedAt": utc_now(),
        "approval": {"path": approval_path.relative_to(root).as_posix(), "sha256": sha256_file(approval_path),
                     "signature": approval_signature.relative_to(root).as_posix(), "signatureSha256": sha256_file(approval_signature)},
        "attestation": {"path": attestation_path.relative_to(root).as_posix(), "sha256": sha256_file(attestation_path)},
        "rawArtifacts": sorted(raw_artifacts, key=lambda item: item["path"]),
    }
    json_write(observation_path, observation)
    observation_signature = observation_path.with_suffix(".sig")
    sign_file(Path(control["privateKey"]), observation_path, observation_signature)
    verification = verify_controlled_observation(root, observation_path, observation_signature)
    if not verification["passed"]:
        raise RuntimeError("controlled observation verification failed: " + ", ".join(verification["errors"]))
    execution_id = "RUN-" + uuid.uuid4().hex[:20]
    with database(root) as connection:
        connection.execute("INSERT INTO executions VALUES(?,?,?,?,?,?,?)",
                           (execution_id, hypothesis_record["id"], utc_now(), int(replay),
                            observation_path.relative_to(root).as_posix(), sha256_file(observation_path), 1))
    print(json.dumps({"id": execution_id, "passed": True, "replay": replay,
                      "observation": observation_path.relative_to(root).as_posix(),
                      "attestation": attestation_path.relative_to(root).as_posix()}, indent=2))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    root.add_argument("--campaign", type=Path, default=Path.cwd())
    sub = root.add_subparsers(dest="command", required=True)
    item = sub.add_parser("observe")
    item.add_argument("--kind", required=True); item.add_argument("--source", required=True); item.add_argument("--claim", required=True)
    item.set_defaults(func=observe)
    item = sub.add_parser("query-code")
    item.add_argument("--kind", required=True, choices=("slice", "callers", "callees", "aliases", "guards", "paired-consumers", "integer-narrowing"))
    item.add_argument("--target", required=True); item.add_argument("--database", type=Path); item.add_argument("--joern-endpoint"); item.add_argument("--depth", type=int, default=6)
    item.set_defaults(func=query_code)
    item = sub.add_parser("index-code")
    item.add_argument("--input", required=True, type=Path); item.add_argument("--database", type=Path); item.add_argument("--provider", default="generic-cpg")
    item.set_defaults(func=index_code)
    item = sub.add_parser("hypothesize")
    item.add_argument("--mechanism", required=True); item.add_argument("--baseline", required=True); item.add_argument("--negative", required=True); item.add_argument("--positive", required=True)
    item.add_argument("--target-artifact", action="append", required=True); item.add_argument("--subject-artifact", required=True); item.add_argument("--subject-argv-index", type=int, default=0); item.add_argument("--finding-id")
    item.set_defaults(func=hypothesize)
    for name, replay in (("run-experiment", False), ("replay", True)):
        item = sub.add_parser(name); item.add_argument("id"); item.add_argument("--repetitions", type=int, default=1); item.add_argument("--timeout", type=float, default=10.0)
        item.set_defaults(func=lambda args, replay=replay: execute(args, replay=replay))
    item = sub.add_parser("status")
    item.set_defaults(func=status)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
