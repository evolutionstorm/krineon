#!/usr/bin/env python3
"""Ergonomic, transactional façade over Krineon's fast exploration and promotion gates."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

try:
    from krineon.store.dag import initialize as initialize_canonical_schema
    from krineon.store.dag import put_blob, upsert_node
except ModuleNotFoundError:
    initialize_canonical_schema = None
    put_blob = None
    upsert_node = None

try:
    from cpg_query_service import build_index, graph_query, joern_http_query
    from experiment_control import (
        atomic_json,
        control_public_key,
        public_authority,
        sha256_file,
        sign_control_file,
        verify_controlled_observation,
        verify_file,
    )
    from reality_evidence import validate_attestation
    from web_contract import WebCampaignContract, redact
    from web_policy import WebPolicyEngine
except ModuleNotFoundError:
    from scripts.cpg_query_service import build_index, graph_query, joern_http_query
    from scripts.experiment_control import (
        atomic_json,
        control_public_key,
        public_authority,
        sha256_file,
        sign_control_file,
        verify_controlled_observation,
        verify_file,
    )
    from scripts.reality_evidence import validate_attestation
    from scripts.web_contract import WebCampaignContract, redact
    from scripts.web_policy import WebPolicyEngine


PROJECT = Path(__file__).resolve().parents[1]
REALITY_RUNNER = PROJECT / "scripts" / "reality_runner.py"
BOOTSTRAP = PROJECT / "scripts" / "campaign_bootstrap.py"
RESEARCH_HARNESS = PROJECT / "scripts" / "research_harness.py"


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
    unified = root / "orchestration.db"
    legacy = root / "tools" / "coordinator.db"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    if legacy.is_file() and not legacy.is_symlink() and not unified.exists():
        db_path = legacy
    else:
        db_path = unified
        if not legacy.exists() and not legacy.is_symlink():
            try:
                legacy.symlink_to(os.path.relpath(unified, legacy.parent))
            except OSError:
                pass
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA busy_timeout=5000")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS sdk_observations(
          id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL,
          claim TEXT NOT NULL, record_path TEXT NOT NULL, record_sha256 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sdk_hypotheses(
          id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, created_at TEXT NOT NULL,
          mechanism TEXT NOT NULL, recipe_path TEXT NOT NULL, recipe_sha256 TEXT NOT NULL,
          signature_path TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sdk_executions(
          id TEXT PRIMARY KEY, hypothesis_id TEXT NOT NULL, created_at TEXT NOT NULL,
          replay INTEGER NOT NULL, observation_path TEXT NOT NULL,
          observation_sha256 TEXT NOT NULL, passed INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sdk_code_queries(
          id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL,
          target TEXT NOT NULL, database_path TEXT NOT NULL, result_path TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sdk_probes(
          id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL,
          claim TEXT NOT NULL, target TEXT NOT NULL, exit_code INTEGER NOT NULL,
          record_path TEXT NOT NULL, record_sha256 TEXT NOT NULL
        );
        """
    )
    if initialize_canonical_schema is not None:
        initialize_canonical_schema(connection)
    for alias, target in (
        ("observations", "sdk_observations"),
        ("hypotheses", "sdk_hypotheses"),
        ("executions", "sdk_executions"),
        ("code_queries", "sdk_code_queries"),
    ):
        existing = connection.execute(
            "SELECT type FROM sqlite_master WHERE name=?", (alias,)
        ).fetchone()
        if existing is None:
            connection.execute(f"CREATE VIEW {alias} AS SELECT * FROM {target}")
    connection.commit()
    return connection


def json_write(path: Path, value: Any) -> None:
    atomic_json(path, value)


def content_address_bytes(root: Path, payload: bytes) -> dict[str, Any]:
    digest = hashlib.sha256(payload).hexdigest()
    destination = root / "evidence" / "cas" / "sha256" / digest[:2] / digest
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
        temporary.write_bytes(payload)
        os.replace(temporary, destination)
    return {
        "path": destination.relative_to(root).as_posix(),
        "sha256": digest,
        "size": len(payload),
    }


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


def bridge_depth_observation(
    connection: sqlite3.Connection,
    *,
    obs_id: str,
    kind: str,
    mechanism: str,
    summary: str,
    record_rel: str,
) -> None:
    has_depth = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='depth_observations'"
    ).fetchone()
    if not has_depth:
        return
    now = utc_now()
    semantic_identity = hashlib.sha256(
        json.dumps(
            {
                "kind": kind,
                "mechanism": mechanism,
                "summary": summary,
                "resultPath": record_rel,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    connection.execute(
        """
        INSERT OR IGNORE INTO depth_observations(
          observation_id, semantic_identity, task_id, worker_id, kind, mechanism, summary,
          confidence, state, produces_json, requires_json, source_refs_json,
          evidence_json, payload_json, result_path, created_at, updated_at
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            obs_id,
            semantic_identity,
            "explore",
            "krineon-sdk",
            kind,
            mechanism,
            summary[:500],
            "source-supported" if kind != "exploratory-probe" else "runtime-observed",
            "active",
            "[]",
            "[]",
            "[]",
            json.dumps([record_rel]),
            json.dumps({"tier": "explore"}),
            record_rel,
            now,
            now,
        ),
    )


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
        completed = subprocess.run(
            ["git", "-C", str(path.parent), *arguments],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode == 0:
            result[key] = completed.stdout.strip()
    if result.get("root"):
        try:
            result["path"] = path.relative_to(Path(result["root"])).as_posix()
        except ValueError:
            pass
    return result


def quickstart(args: argparse.Namespace) -> int:
    root = args.campaign.expanduser().resolve()
    bootstrap_cmd = [sys.executable, str(BOOTSTRAP), str(root), "--json"]
    if args.profile:
        bootstrap_cmd.extend(["--profile", args.profile])
    if args.checkout:
        bootstrap_cmd.extend(["--checkout", str(args.checkout.expanduser().resolve())])
    if args.repo:
        bootstrap_cmd.extend(["--repo", args.repo])
    if args.commit:
        bootstrap_cmd.extend(["--commit", args.commit])
    if args.url:
        bootstrap_cmd.extend(["--url", args.url])
    if args.guidelines:
        bootstrap_cmd.extend(["--guidelines", str(args.guidelines.expanduser().resolve())])
    if args.confirm_local_lab:
        bootstrap_cmd.append("--confirm-authorization")
    completed = subprocess.run(bootstrap_cmd, check=False, capture_output=True, text=True)
    if completed.returncode != 0:
        raise RuntimeError(f"bootstrap failed: {completed.stderr[-2000:]}")
    bootstrap_info = json.loads(completed.stdout)
    gate = subprocess.run(
        [sys.executable, str(RESEARCH_HARNESS), "gate-self-test", str(root)],
        check=False,
        capture_output=True,
        text=True,
    )
    campaign_path = root / "campaign.json"
    campaign = json.loads(campaign_path.read_text(encoding="utf-8"))
    campaign["fastExplore"] = True
    json_write(campaign_path, campaign)
    with database(root):
        pass
    print(
        json.dumps(
            {
                "campaign": str(root),
                "profile": bootstrap_info.get("profile"),
                "fastExplore": True,
                "gateSelfTestPassed": gate.returncode == 0,
                "database": "orchestration.db",
            },
            indent=2,
        )
    )
    return 0


def observe(args: argparse.Namespace) -> int:
    root = campaign_root(args.campaign)
    source, start, end = parse_source(args.source)
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    if end > len(lines):
        raise RuntimeError(f"source ends at line {len(lines)}")
    snippet = "".join(lines[start - 1 : end]).encode()
    identifier = "OBS-" + hashlib.sha256(
        json.dumps([args.kind, str(source), start, end, args.claim, sha256_file(source)]).encode()
    ).hexdigest()[:20]
    record = {
        "schemaVersion": 1,
        "tier": "explore",
        "producer": "krineon-sdk",
        "id": identifier,
        "createdAt": utc_now(),
        "kind": args.kind,
        "claim": args.claim,
        "source": {
            "path": str(source),
            "startLine": start,
            "endLine": end,
            "fileSha256": sha256_file(source),
            "snippetSha256": hashlib.sha256(snippet).hexdigest(),
            "ancestry": git_ancestry(source),
        },
        "contentAddressedSource": content_address(root, source),
        "campaignBinding": campaign_binding(root),
    }
    path = root / "evidence" / "observations" / f"{identifier}.json"
    json_write(path, record)
    rel = path.relative_to(root).as_posix()
    digest = sha256_file(path)
    with database(root) as connection:
        connection.execute(
            "INSERT OR REPLACE INTO sdk_observations VALUES(?,?,?,?,?,?)",
            (identifier, record["createdAt"], args.kind, args.claim, rel, digest),
        )
        bridge_depth_observation(
            connection,
            obs_id=identifier,
            kind="source-observation",
            mechanism=args.kind,
            summary=args.claim,
            record_rel=rel,
        )
        if put_blob is not None and upsert_node is not None:
            blob = put_blob(
                connection,
                path.read_bytes(),
                media_type="application/json",
                storage_path=rel,
            )
            upsert_node(
                connection,
                identifier,
                "source-observation",
                title=args.kind,
                body=args.claim,
                blob_sha256=blob,
                campaign_epoch=record["campaignBinding"]["observationEpoch"],
                attributes={"source": record["source"]},
            )
    print(json.dumps({"id": identifier, "record": rel, "database": "orchestration.db"}, indent=2))
    return 0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _validate_explore_http_scope(root: Path, url: str, method: str) -> None:
    web_contract_path = root / "web-campaign.json"
    if not web_contract_path.is_file():
        campaign = json.loads((root / "campaign.json").read_text(encoding="utf-8"))
        if not (campaign.get("authorization") or {}).get("confirmed"):
            raise RuntimeError("HTTP probe requires confirmed campaign authorization")
        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise RuntimeError("HTTP probe without web-campaign.json is limited to loopback")
        return
    contract = WebCampaignContract.load(web_contract_path)
    contract.require_live_authorization()
    parsed = urllib.parse.urlsplit(url)
    origin_prefix = f"{parsed.scheme}://{parsed.netloc}".lower()
    upper_method = method.upper()
    for origin_id, origin in contract.origins.items():
        admitted_url = origin.origin.rstrip("/").lower()
        if admitted_url != origin_prefix:
            continue
        WebPolicyEngine(contract).admit(
            origin_id=origin_id,
            url=url,
            method=upper_method,
            effect_class="unknown",
            operation_class="ordinary-http",
            intent="bounded exploratory HTTP probe",
        )
        return
    raise RuntimeError(f"URL origin {origin_prefix} is not admitted in web-campaign.json")


def probe(args: argparse.Namespace) -> int:
    """Fast, un-signed exploratory inner-loop probe (no 3-case JSONs or frozen targets required)."""
    root = campaign_root(args.campaign)
    campaign = json.loads((root / "campaign.json").read_text(encoding="utf-8"))
    if not (campaign.get("authorization") or {}).get("confirmed") and not campaign.get("fastExplore"):
        raise RuntimeError(
            "exploratory probes require authorization.confirmed=true or quickstart fastExplore mode"
        )
    identifier = "PROBE-" + uuid.uuid4().hex[:20]
    created_at = utc_now()
    if args.http_url:
        method = args.method.upper()
        _validate_explore_http_scope(root, args.http_url, method)
        headers: dict[str, str] = {}
        for raw in args.header or []:
            key, sep, val = raw.partition(":")
            if not sep or not key.strip():
                raise RuntimeError(f"invalid --header {raw!r}; expected 'Name: Value'")
            headers[key.strip()] = val.strip()
        body_bytes = args.data.encode("utf-8") if args.data is not None else None
        req = urllib.request.Request(args.http_url, data=body_bytes, headers=headers, method=method)
        status_code = 0
        resp_headers: dict[str, str] = {}
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=args.timeout) as resp:
                status_code = int(resp.status)
                resp_body = resp.read(1024 * 1024)
                resp_headers = dict(resp.headers.items())
        except urllib.error.HTTPError as err:
            status_code = int(err.code)
            resp_body = err.read(1024 * 1024)
            resp_headers = dict(err.headers.items()) if err.headers else {}
        secret_values = [value for name, value in headers.items() if name.lower() in {
            "authorization", "cookie", "proxy-authorization", "x-api-key", "api-key"
        }]
        safe_headers = redact(resp_headers, secret_values)
        preview = redact(resp_body[:4096].decode("utf-8", "replace"), secret_values)
        record = {
            "schemaVersion": 1,
            "tier": "explore",
            "promotionEligible": False,
            "producer": "krineon-sdk-probe",
            "id": identifier,
            "createdAt": created_at,
            "kind": "http-probe",
            "claim": args.claim,
            "mechanism": args.mechanism or "exploratory-http",
            "request": {"url": redact(args.http_url, secret_values), "method": method, "bodyBytes": len(body_bytes or b"")},
            "response": {
                "status": status_code,
                "serverErrorObserved": status_code >= 500,
                "headers": safe_headers,
                "bodySha256": hashlib.sha256(resp_body).hexdigest(),
                "bodyBytes": len(resp_body),
                "redactedPreview": preview,
            },
            "campaignBinding": campaign_binding(root),
        }
        exit_code = status_code
        target_label = f"{method} {args.http_url}"
    else:
        cmd = list(args.command or [])
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            raise RuntimeError("probe requires either --http-url or a command after '--'")
        cwd = args.cwd.expanduser().resolve() if args.cwd else root
        completed = subprocess.run(
            cmd,
            cwd=str(cwd),
            check=False,
            capture_output=True,
            timeout=args.timeout,
        )
        stdout_cas = content_address_bytes(root, completed.stdout)
        stderr_cas = content_address_bytes(root, completed.stderr)
        exit_code = int(completed.returncode)
        target_label = cmd[0]
        record = {
            "schemaVersion": 1,
            "tier": "explore",
            "promotionEligible": False,
            "producer": "krineon-sdk-probe",
            "id": identifier,
            "createdAt": created_at,
            "kind": "command-probe",
            "claim": args.claim,
            "mechanism": args.mechanism or "exploratory-probe",
            "command": cmd,
            "cwd": str(cwd),
            "exitCode": exit_code,
            "stdout": stdout_cas,
            "stderr": stderr_cas,
            "campaignBinding": campaign_binding(root),
        }
    path = root / "evidence" / "probes" / f"{identifier}.json"
    json_write(path, record)
    rel = path.relative_to(root).as_posix()
    digest = sha256_file(path)
    with database(root) as connection:
        connection.execute(
            "INSERT INTO sdk_probes VALUES(?,?,?,?,?,?,?,?)",
            (identifier, created_at, record["kind"], args.claim, target_label, exit_code, rel, digest),
        )
        connection.execute(
            "INSERT OR REPLACE INTO sdk_observations VALUES(?,?,?,?,?,?)",
            (identifier, created_at, record["kind"], args.claim, rel, digest),
        )
        bridge_depth_observation(
            connection,
            obs_id=identifier,
            kind="exploratory-probe",
            mechanism=record["mechanism"],
            summary=args.claim,
            record_rel=rel,
        )
    print(
        json.dumps(
            {
                "id": identifier,
                "tier": "explore",
                "promotionEligible": False,
                "exitCode": exit_code,
                "record": rel,
            },
            indent=2,
        )
    )
    return 0


def build_target(args: argparse.Namespace) -> int:
    """Build and freeze a CMake/Make/Autotools/Meson/Cargo/single-file project with compile_commands.json + bitcode."""
    try:
        from component_freeze import build_and_freeze
    except ModuleNotFoundError:
        from scripts.component_freeze import build_and_freeze
    root = campaign_root(args.campaign)
    source = args.source.expanduser().resolve()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = args.name or source.stem or "target"
    out_dir = root / "evidence" / "builds" / f"{name}-{stamp}"
    build_vol = root / "evidence" / "runtime" / "build-volumes" / name
    cache_vol = root / "evidence" / "runtime" / "caches" / name
    if source.is_dir():
        spec: dict[str, Any] = {
            "name": name,
            "buildSystem": args.build_system,
            "requireSanitizers": not args.no_sanitizers,
        }
        if args.target:
            spec["target"] = args.target
        comp_root = source
        spec_path = None
    else:
        comp_root = source.parent
        spec = json.loads(source.read_text(encoding="utf-8"))
        spec_path = source
    manifest = build_and_freeze(
        spec,
        comp_root,
        out_dir,
        compiler_override=args.compiler,
        build_dir=build_vol,
        cache_dir=cache_vol,
        extract_bitcode=args.extract_bitcode,
        timeout=args.timeout,
        spec_path=spec_path,
    )
    rel_manifest = (out_dir / "frozen-component.json").relative_to(root).as_posix()
    with database(root) as connection:
        connection.execute(
            "INSERT OR REPLACE INTO sdk_observations VALUES(?,?,?,?,?,?)",
            (
                "BUILD-" + uuid.uuid4().hex[:16],
                utc_now(),
                "build-provenance",
                f"Built {name} ({manifest.get('buildSystem')})",
                rel_manifest,
                sha256_file(out_dir / "frozen-component.json"),
            ),
        )
    print(json.dumps({"output": out_dir.relative_to(root).as_posix(), "manifest": manifest}, indent=2))
    return 0


def synthesize_harness_cmd(args: argparse.Namespace) -> int:
    """Auto-discover target ABI, synthesize FuzzedDataProvider/Cargo/Fuzzilli/Syzkaller harness, and iteratively repair build & coverage."""
    try:
        from build_repair_loop import run_harness_repair_loop
        from harness_synthesizer import harness_extension, synthesize, write_supporting_files
    except ModuleNotFoundError:
        from scripts.build_repair_loop import run_harness_repair_loop
        from scripts.harness_synthesizer import harness_extension, synthesize, write_supporting_files
    root = campaign_root(args.campaign)
    src_root = args.source_root.expanduser().resolve()
    rel_src = args.source_file
    src_file = (src_root / rel_src).resolve()
    candidate = {
        "schemaVersion": 1,
        "id": args.id or f"auto-{Path(rel_src).stem}",
        "source": {"path": src_file.relative_to(src_root).as_posix(), "sha256": sha256_file(src_file), "line": 1},
    }
    spec: dict[str, Any] = {
        "schemaVersion": 1,
        "kind": args.kind,
        "autoDiscoverAbi": True,
    }
    if args.function:
        spec["function"] = args.function
    if args.target_class:
        spec["class"] = args.target_class
    if args.frozen_manifest:
        spec["frozenManifest"] = str(args.frozen_manifest.expanduser().resolve())
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = root / "evidence" / "harnesses" / f"{candidate['id']}-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    rendered, manifest = synthesize(candidate, spec, src_root)
    h_file = out_dir / ("harness" + harness_extension(args.kind))
    h_file.write_text(rendered, encoding="utf-8")
    write_supporting_files(args.kind, manifest.get("adapter"), out_dir)
    json_write(out_dir / "manifest.json", manifest)
    repair = None
    if args.repair and args.kind in {"libfuzzer-fdp", "libfuzzer", "libfuzzer-custom-mutator", "state-sequence"}:
        repair = run_harness_repair_loop(
            harness_path=h_file,
            source_root=src_root,
            output_dir=out_dir,
            candidate=candidate,
            spec=spec,
            campaign=root,
            max_iterations=args.max_iterations,
            repair_agent_cmd=args.repair_agent_cmd,
        )
    print(
        json.dumps(
            {
                "output": out_dir.relative_to(root).as_posix(),
                "harness": h_file.relative_to(root).as_posix(),
                "manifest": manifest,
                "repair": repair,
            },
            indent=2,
        )
    )
    return 0


def hunt_cmd(args: argparse.Namespace) -> int:
    """Run the closed-loop autonomous discovery pipeline: static -> harness -> fuzz -> SMT -> RCA -> variants."""
    try:
        from autonomous_hunt import run_autonomous_hunt
    except ModuleNotFoundError:
        from scripts.autonomous_hunt import run_autonomous_hunt
    root = campaign_root(args.campaign)
    report = run_autonomous_hunt(
        root,
        source_root=args.source,
        source_file=args.source_file,
        function=args.function,
        max_targets=args.max_targets,
        fuzz_seconds=args.fuzz_seconds,
        max_repair_iterations=args.max_repair_iterations,
        always_smt_refine=args.always_smt_refine,
    )
    print(json.dumps(report, indent=2))
    return 0


def hunt_variants_cmd(args: argparse.Namespace) -> int:
    """Sweep target source tree for sibling vulnerabilities matching a confirmed bug pattern."""
    try:
        from variant_hunter import hunt_variants
    except ModuleNotFoundError:
        from scripts.variant_hunter import hunt_variants
    result = hunt_variants(
        args.source,
        bug_pattern=args.pattern,
        seed_file=args.seed_file,
        seed_line=args.seed_line,
        seed_code=args.seed_code,
        max_variants=args.max_variants,
    )
    print(json.dumps(result, indent=2))
    return 0


def verify_patch_cmd(args: argparse.Namespace) -> int:
    """Verify in an isolated copy that a unified diff eliminates a reproducer with zero regressions."""
    try:
        from variant_hunter import verify_patch_fix
    except ModuleNotFoundError:
        from scripts.variant_hunter import verify_patch_fix
    result = verify_patch_fix(
        args.source,
        patch_file=args.patch,
        build_command=json.loads(args.build_command_json),
        repro_command=json.loads(args.repro_command_json),
        test_command=json.loads(args.test_command_json) if args.test_command_json else None,
        timeout_seconds=args.timeout,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("verified") else 1


def audit_binary_cmd(args: argparse.Namespace) -> int:
    """Audit ELF/Mach-O compiler hardening mitigations, sanitizers, and linked libraries."""
    try:
        from binary_layout_analysis import audit_mitigations
    except ModuleNotFoundError:
        from scripts.binary_layout_analysis import audit_mitigations
    result = audit_mitigations(args.binary)
    if args.output:
        json_write(args.output.expanduser().resolve(), result)
    print(json.dumps(result, indent=2))
    return 0


def benchmark_cmd(args: argparse.Namespace) -> int:
    """Run Krineon's built-in multi-class QA rediscovery benchmark suite."""
    try:
        from benchmark_runner import DEFAULT_SUITE_DIR, run_benchmark_suite
    except ModuleNotFoundError:
        from scripts.benchmark_runner import DEFAULT_SUITE_DIR, run_benchmark_suite
    scorecard = run_benchmark_suite(
        suite_dir=args.suite or DEFAULT_SUITE_DIR,
        selected_cases=args.case,
        output_path=args.output,
    )
    print(json.dumps(scorecard, indent=2))
    return 0 if scorecard["summary"]["casesFailed"] == 0 else 1


def install_tools_cmd(args: argparse.Namespace) -> int:
    """Preview or install Krineon helper tools (core, python, static, web, kernel, rust, all)."""
    try:
        from tool_installer import main as installer_main
    except ModuleNotFoundError:
        from scripts.tool_installer import main as installer_main

    forwarded: list[str] = []
    for tier in args.tier or []:
        forwarded.extend(["--tier", tier])
    for tool in args.tool or []:
        forwarded.extend(["--tool", tool])
    if args.venv:
        forwarded.extend(["--venv", str(args.venv)])
    if args.tools_dir:
        forwarded.extend(["--tools-dir", str(args.tools_dir)])
    if args.apply:
        forwarded.append("--apply")
    if args.no_sudo:
        forwarded.append("--no-sudo")
    if args.force:
        forwarded.append("--force")
    if args.fail_fast:
        forwarded.append("--fail-fast")
    if args.no_verify:
        forwarded.append("--no-verify")
    if args.timeout:
        forwarded.extend(["--timeout", str(args.timeout)])
    if args.script_out:
        forwarded.extend(["--script-out", str(args.script_out)])
    inv_out = args.inventory_out
    if inv_out is None and args.apply:
        cand_campaign = args.campaign.expanduser().resolve()
        if (cand_campaign / "campaign.json").is_file():
            inv_out = cand_campaign / "tools" / "tool-inventory.json"
    if inv_out is not None:
        forwarded.extend(["--inventory-out", str(inv_out)])
    if args.json:
        forwarded.append("--json")
    return installer_main(forwarded)


def _dump_json(data: Any, *, compact: bool = False) -> str:
    if compact:
        return json.dumps(data, separators=(",", ":"))
    return json.dumps(data, indent=2)


def client_info_cmd(args: argparse.Namespace) -> int:
    """Detect the active Codex/OpenCode/OMP/Antigravity runtime, skill root, and immutable session identity."""
    try:
        from client_runtime import detect_client_runtime, inspect_or_setup_clients
    except ModuleNotFoundError:
        from scripts.client_runtime import detect_client_runtime, inspect_or_setup_clients
    info = {
        "runtime": detect_client_runtime(),
        "clients": inspect_or_setup_clients(apply=False)["clients"],
    }
    print(_dump_json(info, compact=bool(getattr(args, "compact", False))))
    return 0


def setup_clients_cmd(args: argparse.Namespace) -> int:
    """Inspect or symlink Krineon into Codex, OpenCode, OMP, and Antigravity global skill directories."""
    try:
        from client_runtime import inspect_or_setup_clients
    except ModuleNotFoundError:
        from scripts.client_runtime import inspect_or_setup_clients
    result = inspect_or_setup_clients(
        clients=args.client,
        apply=bool(args.apply),
        force=bool(args.force),
        home=args.home,
        codex_home=args.codex_home,
    )
    print(_dump_json(result, compact=bool(getattr(args, "compact", False))))
    return 0 if all(item.get("action") != "failed" for item in result["clients"]) else 1


def worker_packet_cmd(args: argparse.Namespace) -> int:
    """Generate a compact, client-native worker dispatch packet for Codex, OpenCode, OMP, or Antigravity."""
    try:
        from client_runtime import build_worker_packet, detect_client_runtime
    except ModuleNotFoundError:
        from scripts.client_runtime import build_worker_packet, detect_client_runtime
    client = args.client
    if client == "auto":
        detected = detect_client_runtime()["client"]
        client = detected if detected in {"codex", "opencode", "omp", "antigravity"} else "codex"
    packet = build_worker_packet(
        campaign_root(args.campaign),
        client=client,
        task_id=args.task_id,
        role=args.role,
        worker_id=args.worker_id,
        workspace=args.workspace,
        finding_id=args.finding_id,
    )
    print(_dump_json(packet, compact=bool(getattr(args, "compact", False))))
    return 0


def register_self_cmd(args: argparse.Namespace) -> int:
    """Auto-bind the active Codex/OpenCode/OMP/Antigravity session identity to Krineon's durable worker table."""
    try:
        from client_runtime import register_self_worker
    except ModuleNotFoundError:
        from scripts.client_runtime import register_self_worker
    result = register_self_worker(
        campaign_root(args.campaign),
        worker_id=args.worker_id,
        agent_identity=args.agent_identity,
        role=args.role,
        claim_task=args.claim_task,
    )
    print(_dump_json(result, compact=bool(getattr(args, "compact", False))))
    return 0


def freeze(args: argparse.Namespace) -> int:
    """Freeze campaign-relative target binaries in 1 command before promotion."""
    root = campaign_root(args.campaign)
    campaign_path = root / "campaign.json"
    campaign = json.loads(campaign_path.read_text(encoding="utf-8"))
    frozen_list = [
        item
        for item in campaign.get("frozenTargetArtifacts", [])
        if isinstance(item, dict)
    ]
    by_path = {str(item.get("path")): item for item in frozen_list}
    frozen_out: list[dict[str, str]] = []
    for raw in args.artifacts:
        target = safe_path(root, raw)
        if not target.is_file():
            raise RuntimeError(f"artifact does not exist: {raw}")
        rel = target.relative_to(root).as_posix()
        entry = {"path": rel, "sha256": sha256_file(target), "producer": "krineon-sdk-freeze"}
        by_path[rel] = entry
        frozen_out.append(entry)
    campaign["frozenTargetArtifacts"] = [by_path[k] for k in sorted(by_path)]
    json_write(campaign_path, campaign)
    print(json.dumps({"frozen": frozen_out}, indent=2))
    return 0


def submit_task(args: argparse.Namespace) -> int:
    """Concise task submission helper that auto-populates boilerplate taskResult fields."""
    root = campaign_root(args.campaign)
    payload = {
        "taskResult": {
            "tier": "explore",
            "taskId": args.task_id,
            "summary": args.summary,
            "conclusion": args.conclusion,
            "searchedSurface": args.surface or [args.task_id],
            "sourceReferences": args.source_ref or ["exploratory-pass"],
            "evidence": args.evidence or ["campaign.json"],
            "hypotheses": [],
            "nextTasks": [],
            "analysisProvenance": {
                "firstPrinciplesOnly": True,
                "changelogUsed": False,
                "gitHistoryUsed": False,
                "advisoryMiningUsed": False,
                "patchedVersionDiffUsed": False,
                "internetPatchDiffUsed": False,
            },
        }
    }
    submission_dir = root / "evidence" / "sdk-submissions"
    submission_dir.mkdir(parents=True, exist_ok=True)
    result_path = submission_dir / f"{args.task_id}-{uuid.uuid4().hex[:8]}.json"
    json_write(result_path, payload)
    idem = args.idempotency_key or f"{args.task_id}-{args.worker_id}-explore"
    completed = subprocess.run(
        [
            sys.executable,
            str(RESEARCH_HARNESS),
            "submit",
            str(root),
            args.worker_id,
            args.task_id,
            "--lease-token",
            args.lease_token,
            "--result",
            str(result_path),
            "--idempotency-key",
            idem,
            "--outcome",
            args.outcome,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"task submission failed: {completed.stderr.strip()}")
    print(json.dumps({"submitted": True, "taskId": args.task_id, "output": completed.stdout.strip()}, indent=2))
    return 0


def find_query_database(root: Path, explicit: Path | None) -> Path:
    if explicit:
        value = explicit.expanduser().resolve()
        if not value.is_file():
            raise RuntimeError(f"query database is absent: {value}")
        return value
    values = sorted(
        (root / "tools" / "static").glob("**/*cpg-index.sqlite"),
        key=lambda path: path.stat().st_mtime,
    )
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
    record = {
        "schemaVersion": 1,
        "producer": "krineon-sdk",
        "id": identifier,
        "createdAt": utc_now(),
        "database": str(query_db) if query_db else None,
        "databaseSha256": sha256_file(query_db) if query_db else None,
        "joernEndpoint": args.joern_endpoint,
        "campaignBinding": campaign_binding(root),
        "result": result,
    }
    path = root / "evidence" / "code-queries" / f"{identifier}.json"
    json_write(path, record)
    with database(root) as connection:
        connection.execute(
            "INSERT INTO sdk_code_queries VALUES(?,?,?,?,?,?)",
            (
                identifier,
                record["createdAt"],
                args.kind,
                args.target,
                str(query_db or args.joern_endpoint),
                path.relative_to(root).as_posix(),
            ),
        )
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
    table_map = {
        "observations": "sdk_observations",
        "hypotheses": "sdk_hypotheses",
        "executions": "sdk_executions",
        "code_queries": "sdk_code_queries",
        "probes": "sdk_probes",
    }
    counts = {name: 0 for name in table_map}
    if (root / "orchestration.db").is_file() or (root / "tools" / "coordinator.db").is_file():
        with database(root) as connection:
            for name, table in table_map.items():
                counts[name] = int(connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
    indexes = (
        sorted((root / "tools" / "static").glob("**/*cpg-index.sqlite"))
        if (root / "tools" / "static").is_dir()
        else []
    )
    leads_path = root / "tools" / "static-leads.json"
    lead_count = 0
    if leads_path.is_file():
        leads = json.loads(leads_path.read_text(encoding="utf-8"))
        lead_count = len(leads.get("leads", [])) if isinstance(leads, dict) else 0
    print(
        json.dumps(
            {
                "campaign": str(root),
                "database": "orchestration.db",
                "binding": campaign_binding(root),
                "coordinator": counts,
                "queryIndexCount": len(indexes),
                "staticLeadCount": lead_count,
            },
            indent=2,
        )
    )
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
    value = public_authority(root)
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
    frozen = {
        str(item.get("path")): str(item.get("sha256"))
        for item in campaign.get("frozenTargetArtifacts", [])
        if isinstance(item, dict)
    }
    for value in target_paths:
        path = safe_path(root, value)
        if not path.is_file() or frozen.get(value) != sha256_file(path):
            raise RuntimeError(f"target is not coordinator-frozen at its current hash: {value}")
    control = authority(root)
    finding_id = args.finding_id or ("experiment-" + uuid.uuid4().hex[:12])
    identifier = "HYP-" + uuid.uuid4().hex[:20]
    recipe = {
        "schemaVersion": 1,
        "findingId": finding_id,
        "mechanism": args.mechanism,
        "createdAt": utc_now(),
        "targetArtifacts": target_paths,
        "campaignBinding": campaign_binding(root),
        "subjectArtifact": args.subject_artifact,
        "subjectArgvIndex": args.subject_argv_index,
        "cases": [
            load_case(args.baseline, "baseline"),
            load_case(args.negative, "negative"),
            load_case(args.positive, "positive"),
        ],
    }
    recipe_path = root / "evidence" / "recipes" / f"{identifier}.json"
    json_write(recipe_path, recipe)
    signature = recipe_path.with_suffix(".sig")
    signing = sign_control_file(root, recipe_path, signature)
    with database(root) as connection:
        connection.execute(
            "INSERT INTO sdk_hypotheses VALUES(?,?,?,?,?,?,?)",
            (
                identifier,
                finding_id,
                recipe["createdAt"],
                args.mechanism,
                recipe_path.relative_to(root).as_posix(),
                sha256_file(recipe_path),
                signature.relative_to(root).as_posix(),
            ),
        )
    print(
        json.dumps(
            {
                "id": identifier,
                "findingId": finding_id,
                "recipe": recipe_path.relative_to(root).as_posix(),
                "recipeSha256": sha256_file(recipe_path),
                "signature": signature.relative_to(root).as_posix(),
                "signingTrustBoundary": signing["trustBoundary"],
            },
            indent=2,
        )
    )
    return 0


def hypothesis(root: Path, identifier: str) -> dict[str, Any]:
    with database(root) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM sdk_hypotheses WHERE id=? OR finding_id=? ORDER BY created_at DESC LIMIT 1",
            (identifier, identifier),
        ).fetchone()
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
    worker_id = args.worker_id or ("reviewer-sdk" if replay else "coordinator")
    role = args.role or ("reviewer" if replay else "coordinator")
    approval = {
        "schemaVersion": 1,
        "producer": "krineon-coordinator",
        "taskId": recipe["findingId"],
        "workerId": worker_id,
        "role": role,
        "approvedAt": utc_now(),
        "recipe": {"path": recipe_path.relative_to(root).as_posix(), "sha256": sha256_file(recipe_path)},
        "subjectArtifact": recipe["subjectArtifact"],
        "subjectArgvIndex": recipe["subjectArgvIndex"],
        "targetArtifacts": [
            {"path": value, "sha256": sha256_file(safe_path(root, value))}
            for value in recipe["targetArtifacts"]
        ],
        "repetitions": args.repetitions,
        "caseTimeoutSeconds": args.timeout,
    }
    json_write(approval_path, approval)
    approval_signature = approval_path.with_suffix(".sig")
    approval_signing = sign_control_file(root, approval_path, approval_signature)
    runner_command = [
            sys.executable,
            str(REALITY_RUNNER),
            str(root),
            recipe["findingId"],
            "--recipe",
            recipe_path.relative_to(root).as_posix(),
            "--worker-id",
            worker_id,
            "--role",
            role,
            "--repetitions",
            str(args.repetitions),
            "--timeout",
            str(args.timeout),
        ]
    if any(
        isinstance(assertion, dict) and assertion.get("kind") == "controlled-pc"
        for case in recipe.get("cases", [])
        if isinstance(case, dict)
        for assertion in case.get("assertions", [])
        if isinstance(case.get("assertions"), list)
    ):
        runner_command.extend(["--challenge-bytes", "8"])
    completed = subprocess.run(
        runner_command,
        check=False,
        capture_output=True,
        text=True,
        timeout=(3 * args.repetitions * args.timeout) + 30,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"controlled experiment failed: {completed.stderr[-2000:]}")
    output = json.loads(completed.stdout)
    attestation_path = safe_path(root, output["attestation"])
    validation = validate_attestation(
        root,
        attestation_path,
        expected_finding_id=recipe["findingId"],
        expected_worker_id=worker_id,
        expected_role=role,
    )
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
        "schemaVersion": 1,
        "producer": "krineon-controlled-runner",
        "taskId": recipe["findingId"],
        "observedAt": utc_now(),
        "approval": {
            "path": approval_path.relative_to(root).as_posix(),
            "sha256": sha256_file(approval_path),
            "signature": approval_signature.relative_to(root).as_posix(),
            "signatureSha256": sha256_file(approval_signature),
        },
        "attestation": {
            "path": attestation_path.relative_to(root).as_posix(),
            "sha256": sha256_file(attestation_path),
        },
        "rawArtifacts": sorted(raw_artifacts, key=lambda item: item["path"]),
        "approvalSigningTrustBoundary": approval_signing["trustBoundary"],
    }
    json_write(observation_path, observation)
    observation_signature = observation_path.with_suffix(".sig")
    observation_signing = sign_control_file(root, observation_path, observation_signature)
    verification = verify_controlled_observation(root, observation_path, observation_signature)
    if not verification["passed"]:
        raise RuntimeError(
            "controlled observation verification failed: " + ", ".join(verification["errors"])
        )
    execution_id = "RUN-" + uuid.uuid4().hex[:20]
    with database(root) as connection:
        connection.execute(
            "INSERT INTO sdk_executions VALUES(?,?,?,?,?,?,?)",
            (
                execution_id,
                hypothesis_record["id"],
                utc_now(),
                int(replay),
                observation_path.relative_to(root).as_posix(),
                sha256_file(observation_path),
                1,
            ),
        )
    print(
        json.dumps(
            {
                "id": execution_id,
                "passed": True,
                "replay": replay,
                "workerId": worker_id,
                "role": role,
                "observation": observation_path.relative_to(root).as_posix(),
                "attestation": attestation_path.relative_to(root).as_posix(),
                "signingTrustBoundary": observation_signing["trustBoundary"],
            },
            indent=2,
        )
    )
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    root.add_argument("--campaign", type=Path, default=Path.cwd())
    root.add_argument("--compact", action="store_true", help="emit token-efficient single-line JSON output")
    sub = root.add_subparsers(dest="command", required=True)

    item = sub.add_parser("quickstart")
    item.add_argument("--profile")
    item.add_argument("--checkout", type=Path)
    item.add_argument("--repo")
    item.add_argument("--commit")
    item.add_argument("--url")
    item.add_argument("--guidelines", type=Path)
    item.add_argument("--confirm-local-lab", action="store_true")
    item.set_defaults(func=quickstart)

    item = sub.add_parser("probe")
    item.add_argument("--claim", required=True)
    item.add_argument("--mechanism", default="")
    item.add_argument("--http-url")
    item.add_argument("--method", default="GET")
    item.add_argument("--header", action="append", default=[])
    item.add_argument("--data")
    item.add_argument("--cwd", type=Path)
    item.add_argument("--timeout", type=float, default=15.0)
    item.add_argument("command", nargs=argparse.REMAINDER)
    item.set_defaults(func=probe)

    item = sub.add_parser("build")
    item.add_argument("--source", required=True, type=Path)
    item.add_argument("--name")
    item.add_argument("--target")
    item.add_argument("--build-system", default="auto")
    item.add_argument("--compiler")
    item.add_argument("--extract-bitcode", action="store_true")
    item.add_argument("--no-sanitizers", action="store_true")
    item.add_argument("--timeout", type=int, default=300)
    item.set_defaults(func=build_target)

    item = sub.add_parser("synthesize-harness")
    item.add_argument("--source-root", required=True, type=Path)
    item.add_argument("--source-file", required=True)
    item.add_argument("--kind", default="libfuzzer-fdp")
    item.add_argument("--function")
    item.add_argument("--class", dest="target_class")
    item.add_argument("--id")
    item.add_argument("--frozen-manifest", type=Path)
    item.add_argument("--repair", action="store_true", default=True)
    item.add_argument("--no-repair", action="store_false", dest="repair")
    item.add_argument("--max-iterations", type=int, default=6)
    item.add_argument("--repair-agent-cmd")
    item.set_defaults(func=synthesize_harness_cmd)

    item = sub.add_parser("hunt")
    item.add_argument("--source", required=True, type=Path)
    item.add_argument("--source-file")
    item.add_argument("--function")
    item.add_argument("--max-targets", type=int, default=2)
    item.add_argument("--fuzz-seconds", type=int, default=6)
    item.add_argument("--max-repair-iterations", type=int, default=5)
    item.add_argument("--always-smt-refine", action="store_true")
    item.set_defaults(func=hunt_cmd)

    item = sub.add_parser("hunt-variants")
    item.add_argument("--source", required=True, type=Path)
    item.add_argument("--pattern", required=True)
    item.add_argument("--seed-file")
    item.add_argument("--seed-line", type=int)
    item.add_argument("--seed-code", default="")
    item.add_argument("--max-variants", type=int, default=50)
    item.set_defaults(func=hunt_variants_cmd)

    item = sub.add_parser("verify-patch")
    item.add_argument("--source", required=True, type=Path)
    item.add_argument("--patch", required=True, type=Path)
    item.add_argument("--build-command-json", required=True)
    item.add_argument("--repro-command-json", required=True)
    item.add_argument("--test-command-json")
    item.add_argument("--timeout", type=int, default=120)
    item.set_defaults(func=verify_patch_cmd)

    item = sub.add_parser("audit-binary")
    item.add_argument("binary", type=Path)
    item.add_argument("--output", type=Path)
    item.set_defaults(func=audit_binary_cmd)

    item = sub.add_parser("benchmark")
    item.add_argument("--suite", type=Path)
    item.add_argument("--case", action="append")
    item.add_argument("--output", type=Path)
    item.set_defaults(func=benchmark_cmd)

    item = sub.add_parser(
        "install-tools",
        help="preview or install Krineon helper tools (dry-run by default; pass --apply to execute)",
    )
    item.add_argument("--tier", action="append", choices=("core", "python", "static", "web", "kernel", "rust", "all"))
    item.add_argument("--tool", action="append")
    item.add_argument("--venv", type=Path)
    item.add_argument("--tools-dir", type=Path)
    item.add_argument("--apply", action="store_true")
    item.add_argument("--no-sudo", action="store_true")
    item.add_argument("--force", action="store_true")
    item.add_argument("--fail-fast", action="store_true")
    item.add_argument("--no-verify", action="store_true")
    item.add_argument("--timeout", type=int, default=900)
    item.add_argument("--script-out", type=Path)
    item.add_argument("--inventory-out", type=Path)
    item.add_argument("--json", action="store_true")
    item.set_defaults(func=install_tools_cmd)

    item = sub.add_parser("client-info", help="detect active Codex/OpenCode/OMP/Antigravity runtime and skill links")
    item.set_defaults(func=client_info_cmd)

    item = sub.add_parser(
        "setup-clients",
        help="preview or link Krineon into Codex, OpenCode, OMP, and Antigravity skill directories",
    )
    item.add_argument("--client", action="append", choices=("codex", "opencode", "omp", "antigravity", "all"))
    item.add_argument("--apply", action="store_true")
    item.add_argument("--force", action="store_true")
    item.add_argument("--home", type=Path)
    item.add_argument("--codex-home", type=Path)
    item.set_defaults(func=setup_clients_cmd)

    item = sub.add_parser(
        "worker-packet",
        help="emit a compact native spawn/task/subagent dispatch packet for Codex, OpenCode, OMP, or Antigravity",
    )
    item.add_argument("--client", default="auto", choices=("auto", "codex", "opencode", "omp", "antigravity"))
    item.add_argument("--task-id")
    item.add_argument("--role", default="originator", choices=("originator", "reviewer"))
    item.add_argument("--worker-id")
    item.add_argument("--workspace", type=Path)
    item.add_argument("--finding-id")
    item.set_defaults(func=worker_packet_cmd)

    item = sub.add_parser(
        "register-self",
        help="auto-register this Codex/OpenCode/OMP/Antigravity worker session and optionally claim a task",
    )
    item.add_argument("--worker-id")
    item.add_argument("--agent-identity")
    item.add_argument("--role", default="originator", choices=("originator", "reviewer"))
    item.add_argument("--claim-task")
    item.set_defaults(func=register_self_cmd)

    item = sub.add_parser("freeze")
    item.add_argument("artifacts", nargs="+")
    item.set_defaults(func=freeze)

    item = sub.add_parser("submit-task")
    item.add_argument("--task-id", required=True)
    item.add_argument("--worker-id", required=True)
    item.add_argument("--lease-token", required=True)
    item.add_argument("--summary", required=True)
    item.add_argument("--conclusion", required=True)
    item.add_argument("--surface", action="append", default=[])
    item.add_argument("--source-ref", action="append", default=[])
    item.add_argument("--evidence", action="append", default=[])
    item.add_argument("--outcome", default="completed", choices=("completed", "blocked", "failed"))
    item.add_argument("--idempotency-key")
    item.set_defaults(func=submit_task)

    item = sub.add_parser("observe")
    item.add_argument("--kind", required=True)
    item.add_argument("--source", required=True)
    item.add_argument("--claim", required=True)
    item.set_defaults(func=observe)

    item = sub.add_parser("query-code")
    item.add_argument(
        "--kind",
        required=True,
        choices=(
            "slice",
            "callers",
            "callees",
            "aliases",
            "guards",
            "paired-consumers",
            "integer-narrowing",
        ),
    )
    item.add_argument("--target", required=True)
    item.add_argument("--database", type=Path)
    item.add_argument("--joern-endpoint")
    item.add_argument("--depth", type=int, default=6)
    item.set_defaults(func=query_code)

    item = sub.add_parser("index-code")
    item.add_argument("--input", required=True, type=Path)
    item.add_argument("--database", type=Path)
    item.add_argument("--provider", default="generic-cpg")
    item.set_defaults(func=index_code)

    item = sub.add_parser("hypothesize")
    item.add_argument("--mechanism", required=True)
    item.add_argument("--baseline", required=True)
    item.add_argument("--negative", required=True)
    item.add_argument("--positive", required=True)
    item.add_argument("--target-artifact", action="append", required=True)
    item.add_argument("--subject-artifact", required=True)
    item.add_argument("--subject-argv-index", type=int, default=0)
    item.add_argument("--finding-id")
    item.set_defaults(func=hypothesize)

    for name, replay in (("run-experiment", False), ("replay", True)):
        item = sub.add_parser(name)
        item.add_argument("id")
        item.add_argument("--repetitions", type=int, default=1)
        item.add_argument("--timeout", type=float, default=10.0)
        item.add_argument("--worker-id")
        item.add_argument("--role")
        item.set_defaults(func=lambda args, replay=replay: execute(args, replay=replay))

    item = sub.add_parser("status")
    item.set_defaults(func=status)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if not args.compact:
            return args.func(args)
        # Compact is a global output contract, including commands that delegate
        # to older helpers which still emit pretty JSON.
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = args.func(args)
        raw = output.getvalue().strip()
        if raw:
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                value = {"output": raw}
            print(json.dumps(value, separators=(",", ":")))
        return result
    except (
        OSError,
        ValueError,
        RuntimeError,
        json.JSONDecodeError,
        sqlite3.Error,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
