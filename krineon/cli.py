"""Unified Krineon CLI (`init`, `prepass`, `hunt`, `verify`, `suppress`, `export`).

Preserves `--compact` single-line JSON output across Codex, OpenCode, OMP, and
Antigravity while operating exclusively on the single CAS + 4-table DAG store
and clean-room Proof Kernel.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from krineon.benchmarks import run_blind_benchmark
from krineon.discovery import (
    SUPPORTED_ECOSYSTEMS,
    cleanroom_search,
    hydrate_dependencies,
    isolate_checkout,
    list_cleanroom_files,
    load_hydrated_build_env,
    prune_campaign,
    run_budgeted_hunt,
    run_composition_analysis,
    run_prepass,
    run_repair_bundle,
    verify_isolated_checkout,
)
from krineon.export import export_markdown, export_sarif
from krineon.kernel import (
    IngressSpec,
    KernelError,
    OracleId,
    PolicySignOff,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    VerifyAttestClient,
    evaluate_promotion,
)
from krineon.store import (
    CampaignStore,
    find_active_suppression,
    hash_source_snippet,
)

_MANIFEST_FILENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Cargo.lock",
        "go.sum",
        "poetry.lock",
        "requirements.txt",
        "pyproject.toml",
        "CMakeLists.txt",
        "Makefile",
    }
)


def _emit(payload: Any, *, compact: bool) -> None:
    if isinstance(payload, str):
        print(payload, end="" if payload.endswith("\n") else "\n")
        return
    if compact:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    else:
        print(json.dumps(payload, indent=2, sort_keys=True))


def _campaign_dir(args: argparse.Namespace) -> Path:
    raw = getattr(args, "campaign", None) or os.environ.get("KRINEON_CAMPAIGN")
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.cwd() / ".krineon-campaign").resolve()


def _kernel_state_dir(args: argparse.Namespace, campaign: Path) -> Path:
    if getattr(args, "state_dir", None):
        return Path(args.state_dir).expanduser().resolve()
    return campaign / "store" / "verifier"


def _cmd_init(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        meta_path = campaign / "campaign.json"
        meta = {
            "schemaVersion": 2,
            "target": args.target or campaign.name,
            "mode": "local-lab" if args.confirm_local_lab else "source",
            "source": str(Path(args.source).expanduser().resolve()) if args.source else "",
            "revision": args.revision or "",
            "commit": args.revision or "",
            "authorization": {
                "confirmed": bool(args.confirm_local_lab),
                "allowedEnvironment": "local-lab" if args.confirm_local_lab else "",
                "basis": "local-lab" if args.confirm_local_lab else "pending",
            },
        }
        meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        out = store.summary()
        out["target"] = meta["target"]
    _emit(out, compact=args.compact)
    return 0


def _parse_build_env_pairs(pairs: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in pairs or []:
        if "=" not in item:
            raise ValueError(f"--build-env must be KEY=VALUE, got {item!r}")
        key, val = item.split("=", 1)
        parsed[key.strip()] = val
    return parsed


def _cmd_hydrate_deps(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve()
    with CampaignStore(campaign) as store:
        result = hydrate_dependencies(
            store,
            source_root,
            ecosystems=list(args.ecosystem or []) or None,
            mode=str(args.mode),
            cache_dir=Path(args.cache_dir).expanduser().resolve() if args.cache_dir else None,
            apply=bool(args.apply),
            timeout_seconds=int(args.timeout),
        )
    _emit(result, compact=args.compact)
    if args.apply and not result.get("ok"):
        return 1
    return 0


def _cmd_isolate_checkout(args: argparse.Namespace) -> int:
    if args.verify:
        target = Path(args.dest or args.source).expanduser().resolve()
        result = verify_isolated_checkout(
            target,
            manifest_path=Path(args.manifest).expanduser().resolve() if args.manifest else None,
        )
        _emit(result, compact=args.compact)
        return 0 if result.get("clean") else 1

    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve()
    with CampaignStore(campaign) as store:
        result = isolate_checkout(
            store,
            source_root,
            revision=str(args.revision or "HEAD"),
            mode=str(args.mode),
            dest_dir=Path(args.dest).expanduser().resolve() if args.dest else None,
            strip_excluded=not bool(args.keep_excluded),
        )
    _emit(result, compact=args.compact)
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    source_root = Path(args.source).expanduser().resolve()
    globs = list(args.glob or []) or None
    if args.files_only:
        result = list_cleanroom_files(
            source_root,
            globs=globs,
            include_markdown=bool(args.include_markdown),
            max_files=int(args.max_matches),
        )
        _emit(result, compact=args.compact)
        return 0
    pattern = args.pattern or args.pattern_pos
    if not pattern:
        raise ValueError("search requires --pattern (or positional pattern) unless --files-only is set")
    result = cleanroom_search(
        source_root,
        pattern,
        globs=globs,
        case_sensitive=not bool(args.ignore_case),
        literal=bool(args.literal),
        max_matches=int(args.max_matches),
        include_markdown=bool(args.include_markdown),
    )
    _emit(result, compact=args.compact)
    return 0


def _cmd_register_target(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    state_dir = _kernel_state_dir(args, campaign)
    kernel = ProofKernel(state_dir)

    hydrated_env: dict[str, str] = {}
    if getattr(args, "use_hydrated_env", False):
        with CampaignStore(campaign) as store:
            hydrated_env = load_hydrated_build_env(store)
    cli_build_env = _parse_build_env_pairs(getattr(args, "build_env", None))

    if args.spec_json:
        raw = json.loads(Path(args.spec_json).read_text(encoding="utf-8"))
        if hydrated_env or cli_build_env or getattr(args, "build_timeout", None) is not None:
            meta = dict(raw.get("metadata") or {})
            merged_env = dict(hydrated_env)
            if isinstance(meta.get("buildEnv"), dict):
                merged_env.update(meta["buildEnv"])
            merged_env.update(cli_build_env)
            if merged_env:
                meta["buildEnv"] = merged_env
            if getattr(args, "build_timeout", None) is not None:
                meta["buildTimeoutSeconds"] = int(args.build_timeout)
            raw["metadata"] = meta
        spec = TargetSpec.from_dict(raw)
    else:
        if not args.spec_id or not args.source or not args.revision:
            raise ValueError("register-target requires --spec-json or (--spec-id, --source, --revision)")
        baseline = Path(args.baseline).read_bytes() if args.baseline else b"ok\n"
        meta: dict[str, Any] = {}
        merged_env = {**hydrated_env, **cli_build_env}
        if merged_env:
            meta["buildEnv"] = merged_env
        if getattr(args, "build_timeout", None) is not None:
            meta["buildTimeoutSeconds"] = int(args.build_timeout)
        spec = TargetSpec(
            spec_id=args.spec_id,
            kind=TargetKind(args.kind),
            source_uri=args.source,
            revision=args.revision,
            ingress=IngressSpec(
                kind=args.ingress,
                argv=tuple(args.entrypoint_argv or ()),
                custom_harness=bool(args.custom_harness),
                requires_untrusted_code=bool(args.requires_untrusted_code),
                dev_server_only=bool(args.dev_server_only),
            ),
            build_command=tuple(args.build_cmd or ()),
            test_command=tuple(args.test_cmd or ()),
            benign_baseline=baseline,
            pinned_test_paths=tuple(args.pinned_test_path or ()),
            metadata=meta,
        )

    spec_sha = kernel.registry.register(spec)
    preflight: dict[str, Any] | None = None
    if getattr(args, "verify_baseline", False):
        preflight = kernel.verify_target_baseline(
            spec.spec_id,
            run_tests=bool(getattr(args, "run_tests", False)),
            expected_spec_sha256=spec_sha,
        )
        if not preflight.get("ok"):
            # Roll back unbuildable/broken spec registration so broken targets are never pinned
            spec_file = kernel.registry.targets_dir / f"{spec.spec_id}.json"
            spec_file.unlink(missing_ok=True)
            _emit(
                {
                    "specId": spec.spec_id,
                    "registered": False,
                    "preflight": preflight,
                },
                compact=args.compact,
            )
            return 1
    with CampaignStore(campaign) as store:
        blob_sha = store.put_blob(
            json.dumps(spec.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8"),
            media_type="application/json",
        )
        spec_node_id = f"SPEC-{spec.spec_id}"
        store.upsert_node(
            spec_node_id,
            "target_spec",
            fingerprint=spec_sha,
            payload={"specId": spec.spec_id, "kind": spec.kind.value, "proofTier": spec.compute_proof_tier().value},
            blob_sha256=blob_sha,
        )
        for chk in store.conn.execute("SELECT id FROM nodes WHERE kind = 'isolated_checkout'").fetchall():
            store.link_if_exists(spec_node_id, str(chk[0]), "uses_checkout")
        for dep in store.conn.execute("SELECT id FROM nodes WHERE kind = 'dependency_cache'").fetchall():
            store.link_if_exists(spec_node_id, str(dep[0]), "uses_deps")
    out_doc: dict[str, Any] = {
        "specId": spec.spec_id,
        "specSha256": spec_sha,
        "proofTier": spec.compute_proof_tier().value,
        "buildEnvKeys": sorted((spec.metadata.get("buildEnv") or {}).keys()),
        "stateDir": str(state_dir),
    }
    if preflight is not None:
        out_doc["preflight"] = preflight
    _emit(out_doc, compact=args.compact)
    return 0


def _parse_kv_pairs(pairs: list[str] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in pairs or []:
        if "=" not in item:
            raise ValueError(f"expected KEY=VALUE, got: {item!r}")
        k, v = item.split("=", 1)
        k = k.strip()
        v_str = v.strip()
        if v_str.lower() == "true":
            out[k] = True
        elif v_str.lower() == "false":
            out[k] = False
        else:
            out[k] = v_str
    return out


def _cmd_record_lead(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        node = store.record_lead(
            title=args.title,
            summary=args.summary,
            severity=args.severity,
            confidence=args.confidence,
            file_path=args.file_path or "",
            start_line=args.start_line,
            oracle_hint=args.oracle or "",
            blocker=args.blocker or "",
            spec_id=args.spec_id or "",
            author=args.author or "worker",
            evidence_digests=list(args.evidence_sha256 or []),
            demonstrated_facts=list(args.fact or []),
            deployment_assumptions=list(args.assumption or []),
            matched_controls=_parse_kv_pairs(args.control),
        )
    _emit(node, compact=args.compact)
    return 0


def _cmd_compose(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve()
    with CampaignStore(campaign) as store:
        summary = run_composition_analysis(
            store,
            source_root,
            max_files=int(args.max_files),
        )
    _emit(summary, compact=args.compact)
    return 0


def _cmd_prune(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    result = prune_campaign(
        campaign,
        apply=bool(args.apply),
        include_deps=bool(args.include_deps),
    )
    _emit(result, compact=args.compact)
    return 0 if not result.get("failed") else 1


def _cmd_prepass(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve()
    with CampaignStore(campaign) as store:
        summary = run_prepass(
            store,
            source_root,
            enable_external_scanners=not bool(args.offline_only),
        )
    _emit(summary, compact=args.compact)
    return 0


def _cmd_hunt(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    state_dir = _kernel_state_dir(args, campaign)
    kernel = ProofKernel(state_dir)

    spec_ids = list(args.spec_id or [])
    if spec_ids:
        with CampaignStore(campaign) as store:
            result = run_budgeted_hunt(
                store,
                kernel,
                spec_ids,
                oracle_id=OracleId(args.oracle),
                budget_minutes=float(args.budget_minutes),
                max_rounds=int(args.max_rounds),
                require_sandbox=None,
            )
        _emit(result, compact=args.compact)
        return 0

    if not args.source:
        raise ValueError("hunt requires --spec-id (compiler-native budgeted hunt) or --source")
    source_root = Path(args.source).expanduser().resolve()
    with CampaignStore(campaign) as store:
        summary = run_prepass(store, source_root)
    summary["stage"] = "hunt"
    _emit(summary, compact=args.compact)
    return 0


def _cmd_repair(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    state_dir = _kernel_state_dir(args, campaign)
    kernel = ProofKernel(state_dir, timeout_seconds=float(args.timeout))
    with CampaignStore(campaign) as store:
        result = run_repair_bundle(
            store,
            kernel,
            spec_id=args.spec_id,
            oracle_id=OracleId(args.oracle),
            witness_bytes=Path(args.witness).read_bytes(),
            patch_bytes=Path(args.patch).read_bytes(),
            source_root=Path(args.source).expanduser().resolve() if args.source else None,
            output_dir=Path(args.output_dir).expanduser().resolve() if args.output_dir else None,
            file_path=str(args.file_path or ""),
            start_line=int(args.start_line) if args.start_line is not None else None,
            repetitions=int(args.repetitions),
            require_sandbox=None,
        )
    _emit(result, compact=args.compact)
    return 0 if result.get("patchVerified") else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    scorecard = run_blind_benchmark(budget_seconds=float(args.budget_seconds))
    if args.output:
        dest = Path(args.output).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(scorecard, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _emit(scorecard, compact=args.compact)
    summary = scorecard["summary"]
    return 0 if (summary["casesFailed"] == 0 and summary["falsePromotions"] == 0) else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    oracle = OracleId(args.oracle)
    witness_bytes = Path(args.witness).read_bytes()
    patch_bytes = Path(args.patch).read_bytes() if args.patch else None
    socket_path = args.socket or (
        Path(os.environ["KRINEON_VERIFIER_SOCKET"])
        if os.environ.get("KRINEON_VERIFIER_SOCKET")
        else None
    )

    if socket_path is not None:
        client = VerifyAttestClient(Path(socket_path))
        receipt = client.verify(
            args.spec_id,
            oracle,
            witness_bytes,
            patch_diff=patch_bytes,
            expected_spec_sha256=args.expected_spec_sha256,
            repetitions=int(args.repetitions),
            requires_untrusted_code=bool(args.requires_untrusted_code),
            dev_server_only=bool(args.dev_server_only),
            notes=str(args.policy_notes or ""),
        )
    else:
        state_dir = _kernel_state_dir(args, campaign)
        kernel = ProofKernel(state_dir, timeout_seconds=float(args.timeout))
        receipt = kernel.verify(
            args.spec_id,
            oracle,
            witness_bytes,
            patch_diff=patch_bytes,
            expected_spec_sha256=args.expected_spec_sha256,
            repetitions=int(args.repetitions),
            requires_untrusted_code=bool(args.requires_untrusted_code),
            dev_server_only=bool(args.dev_server_only),
            notes=str(args.policy_notes or ""),
        ).to_dict()

    with CampaignStore(campaign) as store:
        verdict_row = store.record_receipt(
            receipt,
            file_path=str(args.file_path or ""),
            start_line=int(args.start_line) if args.start_line is not None else None,
        )

    output: dict[str, Any] = dict(receipt)
    output["verdictId"] = verdict_row["id"]
    if args.policy_reviewer and args.policy_severity:
        policy = PolicySignOff(
            derivation_sha256=str(receipt.get("derivationSha256") or ""),
            reviewer_id=args.policy_reviewer,
            severity=args.policy_severity,
            program_scope_confirmed=bool(args.confirm_scope),
            notes=str(args.policy_notes or ""),
            allow_non_stock_tier=bool(args.allow_non_stock_tier),
            requires_untrusted_code=bool(args.requires_untrusted_code),
            dev_server_only=bool(args.dev_server_only),
            demonstrated_facts=tuple(args.policy_fact or ()),
            deployment_assumptions=tuple(args.policy_assumption or ()),
        )
        output["promotion"] = evaluate_promotion(receipt, policy)

    _emit(output, compact=args.compact)
    return 0 if receipt.get("status") == VerdictStatus.CONFIRMED.value else 1


def _cmd_suppress(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(campaign) as store:
        if args.list_only:
            items = store.list_suppressions(source_root=source_root)
            _emit({"suppressions": items}, compact=args.compact)
            return 0
        if not args.oracle or not args.file_path or not args.justification:
            raise ValueError("suppress requires --oracle, --file-path, and --justification (or --list)")
        node = store.suppress(
            oracle_id=args.oracle,
            file_path=args.file_path,
            justification=args.justification,
            source_root=source_root,
            snippet_sha256=args.snippet_sha256,
            start_line=args.start_line,
            end_line=args.end_line,
            author=args.author or "reviewer",
        )
    _emit(node, compact=args.compact)
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve() if args.source else None
    out_path = Path(args.output).expanduser().resolve() if args.output else None
    spec_ids = list(getattr(args, "spec_id", None) or []) or None
    dedup = False if getattr(args, "no_deduplicate", False) else None
    with CampaignStore(campaign) as store:
        if args.format == "sarif":
            doc = export_sarif(
                store,
                output_path=out_path,
                source_root=source_root,
                include_non_confirmed=bool(args.include_all),
                spec_ids=spec_ids,
                deduplicate=dedup,
            )
            if out_path is not None:
                _emit(
                    {
                        "format": "sarif",
                        "version": doc["version"],
                        "output": str(out_path),
                        "results": len(doc["runs"][0]["results"]),
                    },
                    compact=args.compact,
                )
            else:
                _emit(doc, compact=args.compact)
        else:
            md = export_markdown(
                store,
                output_path=out_path,
                source_root=source_root,
                include_non_confirmed=bool(args.include_all),
                spec_ids=spec_ids,
                deduplicate=dedup,
            )
            if out_path is not None:
                _emit(
                    {"format": "markdown", "output": str(out_path), "bytes": len(md.encode("utf-8"))},
                    compact=args.compact,
                )
            else:
                _emit(md, compact=False)
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        summary = store.summary()
    _emit(summary, compact=args.compact)
    return 0


def _cmd_client_info(args: argparse.Namespace) -> int:
    from krineon.runtime.client_runtime import detect_client_runtime

    _emit(detect_client_runtime(), compact=args.compact)
    return 0


def _cmd_setup_clients(args: argparse.Namespace) -> int:
    from krineon.runtime.client_runtime import inspect_or_setup_clients

    result = inspect_or_setup_clients(
        clients=args.client or ["all"],
        apply=bool(args.apply),
        force=bool(args.force),
        home=args.home,
        codex_home=args.codex_home,
    )
    _emit(result, compact=args.compact)
    return 0


def _cmd_install_tools(args: argparse.Namespace) -> int:
    from krineon.runtime.tool_installer import main as installer_main

    argv: list[str] = []
    for tier in args.tier or []:
        argv.extend(["--tier", tier])
    for tool in args.tool or []:
        argv.extend(["--tool", tool])
    if args.venv:
        argv.extend(["--venv", str(args.venv)])
    if args.tools_dir:
        argv.extend(["--tools-dir", str(args.tools_dir)])
    if args.apply:
        argv.append("--apply")
    if args.no_sudo:
        argv.append("--no-sudo")
    if args.force:
        argv.append("--force")
    if args.fail_fast:
        argv.append("--fail-fast")
    if args.no_verify:
        argv.append("--no-verify")
    if args.timeout:
        argv.extend(["--timeout", str(args.timeout)])
    if args.script_out:
        argv.extend(["--script-out", str(args.script_out)])
    if args.inventory_out:
        argv.extend(["--inventory-out", str(args.inventory_out)])
    if args.json or args.compact:
        argv.append("--json")
    return int(installer_main(argv) or 0)


def _cmd_freeze(_args: argparse.Namespace) -> int:
    raise RuntimeError(
        "worker-callable 'krineon freeze' is permanently retired; register immutable "
        "TargetSpecs inside the Verifier via 'krineon register-target'"
    )


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="krineon", description="Krineon Proof-Carrying Verification CLI")
    root.add_argument("--campaign", type=Path, help="campaign directory (single CAS + 4-table DAG store)")
    root.add_argument("--compact", action="store_true", help="emit single-line compact JSON")
    sub = root.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="initialize single-CAS + 4-table DAG campaign store")
    p_init.add_argument("--target", default="")
    p_init.add_argument("--source", default="")
    p_init.add_argument("--revision", default="")
    p_init.add_argument("--confirm-local-lab", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_reg = sub.add_parser("register-target", help="register an immutable TargetSpec in Verifier state")
    p_reg.add_argument("--spec-json", type=Path)
    p_reg.add_argument("--spec-id")
    p_reg.add_argument("--kind", default="git-build", choices=[k.value for k in TargetKind])
    p_reg.add_argument("--source")
    p_reg.add_argument("--revision")
    p_reg.add_argument("--ingress", default="stdin")
    p_reg.add_argument("--entrypoint-argv", nargs="*")
    p_reg.add_argument("--custom-harness", action="store_true")
    p_reg.add_argument("--requires-untrusted-code", action="store_true")
    p_reg.add_argument("--dev-server-only", action="store_true")
    p_reg.add_argument("--build-cmd", nargs="*")
    p_reg.add_argument("--test-cmd", nargs="*")
    p_reg.add_argument("--build-env", action="append", default=[], help="allowlisted build env var KEY=VALUE")
    p_reg.add_argument("--use-hydrated-env", action="store_true", help="merge buildEnv from hydrated campaign deps")
    p_reg.add_argument("--build-timeout", type=int, help="build timeout seconds (10-1800)")
    p_reg.add_argument("--verify-baseline", action="store_true", help="pre-flight build and benign baseline check before pinning")
    p_reg.add_argument("--run-tests", action="store_true", help="also run pinned test_command during --verify-baseline")
    p_reg.add_argument("--baseline", type=Path)
    p_reg.add_argument("--pinned-test-path", action="append", default=[])
    p_reg.add_argument("--state-dir", type=Path)
    p_reg.set_defaults(func=_cmd_register_target)

    p_hyd = sub.add_parser(
        "hydrate-deps",
        help="preview or run lockfile-pinned dependency hydration into campaign cache",
    )
    p_hyd.add_argument("--source", required=True, type=Path)
    p_hyd.add_argument("--ecosystem", action="append", choices=SUPPORTED_ECOSYSTEMS)
    p_hyd.add_argument("--mode", default="fetch", choices=("fetch", "vendor"))
    p_hyd.add_argument("--cache-dir", type=Path)
    p_hyd.add_argument("--apply", action="store_true")
    p_hyd.add_argument("--timeout", type=int, default=300)
    p_hyd.set_defaults(func=_cmd_hydrate_deps)

    p_iso = sub.add_parser(
        "isolate-checkout",
        help="materialize a read-only isolated target checkout (zero .git/ & stripped docs) or verify integrity",
    )
    p_iso.add_argument("--source", required=True, type=Path)
    p_iso.add_argument("--revision", default="HEAD")
    p_iso.add_argument("--mode", default="archive", choices=("archive", "worktree"))
    p_iso.add_argument("--dest", type=Path)
    p_iso.add_argument("--keep-excluded", action="store_true")
    p_iso.add_argument("--verify", action="store_true")
    p_iso.add_argument("--manifest", type=Path)
    p_iso.set_defaults(func=_cmd_isolate_checkout)

    p_srch = sub.add_parser(
        "search",
        help="first-principles repo search/file listing excluding .git/, docs/, CHANGELOG*, RELEASES*, README*, deny.toml",
    )
    p_srch.add_argument("pattern_pos", nargs="?", help="regex or literal search pattern")
    p_srch.add_argument("--source", required=True, type=Path)
    p_srch.add_argument("--pattern", help="regex or literal search pattern")
    p_srch.add_argument("--files-only", action="store_true")
    p_srch.add_argument("--glob", action="append", default=[])
    p_srch.add_argument("-i", "--ignore-case", action="store_true")
    p_srch.add_argument("-F", "--literal", action="store_true")
    p_srch.add_argument("--max-matches", type=int, default=200)
    p_srch.add_argument("--include-markdown", action="store_true")
    p_srch.set_defaults(func=_cmd_search)

    p_pre = sub.add_parser("prepass", help="run fast Stage-0 (<5s) manifest + structural pre-pass into the DAG")
    p_pre.add_argument("--source", required=True, type=Path)
    p_pre.add_argument("--offline-only", action="store_true")
    p_pre.set_defaults(func=_cmd_prepass)

    p_hunt = sub.add_parser("hunt", help="run stateless compiler-native budgeted discovery")
    p_hunt.add_argument("--spec-id", action="append", default=[])
    p_hunt.add_argument("--oracle", default="asan-fault", choices=[o.value for o in OracleId])
    p_hunt.add_argument("--budget-minutes", type=float, default=0.25)
    p_hunt.add_argument("--max-rounds", type=int, default=3)
    p_hunt.add_argument("--state-dir", type=Path)
    p_hunt.add_argument("--source", type=Path)
    p_hunt.add_argument("--timeout", type=int, default=60)
    p_hunt.set_defaults(func=_cmd_hunt)

    p_rep = sub.add_parser("repair", help="verify patch via ProofKernel, sweep sibling sites, and export SARIF/Markdown")
    p_rep.add_argument("--spec-id", required=True)
    p_rep.add_argument("--oracle", required=True, choices=[o.value for o in OracleId])
    p_rep.add_argument("--witness", required=True, type=Path)
    p_rep.add_argument("--patch", required=True, type=Path)
    p_rep.add_argument("--source", type=Path)
    p_rep.add_argument("--output-dir", type=Path)
    p_rep.add_argument("--state-dir", type=Path)
    p_rep.add_argument("--file-path", default="")
    p_rep.add_argument("--start-line", type=int)
    p_rep.add_argument("--repetitions", type=int, default=2)
    p_rep.add_argument("--timeout", type=float, default=15.0)
    p_rep.set_defaults(func=_cmd_repair)

    p_bench = sub.add_parser("benchmark", help="run blind multi-file ground-truth benchmark suite")
    p_bench.add_argument("--budget-seconds", type=float, default=8.0)
    p_bench.add_argument("--output", type=Path)
    p_bench.set_defaults(func=_cmd_benchmark)

    p_ver = sub.add_parser("verify", help="verify (TargetSpec, OracleId, Witness, Patch?) via ProofKernel")
    p_ver.add_argument("--spec-id", required=True)
    p_ver.add_argument("--oracle", required=True, choices=[o.value for o in OracleId])
    p_ver.add_argument("--witness", required=True, type=Path)
    p_ver.add_argument("--patch", type=Path)
    p_ver.add_argument("--state-dir", type=Path)
    p_ver.add_argument("--socket", type=Path)
    p_ver.add_argument("--expected-spec-sha256")
    p_ver.add_argument("--repetitions", type=int, default=2)
    p_ver.add_argument("--timeout", type=float, default=15.0)
    p_ver.add_argument("--file-path", default="")
    p_ver.add_argument("--start-line", type=int)
    p_ver.add_argument("--policy-reviewer")
    p_ver.add_argument("--policy-severity")
    p_ver.add_argument("--policy-notes", default="")
    p_ver.add_argument("--confirm-scope", action="store_true")
    p_ver.add_argument("--allow-non-stock-tier", action="store_true")
    p_ver.add_argument("--requires-untrusted-code", action="store_true")
    p_ver.add_argument("--dev-server-only", action="store_true")
    p_ver.add_argument("--policy-fact", action="append", default=[])
    p_ver.add_argument("--policy-assumption", action="append", default=[])
    p_ver.set_defaults(func=_cmd_verify)

    p_sup = sub.add_parser("suppress", help="record or inspect snippet-hashed cross-campaign suppressions")
    p_sup.add_argument("--list", dest="list_only", action="store_true")
    p_sup.add_argument("--oracle")
    p_sup.add_argument("--file-path")
    p_sup.add_argument("--justification")
    p_sup.add_argument("--source", type=Path)
    p_sup.add_argument("--snippet-sha256")
    p_sup.add_argument("--start-line", type=int)
    p_sup.add_argument("--end-line", type=int)
    p_sup.add_argument("--author", default="reviewer")
    p_sup.set_defaults(func=_cmd_suppress)

    p_exp = sub.add_parser("export", help="export SARIF 2.1.0 or Markdown report from canonical store")
    p_exp.add_argument("--format", default="sarif", choices=("sarif", "markdown"))
    p_exp.add_argument("--output", type=Path)
    p_exp.add_argument("--source", type=Path)
    p_exp.add_argument("--include-all", action="store_true")
    p_exp.add_argument("--spec-id", action="append", default=[])
    p_exp.add_argument("--no-deduplicate", action="store_true")
    p_exp.set_defaults(func=_cmd_export)

    p_st = sub.add_parser("status", help="summarize campaign DAG store, tables, and verdicts")
    p_st.set_defaults(func=_cmd_status)

    p_lead = sub.add_parser("record-lead", help="record a structured unverified/conditional security lead in store/krineon.db")
    p_lead.add_argument("--title", required=True)
    p_lead.add_argument("--summary", required=True)
    p_lead.add_argument("--severity", default="Medium", choices=("Critical", "High", "Medium", "Low", "Info"))
    p_lead.add_argument("--confidence", default="conditional", choices=("source-backed", "conditional", "partial-repro"))
    p_lead.add_argument("--file-path", default="")
    p_lead.add_argument("--start-line", type=int)
    p_lead.add_argument("--oracle", default="")
    p_lead.add_argument("--blocker", default="")
    p_lead.add_argument("--spec-id", default="")
    p_lead.add_argument("--author", default="worker")
    p_lead.add_argument("--evidence-sha256", action="append", default=[])
    p_lead.add_argument("--fact", action="append", default=[])
    p_lead.add_argument("--assumption", action="append", default=[])
    p_lead.add_argument("--control", action="append", default=[])
    p_lead.set_defaults(func=_cmd_record_lead)

    p_cmp = sub.add_parser("compose", help="build compositional control-plane attack graph (ingress, argv options, IPC, writers, systemd/configs)")
    p_cmp.add_argument("--source", required=True, type=Path)
    p_cmp.add_argument("--max-files", type=int, default=3000)
    p_cmp.set_defaults(func=_cmd_compose)

    p_prn = sub.add_parser("prune", help="preview or remove intermediate build caches and empty worker dirs")
    p_prn.add_argument("--apply", action="store_true")
    p_prn.add_argument("--include-deps", action="store_true")
    p_prn.set_defaults(func=_cmd_prune)

    p_ci = sub.add_parser("client-info", help="inspect active Codex/OpenCode/OMP/Antigravity runtime")
    p_ci.set_defaults(func=_cmd_client_info)

    p_sc = sub.add_parser("setup-clients", help="link skill into Codex, OpenCode, OMP, and Antigravity")
    p_sc.add_argument("--client", action="append", choices=("codex", "opencode", "omp", "antigravity", "all"))
    p_sc.add_argument("--apply", action="store_true")
    p_sc.add_argument("--force", action="store_true")
    p_sc.add_argument("--home", type=Path)
    p_sc.add_argument("--codex-home", type=Path)
    p_sc.set_defaults(func=_cmd_setup_clients)

    p_it = sub.add_parser("install-tools", help="preview or install Krineon helper tools")
    p_it.add_argument("--tier", action="append", choices=("core", "python", "static", "web", "kernel", "rust", "all"))
    p_it.add_argument("--tool", action="append")
    p_it.add_argument("--venv", type=Path)
    p_it.add_argument("--tools-dir", type=Path)
    p_it.add_argument("--apply", action="store_true")
    p_it.add_argument("--no-sudo", action="store_true")
    p_it.add_argument("--force", action="store_true")
    p_it.add_argument("--fail-fast", action="store_true")
    p_it.add_argument("--no-verify", action="store_true")
    p_it.add_argument("--timeout", type=int, default=900)
    p_it.add_argument("--script-out", type=Path)
    p_it.add_argument("--inventory-out", type=Path)
    p_it.add_argument("--json", action="store_true")
    p_it.set_defaults(func=_cmd_install_tools)

    p_frz = sub.add_parser("freeze", help="retired worker freeze command (fails closed)")
    p_frz.add_argument("artifacts", nargs="*")
    p_frz.set_defaults(func=_cmd_freeze)

    return root


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, RuntimeError, KernelError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
