"""Unified Krineon CLI (`init`, `prepass`, `hunt`, `verify`, `suppress`, `export`).

Preserves `--compact` single-line JSON output across Codex, OpenCode, OMP, and
Antigravity while operating exclusively on the single CAS + 4-table DAG store
and clean-room Proof Kernel.
"""

from __future__ import annotations

import argparse
import ast
import base64
import contextlib
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from krineon.benchmarks import run_blind_benchmark
from krineon.discovery import (
    CHALLENGE_VERDICTS,
    CPG_QUERY_KINDS,
    MODEL_CATEGORIES,
    NOTEBOOK_CATEGORIES,
    REA_OPERATIONS,
    SUPPORTED_ECOSYSTEMS,
    TARGET_ROLES,
    TENSION_PRIORITIES,
    TENSION_RESOLUTIONS,
    add_notebook_entry,
    advance_epoch,
    build_subsystem_challenge_packet,
    build_vertical_slices,
    check_model_contradictions,
    claim_tension,
    cleanroom_search,
    cpg_index,
    cpg_query,
    depth_report,
    epoch_status,
    evaluate_spec_rule,
    extract_build_context,
    finish_campaign,
    get_campaign_scope,
    ingest_artifact,
    write_interface_inventory,
    hydrate_dependencies,
    isolate_checkout,
    justify_skip_file,
    ledger_report,
    list_assumptions,
    list_cleanroom_files,
    list_hypotheses,
    list_model_rules,
    list_notebook_entries,
    list_spec_rules,
    list_tensions,
    load_hydrated_build_env,
    probe_available_microscopes,
    promote_probe_to_target,
    prune_campaign,
    push_tension,
    rea_ingest,
    record_assumption,
    record_hypothesis,
    record_model_rule,
    record_spec_rule,
    record_territory_map,
    render_invariant_card,
    render_notebook_card,
    resolve_assumption,
    run_blindspot_audit,
    run_budgeted_hunt,
    run_challenger_infer,
    run_experiment,
    run_probe,
    run_repair_bundle,
    run_variant_sweep,
    seed_ledger,
    set_campaign_scope,
    spawn_post_verdict_sibling_tension,
    submit_subsystem_challenge,
    submit_tension,
    territory_status,
    verify_isolated_checkout,
    z3_solve_bound,
)
from krineon.export import export_markdown, export_sarif, retract_export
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
    LIFECYCLE_STATES,
    find_active_suppression,
    get_node,
    hash_source_snippet,
    list_nodes,
    record_review,
    transition_lifecycle,
)
from krineon.discovery.chains import load_chain_file, plan_chains
from krineon.store.chains import dismiss_chain, record_chain_receipt, record_primitive, standing_chains, undecided_chains
from krineon.store.coverage import (
    BUG_CLASSES,
    SURFACE_KINDS,
    add_surface,
    build_challenge_packet,
    coverage_status,
    mark_cells,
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
        target_role = str(getattr(args, "target_role", "app") or "app").strip().lower()
        meta = {
            "schemaVersion": 2,
            "target": args.target or campaign.name,
            "targetRole": target_role,
            "mode": "local-lab" if args.confirm_local_lab else "source",
            "source": str(Path(args.source).expanduser().resolve()) if args.source else "",
            "revision": args.revision or "",
            "commit": args.revision or "",
            "scopeDirs": list(getattr(args, "scope_dir", None) or ()),
            "scopeSubsystems": list(getattr(args, "scope_subsystem", None) or ()),
            "authorization": {
                "confirmed": bool(args.confirm_local_lab),
                "allowedEnvironment": "local-lab" if args.confirm_local_lab else "",
                "basis": "local-lab" if args.confirm_local_lab else "pending",
            },
        }
        meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        scope_info = set_campaign_scope(
            store,
            scope_dirs=tuple(getattr(args, "scope_dir", None) or ()),
            scope_subsystems=tuple(getattr(args, "scope_subsystem", None) or ()),
            target_role=target_role,
        )
        out = store.summary()
        out["target"] = meta["target"]
        out["targetRole"] = scope_info["targetRole"]
        out["frameworkResearchPolicy"] = scope_info["frameworkResearchPolicy"]
        out["scope"] = scope_info
        out["availableMicroscopes"] = probe_available_microscopes()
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


def _record_spec(store: CampaignStore, spec: TargetSpec, spec_sha: str) -> None:
    blob_sha = store.put_blob(
        json.dumps(spec.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8"),
        media_type="application/json",
    )
    spec_node_id = f"SPEC-{spec.spec_id}"
    store.upsert_node(
        spec_node_id,
        "target_spec",
        fingerprint=spec_sha,
        payload={"specId": spec.spec_id, "kind": spec.kind.value, "ingress": spec.ingress.kind, "proofTier": spec.compute_proof_tier().value},
        blob_sha256=blob_sha,
    )
    for chk in store.conn.execute("SELECT id FROM nodes WHERE kind = 'isolated_checkout'").fetchall():
        store.link_if_exists(spec_node_id, str(chk[0]), "uses_checkout")
    for dep in store.conn.execute("SELECT id FROM nodes WHERE kind = 'dependency_cache'").fetchall():
        store.link_if_exists(spec_node_id, str(dep[0]), "uses_deps")


def _cmd_register_target(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    state_dir = _kernel_state_dir(args, campaign)
    kernel = ProofKernel(state_dir)

    hydrated_env: dict[str, str] = {}
    campaign_role = "app"
    with CampaignStore(campaign) as store:
        if getattr(args, "use_hydrated_env", False):
            hydrated_env = load_hydrated_build_env(store)
        campaign_role = str(get_campaign_scope(store).get("targetRole") or "app")
    cli_build_env = _parse_build_env_pairs(getattr(args, "build_env", None))
    cli_control_env = _parse_build_env_pairs(getattr(args, "control_env", None))
    ref_consumer = bool(getattr(args, "reference_consumer", False))

    if args.spec_json:
        raw = json.loads(Path(args.spec_json).read_text(encoding="utf-8"))
        meta = dict(raw.get("metadata") or {})
        merged_env = dict(hydrated_env)
        if isinstance(meta.get("buildEnv"), dict):
            merged_env.update(meta["buildEnv"])
        merged_env.update(cli_build_env)
        if merged_env:
            meta["buildEnv"] = merged_env
        if getattr(args, "build_timeout", None) is not None:
            meta["buildTimeoutSeconds"] = int(args.build_timeout)
        if cli_control_env:
            ctrl = dict(meta.get("controlEnv") or {})
            ctrl.update(cli_control_env)
            meta["controlEnv"] = ctrl
        if ref_consumer:
            meta["referenceConsumer"] = True
        if campaign_role != "app" and not meta.get("targetRole"):
            meta["targetRole"] = campaign_role
        if meta:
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
        if cli_control_env:
            meta["controlEnv"] = cli_control_env
        if ref_consumer:
            meta["referenceConsumer"] = True
        if campaign_role != "app":
            meta["targetRole"] = campaign_role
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
        _record_spec(store, spec, spec_sha)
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
            requires=args.requires,
            produces=args.produces,
            depends_on=args.depends_on,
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


def _cmd_blindspots(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source_root = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(campaign) as store:
        summary = run_blindspot_audit(
            store,
            source_root,
            max_unexamined_sample=int(args.max_sample),
        )
    _emit(summary, compact=args.compact)
    return 0


def _cmd_coverage(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.action == "seed":
            seeded = seed_ledger(store, source)
            report = ledger_report(store, source, max_items=0)
            result: dict[str, Any] = {**seeded, **{k: report[k] for k in ("surfaces", "cells", "counts")}}
        elif args.action == "add":
            result = add_surface(
                store,
                kind=args.kind,
                name=args.name,
                file_path=args.file_path,
                spec_id=args.spec_id,
                extra_classes=args.bug_class,
            )
        elif args.action == "mark":
            blobs = [store.put_blob(path.read_bytes()) for path in args.evidence_file]
            changed = mark_cells(
                store,
                surfaces=args.surface,
                bug_classes=args.bug_class,
                status=args.status,
                actor=args.actor,
                notes=args.notes,
                evidence=[*args.evidence, *blobs],
                guards=list(args.guard or []),
                assumptions=list(args.assume or []),
                source_root=source,
            )
            result = {"changed": len(changed), "cells": changed}
        else:
            result = ledger_report(store, source, max_items=args.max_items)
    _emit(result, compact=args.compact)
    return 0


def _cmd_finish(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if args.source else None
    s_dirs = tuple(getattr(args, "scope_dir", None) or ()) or None
    s_subs = tuple(getattr(args, "scope_subsystem", None) or ()) or None
    with CampaignStore(_campaign_dir(args)) as store:
        result = finish_campaign(
            store,
            source,
            max_items=args.max_items,
            depth=args.depth,
            scope_dirs=s_dirs,
            scope_subsystems=s_subs,
        )
    _emit(result, compact=args.compact)
    return 0 if result["finished"] else 1


def _cmd_hypothesize(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.list:
            result: dict[str, Any] = {"stage": "hypothesize", "hypotheses": list_hypotheses(store)}
        else:
            if not (args.title and args.producer and args.consumer and args.invariant and args.predicted_failure):
                raise ValueError("hypothesize requires --title, --producer, --consumer, --invariant, and --predicted-failure (or --list)")
            result = record_hypothesis(
                store,
                title=args.title,
                producer=args.producer,
                consumer=args.consumer,
                invariant=args.invariant,
                predicted_failure=args.predicted_failure,
                source_root=source,
                surface_id=args.surface or "",
                bug_class=args.bug_class or "",
                question_id=args.question or "",
                rea_observation=getattr(args, "rea", "") or "",
                actor=args.actor,
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_experiment(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source = Path(args.source).expanduser().resolve() if args.source else None
    raw_in = bytes.fromhex(args.input_hex) if args.input_hex else (args.stdin_text.encode("utf-8") if args.stdin_text else b"")
    kernel = _kernel(campaign) if (args.spec_id or getattr(args, "microvm_spec", "")) else None
    with CampaignStore(campaign) as store:
        result = run_experiment(
            store,
            kernel,
            hypothesis_id=args.hypothesis or "",
            tension_id=getattr(args, "tension", "") or "",
            target_sites=tuple(getattr(args, "target_site", None) or ()),
            spec_id=args.spec_id or "",
            harness_file=args.harness,
            source_root=source,
            input_bytes=raw_in,
            input_file=args.input,
            flow_file=args.flow,
            cflags=tuple(args.cflag or ()),
            link_args=tuple(args.link or ()),
            source_files=tuple(getattr(args, "source_file", None) or ()),
            sanitizer=args.sanitizer,
            exec_bin=getattr(args, "exec_bin", None),
            exec_args=tuple(getattr(args, "exec_arg", None) or ()),
            cargo_test=getattr(args, "cargo_test", "") or "",
            go_test=getattr(args, "go_test", "") or "",
            microvm_spec=getattr(args, "microvm_spec", "") or "",
            vmlinux=getattr(args, "vmlinux", None),
            tcp_addr=getattr(args, "tcp_addr", "") or "",
            server_cmd=tuple(getattr(args, "server_cmd", None) or ()),
            compose_file=getattr(args, "compose_file", None),
            target_url=getattr(args, "target_url", "") or "",
            question_id=args.question or "",
            actor=args.actor,
            timeout=float(args.timeout),
        )
    _emit(result, compact=args.compact)
    return 0 if result.get("reached") else 1


def _cmd_probe(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source = Path(args.source).expanduser().resolve() if args.source else None
    raw_in = bytes.fromhex(args.input_hex) if args.input_hex else (args.stdin_text.encode("utf-8") if args.stdin_text else b"")
    kernel = _kernel(campaign) if (args.spec_id or getattr(args, "promote", "") or getattr(args, "microvm_spec", "")) else None
    with CampaignStore(campaign) as store:
        use_io = bool(args.io_fault or getattr(args, "with_io_faults", False))
        use_oom = bool(getattr(args, "with_oom_inject", False))
        use_sched = bool(getattr(args, "with_sched_fuzz", False))
        if getattr(args, "promote", ""):
            if not (args.driver and source):
                raise ValueError("probe --promote requires --driver and --source")
            assert kernel is not None
            result = promote_probe_to_target(
                store,
                kernel,
                driver_file=args.driver,
                source_root=source,
                spec_id=args.promote,
                revision=getattr(args, "revision", "HEAD") or "HEAD",
                sanitizer=args.sanitizer if args.sanitizer != "none" else "address",
                oom_inject=use_oom,
                io_fault=use_io,
                sched_fuzz=use_sched,
                cflags=tuple(args.cflag or ()),
                link_args=tuple(args.link or ()),
                source_files=tuple(getattr(args, "source_file", None) or ()),
                baseline_bytes=args.input.read_bytes() if (args.input and args.input.is_file()) else raw_in,
                actor=args.actor,
            )
        else:
            result = run_probe(
                store,
                kernel,
                spec_id=args.spec_id or "",
                driver_file=args.driver,
                source_root=source,
                input_bytes=raw_in,
                input_file=args.input,
                cflags=tuple(args.cflag or ()),
                link_args=tuple(args.link or ()),
                source_files=tuple(getattr(args, "source_file", None) or ()),
                watch_lines=tuple(args.watch_line or ()),
                sanitizer=args.sanitizer,
                oom_inject=use_oom,
                io_fault=use_io,
                io_fault_seq=int(args.io_fault_seq),
                io_fault_mode=int(args.io_fault_mode),
                sched_fuzz=use_sched,
                arch_32=bool(args.arch_32),
                fast_forward=bool(args.fast_forward),
                soak_ops=int(args.soak_ops),
                export_wire=getattr(args, "export_wire", None),
                exec_bin=getattr(args, "exec_bin", None),
                exec_args=tuple(getattr(args, "exec_arg", None) or ()),
                cargo_test=getattr(args, "cargo_test", "") or "",
                go_test=getattr(args, "go_test", "") or "",
                microvm_spec=getattr(args, "microvm_spec", "") or "",
                vmlinux=getattr(args, "vmlinux", None),
                tcp_addr=getattr(args, "tcp_addr", "") or "",
                server_cmd=tuple(getattr(args, "server_cmd", None) or ()),
                compose_file=getattr(args, "compose_file", None),
                target_url=getattr(args, "target_url", "") or "",
                question_id=args.question or "",
                actor=args.actor,
                timeout=float(args.timeout),
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_build_context(args: argparse.Namespace) -> int:
    result = extract_build_context(
        Path(args.source),
        file_path=args.file or "",
        build_dir=args.build_dir,
    )
    _emit(result, compact=args.compact)
    return 0


def _cmd_map(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve()
    with CampaignStore(_campaign_dir(args)) as store:
        if args.action == "record":
            result = record_territory_map(
                store,
                source_root=source,
                file_path=args.file_path,
                start_line=int(args.start_line),
                end_line=int(args.end_line),
                actor=args.actor,
                invariants=args.invariants,
                state_flow=args.state_flow,
                creepy_notes=args.creepy or "",
            )
        elif args.action == "justify-skip":
            result = justify_skip_file(
                store,
                source_root=source,
                file_path=args.file_path,
                actor=args.actor,
                reason=args.reason,
            )
        else:
            s_dirs = tuple(getattr(args, "scope_dir", None) or ()) or None
            s_subs = tuple(getattr(args, "scope_subsystem", None) or ()) or None
            result = territory_status(
                store,
                source,
                include_entrypoints=bool(getattr(args, "entrypoints", False)),
                scope_dirs=s_dirs,
                scope_subsystems=s_subs,
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_notebook(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if getattr(args, "source", None) else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.action == "add":
            result = add_notebook_entry(
                store,
                module=args.module,
                category=args.category,
                subject=args.subject,
                note=args.note,
                site=args.site or "",
                source_root=source,
                actor=args.actor,
            )
        elif args.action == "card":
            card = render_notebook_card(store, modules=tuple(args.module or ()), file_path=args.file_path or "")
            result = {"stage": "notebook", "card": card, "lines": len(card.splitlines()) if card else 0}
        else:
            items = list_notebook_entries(store, module=args.module or "", file_path=args.file_path or "")
            result = {"stage": "notebook", "count": len(items), "entries": items}
    _emit(result, compact=args.compact)
    return 0


def _cmd_queue(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if getattr(args, "source", None) else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.action == "push":
            result = push_tension(
                store,
                title=args.title,
                site=args.site,
                question=args.question,
                second_site=args.second_site or "",
                module=args.module or "",
                priority=args.priority,
                source_root=source,
                rea_observation=getattr(args, "rea", "") or "",
                actor=args.actor,
            )
        elif args.action == "claim":
            result = claim_tension(store, worker=args.worker, tension_id=args.tension or "", source_root=source)
        elif args.action == "submit":
            result = submit_tension(
                store,
                tension_id=args.tension,
                worker=args.worker,
                resolution=args.resolution,
                evidence=args.evidence or "",
                guards=tuple(args.guard or ()),
                notes=args.notes,
                produces=tuple(getattr(args, "produces", None) or ()),
                apparent_limit=str(getattr(args, "apparent_limit", "") or ""),
                requires=tuple(getattr(args, "requires", None) or ()),
                rubric_authority=str(getattr(args, "rubric_authority", "") or ""),
                rubric_two_principal=str(getattr(args, "rubric_two_principal", "") or ""),
                rubric_desync=str(getattr(args, "rubric_desync", "") or ""),
                rubric_session_swap=str(getattr(args, "rubric_session_swap", "") or ""),
                rubric_downstream_readers=str(getattr(args, "rubric_downstream_readers", "") or ""),
                consumer_query=str(getattr(args, "consumer_query", "") or ""),
                consumers_tested=tuple(getattr(args, "consumer_tested", None) or ()),
                compose_probe=str(getattr(args, "compose_probe", "") or ""),
                rollback_reuse_verified=bool(getattr(args, "rollback_reuse_verified", False)),
                source_root=source,
            )
        else:
            items = list_tensions(store, status=args.status)
            result = {"stage": "queue", "count": len(items), "tensions": items}
    _emit(result, compact=args.compact)
    return 0


def _cmd_challenge(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if getattr(args, "source", None) else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.action == "packet":
            if source is None:
                raise ValueError("challenge packet requires --source")
            result = build_subsystem_challenge_packet(store, subsystem=args.subsystem, source_root=source)
        elif args.action == "infer":
            if source is None:
                raise ValueError("challenge infer requires --source")
            result = run_challenger_infer(
                store,
                subsystem=args.subsystem,
                challenger=args.challenger,
                build_spec=Path(args.build_spec),
                source_root=source,
                timeout=float(args.timeout),
            )
        else:
            result = submit_subsystem_challenge(
                store,
                subsystem=args.subsystem,
                challenger=args.challenger,
                verdict=args.verdict,
                originator=args.originator or "",
                counter_experiment=args.counter_experiment or "",
                new_tensions=tuple(args.new_tension or ()),
                primitive_attests=tuple(getattr(args, "primitive_attest", None) or ()),
                notes=args.notes,
                source_root=source,
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_cpg(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if getattr(args, "source", None) else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.action == "index":
            if source is None:
                raise ValueError("cpg index requires --source")
            s_dirs = tuple(getattr(args, "scope_dir", None) or ()) or None
            s_subs = tuple(getattr(args, "scope_subsystem", None) or ()) or None
            result = cpg_index(
                store,
                source_root=source,
                joern_endpoint=args.joern_endpoint or "",
                scope_dirs=s_dirs,
                scope_subsystems=s_subs,
                actor=args.actor,
                timeout=float(args.timeout),
            )
        else:
            result = cpg_query(
                store,
                from_map=args.from_map,
                kind=args.kind,
                target=args.target,
                source_root=source,
                actor=args.actor,
                depth=int(args.depth),
                llvm_module=args.llvm_module,
                phasar_config=args.phasar_config,
                joern_endpoint=args.joern_endpoint or "",
                timeout=float(args.timeout),
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_z3_solve(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve()
    with CampaignStore(_campaign_dir(args)) as store:
        result = z3_solve_bound(
            store,
            from_map=args.from_map,
            spec_path=Path(args.spec),
            source_root=source,
            emit_dir=args.emit_dir,
            actor=args.actor,
            timeout=int(args.timeout),
        )
    _emit(result, compact=args.compact)
    return 0


def _cmd_rea(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if getattr(args, "source", None) else None
    with CampaignStore(_campaign_dir(args)) as store:
        result = rea_ingest(
            store,
            artifact_path=Path(args.artifact),
            evidence_json=Path(args.evidence_json),
            operation=args.operation,
            source_root=source,
            from_map=args.from_map or "",
            actor=args.actor,
        )
    _emit(result, compact=args.compact)
    return 0


def _cmd_sweep(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve()
    with CampaignStore(_campaign_dir(args)) as store:
        result = run_variant_sweep(
            store,
            source_root=source,
            from_verdict=args.from_verdict or "",
            from_map=args.from_map or "",
            query_file=args.query,
            pysa_models=args.pysa_models,
            codeql_db=args.codeql_db,
            actor=args.actor,
            timeout=float(args.timeout),
        )
    _emit(result, compact=args.compact)
    return 0


def _cmd_epoch(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if args.source else None
    s_dirs = tuple(getattr(args, "scope_dir", None) or ()) or None
    s_subs = tuple(getattr(args, "scope_subsystem", None) or ()) or None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.advance:
            result = advance_epoch(store, source, scope_dirs=s_dirs, scope_subsystems=s_subs)
            _emit(result, compact=args.compact)
            return 0 if result.get("advanced") else 1
        result = epoch_status(store, source, scope_dirs=s_dirs, scope_subsystems=s_subs)
    _emit(result, compact=args.compact)
    return 0


def _cmd_assume(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.list:
            items = list_assumptions(store, open_only=bool(args.open_only))
            result: dict[str, Any] = {"stage": "assume", "count": len(items), "assumptions": items}
        elif args.resolve:
            if not args.outcome:
                raise ValueError("--resolve requires --outcome held|falsified")
            result = resolve_assumption(
                store,
                args.resolve,
                outcome=args.outcome,
                evidence=args.evidence or "",
                actor=args.actor,
                notes=args.notes or "",
            )
        else:
            if not (args.symbol and args.precondition):
                raise ValueError("assume requires --symbol and --precondition (or --list / --resolve)")
            result = record_assumption(
                store,
                symbol=args.symbol,
                precondition=args.precondition,
                site=args.site or "",
                source_root=source,
                cell_id=args.cell or "",
                surface_id=args.surface or "",
                actor=args.actor,
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_model(args: argparse.Namespace) -> int:
    source = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(_campaign_dir(args)) as store:
        if args.card:
            card = render_invariant_card(store, symbols=tuple(args.symbol or ()), file_path=args.file_path or "")
            result: dict[str, Any] = {"stage": "model", "card": card, "lines": len(card.splitlines()) if card else 0}
        elif args.check:
            contras = check_model_contradictions(store, source)
            result = {"stage": "model-check", "contradictions": contras, "count": len(contras)}
        elif args.slices:
            sl = build_vertical_slices(store, source, max_slices=int(args.max_slices))
            result = {"stage": "vertical-slices", "slices": sl, "count": len(sl)}
        elif args.list or not (args.category and args.subject and args.rule):
            items = list_model_rules(store, category=args.category or "")
            result = {"stage": "model", "count": len(items), "rules": items}
        else:
            result = record_model_rule(
                store,
                category=args.category,
                subject=args.subject,
                rule=args.rule,
                site=args.site or "",
                source_root=source,
                actor=args.actor,
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_spec(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(campaign) as store:
        if args.list:
            items = list_spec_rules(store)
            result: dict[str, Any] = {"stage": "spec", "count": len(items), "rules": items}
        elif args.evaluate:
            raw_matrix_ids: list[str] = []
            for item in getattr(args, "matrix_spec_ids", None) or ():
                raw_matrix_ids.extend(s.strip() for s in str(item).split(",") if s.strip())
            matrix_drivers = tuple(Path(p) for p in (getattr(args, "matrix_driver", None) or ()))
            matrix_inputs: list[tuple[str, bytes]] = []
            for raw_mi in getattr(args, "matrix_input", None) or ():
                if ":" not in raw_mi:
                    raise ValueError(f"--matrix-input {raw_mi!r} must have format LABEL:FILE")
                lbl, fpath = raw_mi.split(":", 1)
                matrix_inputs.append((lbl.strip(), Path(fpath).read_bytes()))
            for raw_mt in getattr(args, "matrix_input_text", None) or ():
                if ":" not in raw_mt:
                    raise ValueError(f"--matrix-input-text {raw_mt!r} must have format LABEL:TEXT")
                lbl, txt = raw_mt.split(":", 1)
                matrix_inputs.append((lbl.strip(), txt.encode("utf-8")))
            kernel = _kernel(campaign) if (args.spec_id or raw_matrix_ids) else None
            raw_in = (
                args.input.read_bytes()
                if args.input
                else (bytes.fromhex(args.input_hex) if args.input_hex else (args.stdin_text.encode("utf-8") if args.stdin_text else None))
            )
            result = evaluate_spec_rule(
                store,
                kernel,
                spec_rule_id=args.evaluate,
                target_spec_id=args.spec_id or "",
                driver_file=args.driver,
                source_root=source,
                input_bytes=raw_in,
                matrix_spec_ids=tuple(raw_matrix_ids),
                matrix_drivers=matrix_drivers,
                matrix_inputs=tuple(matrix_inputs),
                actor=args.actor,
            )
        else:
            if not (args.source_ref and args.modality and args.rule_text):
                raise ValueError("spec requires --source-ref, --modality, and --rule-text (or --list / --evaluate)")
            result = record_spec_rule(
                store,
                source_ref=args.source_ref,
                modality=args.modality,
                rule_text=args.rule_text,
                must_reject_input=args.must_reject or "",
                expected_reject_status=args.expected_reject_status,
                surface_id=args.surface or "",
                bug_class=args.bug_class or "",
                actor=args.actor,
            )
    _emit(result, compact=args.compact)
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


def _specs_for_source(store: CampaignStore, kernel: ProofKernel, source_root: Path) -> list[str]:
    """Registered git-build targets whose pinned source is ``source_root`` or its original checkout."""
    roots = {source_root}
    for node in list_nodes(store.conn, kind="isolated_checkout"):
        payload = node.get("payload") or {}
        if Path(str(payload.get("isolatedPath") or "/nonexistent")).resolve() == source_root:
            roots.add(Path(str(payload.get("source") or source_root)).resolve())
    return [
        str(item["specId"])
        for item in kernel.registry.list_specs()
        if item["kind"] == TargetKind.GIT_BUILD.value
        and Path(kernel.registry.get(str(item["specId"])).source_uri).expanduser().resolve() in roots
    ]


MAX_HUNT_BURST_MINUTES = 5.0


def _cmd_hunt(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    state_dir = _kernel_state_dir(args, campaign)
    kernel = ProofKernel(state_dir)

    budget_min = float(args.budget_minutes)
    if budget_min <= 0 or budget_min > MAX_HUNT_BURST_MINUTES:
        raise ValueError(
            f"hunt --budget-minutes must be in (0, {MAX_HUNT_BURST_MINUTES}] per burst; "
            "inspect requiredFollowUps (coverage frontier & mutation-rejection odometer) between short bursts"
        )
    ten_id = str(getattr(args, "tension", "") or "").strip()
    hyp_id = str(getattr(args, "hypothesis", "") or "").strip()
    if not ten_id and not hyp_id:
        raise ValueError(
            "hunt must be tied to an active AI research thesis: pass --tension TENSION-... or --hypothesis HYP-..."
        )

    spec_ids = list(args.spec_id or [])
    if not spec_ids and not args.source:
        raise ValueError("hunt requires --spec-id (strictly AI-authored targets) and/or --source")

    with CampaignStore(campaign) as store:
        if ten_id:
            tnode = get_node(store.conn, ten_id)
            if tnode is None or tnode.get("kind") != "tension":
                raise ValueError(f"unknown tension for hunt: {ten_id!r}")
        if hyp_id:
            hnode = get_node(store.conn, hyp_id)
            if hnode is None or hnode.get("kind") != "hypothesis":
                raise ValueError(f"unknown hypothesis for hunt: {hyp_id!r}")
        if args.source and not spec_ids:
            source_root = Path(args.source).expanduser().resolve()
            spec_ids = _specs_for_source(store, kernel, source_root)
        if not spec_ids:
            raise ValueError(
                "no registered AI-authored target found; write a bespoke driver and promote it via "
                "`krineon probe --promote SPEC-ID --driver drv.c --source $SRC` or `krineon register-target`"
            )
        result = run_budgeted_hunt(
            store,
            kernel,
            spec_ids,
            oracle_id=OracleId(args.oracle),
            budget_minutes=budget_min,
            max_rounds=int(args.max_rounds),
            require_sandbox=None,
            max_len=args.max_len,
            workers=int(args.workers),
            engine=args.engine,
            auto_solve=False,
            allow_native_auto_targets=False,
            tension_id=ten_id,
            hypothesis_id=hyp_id,
        )
    _emit(result, compact=args.compact)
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


def _verifier_socket(args: argparse.Namespace) -> Path | None:
    raw = args.socket or os.environ.get("KRINEON_VERIFIER_SOCKET")
    return Path(raw) if raw else None


def _cmd_chain(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        if args.action == "record":
            result = record_primitive(
                store,
                args.verdict,
                requires=args.requires,
                produces=args.produces,
                surface=args.surface,
                principal=args.principal,
                controlled_fields=args.controlled_field,
                notes=args.notes,
            )
        elif args.action == "plan":
            result = plan_chains(
                store,
                goals=args.goal,
                assume=args.assume,
                observations=args.include_observations,
                max_hops=args.max_hops,
                max_chains=args.max_chains,
            )
            if args.output:
                args.output.mkdir(parents=True, exist_ok=True)
                for number, chain in enumerate(result["chains"], 1):
                    path = args.output / f"{chain.get('chainId') or f'idea-{number}'}.json"
                    path.write_text(json.dumps(chain["template"], indent=2) + "\n", encoding="utf-8")
                    chain["file"] = str(path)
        elif args.action == "dismiss":
            result = dismiss_chain(store, args.chain_id, actor=args.actor, reason=args.reason)
        else:
            result = {"chains": standing_chains(store), "undecided": undecided_chains(store)}
    _emit(result, compact=args.compact)
    return 0


def _cmd_chain_verify(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    kernel = ProofKernel(_kernel_state_dir(args, campaign), timeout_seconds=float(args.timeout))
    with CampaignStore(campaign) as store:

        def _read_blob(digest: str) -> bytes:
            for source in (kernel.blobs.get, store.get_blob):
                with contextlib.suppress(Exception):
                    return source(digest)
            raise ValueError(f"no stored blob {digest}: use a file for this witness")

        document, steps, chain_id = load_chain_file(args.chain, _read_blob)
        given = {"repetitions": args.repetitions, "minViolations": args.min_violations}
        document.update({key: value for key, value in given.items() if value is not None})
        socket_path = _verifier_socket(args)
        if socket_path is not None:
            receipt = VerifyAttestClient(socket_path).verify_chain(document, notes=args.policy_notes)
        else:
            receipt = kernel.verify_chain(document, notes=args.policy_notes).to_dict()
        stored = record_chain_receipt(store, receipt, steps, chain_id=chain_id, hypothesis=args.hypothesis)
    _emit({**receipt, "verdictId": stored["verdict"]["id"], "chainId": stored["chain"]["id"]}, compact=args.compact)
    return 0 if receipt.get("status") == VerdictStatus.CONFIRMED.value else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    oracle = OracleId(args.oracle)
    witness_bytes = Path(args.witness).read_bytes()
    patch_bytes = Path(args.patch).read_bytes() if args.patch else None
    control_env = _parse_build_env_pairs(getattr(args, "control_env", None)) or None
    socket_path = _verifier_socket(args)

    if socket_path is not None:
        client = VerifyAttestClient(socket_path)
        receipt = client.verify(
            args.spec_id,
            oracle,
            witness_bytes,
            patch_diff=patch_bytes,
            expected_spec_sha256=args.expected_spec_sha256,
            repetitions=int(args.repetitions),
            min_violations=args.min_violations,
            requires_untrusted_code=bool(args.requires_untrusted_code),
            dev_server_only=bool(args.dev_server_only),
            control_env=control_env,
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
            min_violations=args.min_violations,
            requires_untrusted_code=bool(args.requires_untrusted_code),
            dev_server_only=bool(args.dev_server_only),
            control_env=control_env,
            notes=str(args.policy_notes or ""),
        ).to_dict()

    sibling_tension_id: str | None = None
    with CampaignStore(campaign) as store:
        verdict_row = store.record_receipt(
            receipt,
            file_path=str(args.file_path or ""),
            start_line=int(args.start_line) if args.start_line is not None else None,
        )
        if receipt.get("status") == VerdictStatus.CONFIRMED.value:
            sib_ten = spawn_post_verdict_sibling_tension(
                store,
                verdict_id=verdict_row["id"],
                spec_id=args.spec_id,
                oracle_id=oracle.value,
                file_path=str(args.file_path or ""),
                start_line=int(args.start_line) if args.start_line is not None else None,
            )
            sibling_tension_id = sib_ten["tensionId"]

    output: dict[str, Any] = dict(receipt)
    output["verdictId"] = verdict_row["id"]
    if sibling_tension_id:
        output["siblingTensionId"] = sibling_tension_id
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
    source = Path(args.source).expanduser().resolve() if getattr(args, "source", None) else None
    with CampaignStore(campaign) as store:
        tensions = list_tensions(store)
        summary = {
            **store.summary(),
            "coverage": coverage_status(store),
            "epoch": epoch_status(store, source),
            "tensions": {
                "total": len(tensions),
                "open": sum(1 for t in tensions if t.get("status") != "resolved"),
                "resolved": sum(1 for t in tensions if t.get("status") == "resolved"),
            },
            "availableMicroscopes": probe_available_microscopes(),
        }
    _emit(summary, compact=args.compact)
    return 0


def _cmd_ingest_artifact(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    source = Path(args.artifact).expanduser().resolve()
    output = (
        Path(args.output).expanduser().resolve()
        if args.output
        else campaign / "artifacts" / source.stem
    )
    result = ingest_artifact(source, output, restore=bool(args.restore))
    with CampaignStore(campaign) as store:
        raw = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
        blob = store.put_blob(raw, media_type="application/json")
        artifact = result["artifact"]
        node = store.upsert_node(
            f"ART-{artifact['sourceSha256'][:16]}",
            "artifact_inventory",
            fingerprint=artifact["sourceSha256"],
            payload={
                "source": artifact["source"],
                "kind": artifact["kind"],
                "memberCount": artifact["memberCount"],
                "decodedBytes": artifact["decodedBytes"],
                "output": str(output),
            },
            blob_sha256=blob,
        )
        if result.get("restoration"):
            restoration = result["restoration"]
            coverage = store.upsert_node(
                f"RST-{artifact['sourceSha256'][:16]}",
                "restoration_manifest",
                fingerprint=artifact["sourceSha256"],
                payload={
                    "coverage": restoration["coverage"],
                    "restoredCount": restoration["restoredCount"],
                    "unresolvedCount": restoration["unresolvedCount"],
                    "output": restoration["outputRoot"],
                },
                blob_sha256=blob,
            )
            store.link(coverage["id"], node["id"], "restores")
    art_kind = str((result.get("artifact") or {}).get("kind") or "")
    microscope_hints: list[str] = []
    if art_kind in {"elf", "macho", "pe", "binary", "raw", "zip", "asar", "tar", "js", "bundle"} or source.suffix.lower() in {".so", ".dylib", ".dll", ".exe", ".bin", ".js", ".mjs", ".cjs", ".asar", ".wasm"}:
        op_hint = "javascript-application" if source.suffix.lower() in {".js", ".mjs", ".cjs", ".asar"} else "native-inspect"
        microscope_hints.append(
            f"Artifact ingested ({source.name}): to compare shipped artifact behavior against source, run REA externally and ingest via "
            f"`krineon rea ingest --artifact {source} --evidence-json rea.json --operation {op_hint}`."
        )
    out_art: dict[str, Any] = {"node": node, "manifest": result}
    if microscope_hints:
        out_art["microscopeHints"] = microscope_hints
    _emit(out_art, compact=args.compact)
    return 0


def _cmd_inventory_interfaces(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    output = (
        Path(args.output).expanduser().resolve()
        if args.output
        else campaign / "interfaces" / "inventory.json"
    )
    result = write_interface_inventory(
        Path(args.source), output, max_depth=int(args.max_depth), shard_size=int(args.shard_size)
    )
    with CampaignStore(campaign) as store:
        blob = store.put_blob(
            json.dumps(result, sort_keys=True, separators=(",", ":")).encode(),
            media_type="application/json",
        )
        digest = hashlib.sha256(str(Path(args.source).resolve()).encode()).hexdigest()
        node = store.upsert_node(
            f"IFINV-{digest[:16]}",
            "interface_inventory",
            fingerprint=digest,
            payload={key: result[key] for key in ("descriptorCount", "discoveredCount", "unresolvedCount", "accountedCount", "noSilentDrop")},
            blob_sha256=blob,
        )
        for shard in result["shards"]:
            for item in shard["items"]:
                if item["disposition"] == "unresolved":
                    gap = store.upsert_node(
                        f"GAP-{item['id'][4:]}",
                        "scan_gap",
                        fingerprint=item["id"],
                        payload=item,
                    )
                    store.link(gap["id"], node["id"], "gap_in")
    _emit({"node": node, "output": str(output), **result}, compact=args.compact)
    return 0 if result["noSilentDrop"] else 1


def _cmd_lifecycle(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        result = transition_lifecycle(
            store,
            args.finding_id,
            args.state,
            actor=args.actor,
            reason=args.reason,
            evidence_sha256=args.evidence_sha256 or "",
            expected_revision=args.expected_revision,
        )
    _emit(result, compact=args.compact)
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    target_id = str(args.cell or args.finding_id or "").strip()
    if not target_id:
        raise ValueError("review requires --finding-id or --cell")
    source = Path(args.source).expanduser().resolve() if args.source else None
    with CampaignStore(campaign) as store:
        if args.packet_only:
            result = build_challenge_packet(store, target_id, source_root=source)
        else:
            originator = str(args.originator or "").strip()
            if args.kind == "challenge-clean" and not originator:
                pkt = build_challenge_packet(store, target_id, source_root=source)
                originator = str(pkt.get("originator") or "")
            if not (args.reviewer and originator and args.outcome and args.evidence_sha256 and args.notes):
                raise ValueError("review requires --reviewer, --originator, --outcome, --evidence-sha256, and --notes (unless --packet-only)")
            result = record_review(
                store,
                target_id,
                review_kind=args.kind,
                reviewer=args.reviewer,
                originator=originator,
                outcome=args.outcome,
                evidence_sha256=args.evidence_sha256,
                notes=args.notes,
            )
    _emit(result, compact=args.compact)
    return 0


def _cmd_retract(args: argparse.Namespace) -> int:
    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        lifecycle = transition_lifecycle(
            store, args.finding_id, "WITHDRAWN", actor=args.actor, reason=args.reason
        )
    exports = [
        retract_export(path, finding_id=args.finding_id, actor=args.actor, reason=args.reason)
        for path in args.export
    ]
    _emit({"lifecycle": lifecycle, "exports": exports}, compact=args.compact)
    return 0


def _cmd_trace(args: argparse.Namespace) -> int:
    from krineon.runtime import record_trace, trace_report

    campaign = _campaign_dir(args)
    with CampaignStore(campaign) as store:
        if args.event_json:
            event = json.loads(Path(args.event_json).read_text(encoding="utf-8"))
            result = record_trace(store, event)
        else:
            result = trace_report(store)
    _emit(result, compact=args.compact)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    from krineon.runtime import run_doctor

    result = run_doctor(
        _campaign_dir(args),
        min_free_gib=float(args.min_free_gib),
        test_docker_teardown=bool(args.test_docker_teardown),
    )
    _emit(result, compact=args.compact)
    return 0 if result["ok"] else 1


def _cmd_lab_readiness(args: argparse.Namespace) -> int:
    from krineon.runtime import wait_for_readiness

    result = wait_for_readiness(
        systemd_unit=args.systemd_unit,
        container=args.container,
        host=args.host,
        port=args.port,
        path=args.path,
        tls=bool(args.tls),
        auth_markers=tuple(args.auth_marker or ()),
        business_markers=tuple(args.business_marker or ()),
        timeout_seconds=float(args.timeout),
        interval_seconds=float(args.interval),
    )
    _emit(result, compact=args.compact)
    return 0 if result["ready"] else 1


def _cmd_lab_inspect(args: argparse.Namespace) -> int:
    from krineon.runtime import inspect_process_root_file

    result = inspect_process_root_file(args.pid, args.path, max_bytes=int(args.max_bytes))
    data = result.pop("data")
    result["sha256"] = hashlib.sha256(data).hexdigest()
    result["base64"] = base64.b64encode(data).decode("ascii")
    _emit(result, compact=args.compact)
    return 0


def _cmd_lab_reset(args: argparse.Namespace) -> int:
    from krineon.runtime import reset_lab

    result = reset_lab(container=args.container, systemd_unit=args.systemd_unit)
    _emit(result, compact=args.compact)
    return 0 if result["reset"] else 1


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
    p_init.add_argument("--target-role", default="app", choices=TARGET_ROLES, help="target role (framework|library authorizes reference-consumer composition + mandatory --control-env)")
    p_init.add_argument("--source", default="")
    p_init.add_argument("--revision", default="")
    p_init.add_argument("--confirm-local-lab", action="store_true")
    p_init.add_argument("--scope-dir", action="append", default=[], help="pin campaign scope to relative dir(s) (e.g. src/maglev, io_uring)")
    p_init.add_argument("--scope-subsystem", action="append", default=[], help="pin campaign scope to subsystem name(s)")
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
    p_reg.add_argument("--reference-consumer", action="store_true", help="mark target as a framework/library idiomatic reference-consumer fixture (requires --control-env on verify)")
    p_reg.add_argument("--control-env", action="append", default=[], help="single-variable matched control env KEY=VALUE (disables only the defective framework trigger)")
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
    p_iso.add_argument(
        "--mode",
        default="archive",
        choices=("archive",),
        help="cleanroom archive export only (worktree retired to prevent .git worktree collisions)",
    )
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

    p_hunt = sub.add_parser("hunt", help="short bounded fuzzing burst (<=5m) on AI-authored targets tied to a TENSION-* or HYP-*")
    p_hunt.add_argument("--spec-id", action="append", default=[])
    p_hunt.add_argument("--tension", default="", help="TENSION-* ID driving this fuzzing burst")
    p_hunt.add_argument("--hypothesis", default="", help="HYP-* ID driving this fuzzing burst")
    p_hunt.add_argument("--oracle", default="asan-fault", choices=[o.value for o in OracleId])
    p_hunt.add_argument("--budget-minutes", type=float, default=1.0, help="burst budget in minutes (max 5.0)")
    p_hunt.add_argument("--max-rounds", type=int, default=3)
    p_hunt.add_argument("--max-len", type=int, help="largest generated input in bytes (default: 4096 or the largest seed)")
    p_hunt.add_argument("--workers", type=int, default=1, help="parallel libFuzzer workers (AFL++ adds one)")
    p_hunt.add_argument("--engine", default="auto", choices=["auto", "libfuzzer", "afl"], help="auto: every engine that builds")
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
    p_ver.add_argument(
        "--min-violations", type=int, help="confirm an intermittent bug when at least this many of --repetitions runs trigger"
    )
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
    p_ver.add_argument("--control-env", action="append", default=[], help="single-variable matched control env KEY=VALUE proving framework trigger drives the violation")
    p_ver.add_argument("--policy-fact", action="append", default=[])
    p_ver.add_argument("--policy-assumption", action="append", default=[])
    p_ver.set_defaults(func=_cmd_verify)

    p_chn = sub.add_parser("chain", help="plan and verify bug chains: record | plan | verify | show | dismiss")
    chn = p_chn.add_subparsers(dest="action", required=True)
    chn_rec = chn.add_parser("record", help="say what a confirmed bug needs and gives, as CLASS[@BOUNDARY][:SUBJECT]")
    chn_rec.add_argument("--verdict", required=True, help="confirmed verdict ID (VRD-...)")
    chn_rec.add_argument("--surface", default="", help="entry point the attacker uses")
    chn_rec.add_argument("--principal", default="", help="who the attacker is at this point")
    chn_rec.add_argument("--controlled-field", action="append", default=[])
    chn_rec.add_argument("--notes", default="")
    chn_plan = chn.add_parser("plan", help="match what recorded bugs give with what others need")
    chn_plan.add_argument("--goal", action="append", default=[], help="final capability, such as code-exec")
    chn_plan.add_argument("--assume", action="append", default=[], help="capability the attacker already has")
    chn_plan.add_argument("--include-observations", action="store_true", help="also use untested `compose` matches")
    chn_plan.add_argument("--max-hops", type=int, default=6)
    chn_plan.add_argument("--max-chains", type=int, default=25)
    chn_plan.add_argument("--output", type=Path, help="directory for one template per chain")
    chn_ver = chn.add_parser("verify", help="prove a chain, and that every link is needed (references/chains.md)")
    chn_ver.add_argument("--chain", required=True, type=Path, help="chain file")
    chn_ver.add_argument("--hypothesis", default="", help="compose hypothesis this chain settles (HYP-CHAIN-...)")
    chn_ver.add_argument("--repetitions", type=int, help="runs of the whole chain (default 2, or as in the file)")
    chn_ver.add_argument("--min-violations", type=int, help="for a race: how many of these runs must work")
    chn_ver.add_argument("--state-dir", type=Path)
    chn_ver.add_argument("--socket", type=Path)
    chn_ver.add_argument("--timeout", type=float, default=15.0)
    chn_ver.add_argument("--policy-notes", default="")
    chn_show = chn.add_parser("show", help="list chains and the ones still to decide")
    chn_dis = chn.add_parser("dismiss", help="close a candidate that cannot work, with a reason")
    chn_dis.add_argument("--chain-id", required=True)
    chn_dis.add_argument("--actor", required=True)
    chn_dis.add_argument("--reason", required=True)
    for parser in (chn_rec, chn_plan, chn_ver, chn_show, chn_dis):
        parser.set_defaults(func=_cmd_chain_verify if parser is chn_ver else _cmd_chain)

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

    p_st = sub.add_parser("status", help="summarize campaign DAG store, epoch progress, tensions, and verdicts")
    p_st.add_argument("--source", type=Path)
    p_st.set_defaults(func=_cmd_status)

    p_art = sub.add_parser("ingest-artifact", help="index and safely extract a packaged/binary artifact")
    p_art.add_argument("--artifact", required=True, type=Path)
    p_art.add_argument("--output", type=Path)
    p_art.add_argument("--restore", action="store_true", help="run available offline restorers and emit coverage")
    p_art.set_defaults(func=_cmd_ingest_artifact)

    p_if = sub.add_parser("inventory-interfaces", help="inventory XML/OpenAPI/WSDL/gRPC descriptors with no-silent-drop accounting")
    p_if.add_argument("--source", required=True, type=Path)
    p_if.add_argument("--output", type=Path)
    p_if.add_argument("--max-depth", type=int, default=4)
    p_if.add_argument("--shard-size", type=int, default=500)
    p_if.set_defaults(func=_cmd_inventory_interfaces)

    p_life = sub.add_parser("lifecycle", help="transition a finding lifecycle and cascade invalidation")
    p_life.add_argument("--finding-id", required=True)
    p_life.add_argument("--state", required=True, choices=LIFECYCLE_STATES)
    p_life.add_argument("--actor", required=True)
    p_life.add_argument("--reason", required=True)
    p_life.add_argument("--evidence-sha256")
    p_life.add_argument("--expected-revision", type=int)
    p_life.set_defaults(func=_cmd_lifecycle)

    p_review = sub.add_parser("review", aliases=["falsify", "attest-replay"], help="record an originator-disjoint replay, falsification, or break-my-clean challenge")
    p_review.add_argument("--finding-id")
    p_review.add_argument("--cell", help="coverage ledger cell ID (CELL-...) for --kind challenge-clean")
    p_review.add_argument("--kind", default="blind-replay", choices=("blind-replay", "adversarial-falsification", "corrective-appeal", "challenge-clean"))
    p_review.add_argument("--reviewer")
    p_review.add_argument("--originator")
    p_review.add_argument("--outcome", choices=("confirmed", "not-reproduced", "refuted"))
    p_review.add_argument("--evidence-sha256")
    p_review.add_argument("--notes")
    p_review.add_argument("--source", type=Path)
    p_review.add_argument("--packet-only", action="store_true", help="emit the challenger packet for a CELL-... without recording a review")
    p_review.set_defaults(func=_cmd_review)

    p_hyp = sub.add_parser("hypothesize", help="record a target-specific cross-layer hypothesis (HYP-*) citing >= 2 code sites")
    p_hyp.add_argument("--title")
    p_hyp.add_argument("--producer", help="producer site FILE:LINE")
    p_hyp.add_argument("--consumer", help="consumer site FILE:LINE")
    p_hyp.add_argument("--invariant", help="disputed state invariant")
    p_hyp.add_argument("--predicted-failure", help="predicted dynamic failure mode")
    p_hyp.add_argument("--source", type=Path)
    p_hyp.add_argument("--surface", default="")
    p_hyp.add_argument("--bug-class", default="")
    p_hyp.add_argument("--question", default="", help="QUESTION-* ID this hypothesis investigates")
    p_hyp.add_argument("--rea", default="", help="optional OBS-TOOL-REA-* observation for source-vs-artifact differentials")
    p_hyp.add_argument("--actor", default="ai")
    p_hyp.add_argument("--list", action="store_true")
    p_hyp.set_defaults(func=_cmd_hypothesize)

    p_exp = sub.add_parser(
        "run-experiment",
        aliases=["experiment"],
        help="execute an AI-authored bespoke harness/flow and mechanically verify execution reach (reached: true/false)",
    )
    p_exp.add_argument("--hypothesis", default="", help="HYP-* node ID")
    p_exp.add_argument("--tension", default="", help="TENSION-* node ID from the AI queue")
    p_exp.add_argument("--target-site", action="append", default=[], help="FILE:LINE target site(s) that must be executed")
    p_exp.add_argument("--spec-id", default="")
    p_exp.add_argument("--harness", type=Path, help="AI-authored C/C++/Rust/Python micro-harness file")
    p_exp.add_argument("--source", type=Path)
    p_exp.add_argument("--input", type=Path)
    p_exp.add_argument("--input-hex", default="")
    p_exp.add_argument("--stdin-text", default="")
    p_exp.add_argument("--flow", type=Path)
    p_exp.add_argument("--cflag", action="append", default=[])
    p_exp.add_argument("--link", action="append", default=[])
    p_exp.add_argument("--source-file", action="append", default=[], help="explicit C/C++ translation unit(s) to compile instead of repo-wide glob")
    p_exp.add_argument("--sanitizer", default="address", choices=("address", "undefined", "thread", "none"))
    p_exp.add_argument("--exec-bin", type=Path, help="prebuilt instrumented binary (d8/workerd/mongod) for llvm-cov reach")
    p_exp.add_argument("--exec-arg", action="append", default=[], help="argv entry for --exec-bin (use {input} placeholder for input file)")
    p_exp.add_argument("--cargo-test", default="", help="Cargo test name/filter for Rust -C instrument-coverage reach")
    p_exp.add_argument("--go-test", default="", help="Go test regex for `go test -race -coverprofile` reach")
    p_exp.add_argument("--microvm-spec", default="", help="KERNEL_IMAGE TargetSpec ID for kcov MicroVM probe")
    p_exp.add_argument("--vmlinux", type=Path, help="vmlinux ELF with DWARF debug info for kcov addr2line symbolization")
    p_exp.add_argument("--tcp-addr", default="", help="HOST:PORT for binary-protocol TCP probe")
    p_exp.add_argument("--server-cmd", action="append", default=[], help="argv for managed TCP server probe (use {port} placeholder)")
    p_exp.add_argument("--compose-file", type=Path, help="docker-compose.yml for multi-service probe with server-side coverage")
    p_exp.add_argument("--target-url", default="", help="HTTP URL for --compose-file probe")
    p_exp.add_argument("--question", default="", help="optional linked node ID")
    p_exp.add_argument("--actor", default="ai")
    p_exp.add_argument("--timeout", type=float, default=30.0)
    p_exp.set_defaults(func=_cmd_experiment)

    p_prb = sub.add_parser("probe", help="fast (<2s) interactive micro-experiment runner (C/C++/Rust/Python/HTTP) with --promote to hunt")
    p_prb.add_argument("--spec-id", default="")
    p_prb.add_argument("--driver", type=Path, help="AI-written micro-driver (.c/.cpp/.rs/.py)")
    p_prb.add_argument("--source", type=Path)
    p_prb.add_argument("--input", type=Path)
    p_prb.add_argument("--input-hex", default="")
    p_prb.add_argument("--stdin-text", default="")
    p_prb.add_argument("--watch-line", action="append", default=[], help="FILE:LINE to report exact hit counts for")
    p_prb.add_argument("--cflag", action="append", default=[])
    p_prb.add_argument("--link", action="append", default=[])
    p_prb.add_argument("--source-file", action="append", default=[], help="explicit C/C++ translation unit(s) to compile instead of repo-wide glob")
    p_prb.add_argument("--sanitizer", default="none", choices=("address", "undefined", "thread", "none"))
    p_prb.add_argument("--with-oom-inject", action="store_true", help="link krineon_fuzz.h 16-bit OOM fault wrappers (kr_oom_arm/disarm)")
    p_prb.add_argument("--with-sched-fuzz", action="store_true", help="link krineon_fuzz.h KRINEON_SCHED_FUZZ pthread preemption wrappers")
    p_prb.add_argument("--with-io-faults", action="store_true", help="link krineon_fuzz.h partial read/write/EINTR/EMFILE/clock-jump wrappers")
    p_prb.add_argument("--io-fault", action="store_true", help="alias for --with-io-faults")
    p_prb.add_argument("--io-fault-seq", type=int, default=1, help="1-indexed syscall call to fault under --with-io-faults")
    p_prb.add_argument("--io-fault-mode", type=int, default=0, help="fault mode: 0=partial-1B, 1=EINTR, 2=EAGAIN, 3=EMFILE, 4=clock-back, 5=clock-fwd")
    p_prb.add_argument("--arch-32", action="store_true", help="compile with -m32 (or simulated 32-bit cap) to expose 32-bit alloc wraps")
    p_prb.add_argument("--fast-forward", action="store_true", help="white-box seed uint16/uint32/int32 counters at MAX-16 in cached shadow build")
    p_prb.add_argument("--soak-ops", type=int, default=0, help="pass KRINEON_SOAK_OPS=N and monitor drain leaks/degradation")
    p_prb.add_argument("--export-wire", type=Path, help="dump wire-replay bytes written via kr_export_wire_replay() for stock-ingress verify")
    p_prb.add_argument("--exec-bin", type=Path, help="prebuilt instrumented binary (d8/workerd/mongod) for llvm-cov reach")
    p_prb.add_argument("--exec-arg", action="append", default=[], help="argv entry for --exec-bin (use {input} placeholder for input file)")
    p_prb.add_argument("--cargo-test", default="", help="Cargo test name/filter for Rust -C instrument-coverage reach")
    p_prb.add_argument("--go-test", default="", help="Go test regex for `go test -race -coverprofile` reach")
    p_prb.add_argument("--microvm-spec", default="", help="KERNEL_IMAGE TargetSpec ID for kcov MicroVM probe")
    p_prb.add_argument("--vmlinux", type=Path, help="vmlinux ELF with DWARF debug info for kcov addr2line symbolization")
    p_prb.add_argument("--tcp-addr", default="", help="HOST:PORT for binary-protocol TCP probe")
    p_prb.add_argument("--server-cmd", action="append", default=[], help="argv for managed TCP server probe (use {port} placeholder)")
    p_prb.add_argument("--compose-file", type=Path, help="docker-compose.yml for multi-service probe with server-side coverage")
    p_prb.add_argument("--target-url", default="", help="HTTP URL for --compose-file probe")
    p_prb.add_argument("--promote", default="", metavar="SPEC_ID", help="promote this AI-authored micro-driver (or LLVMFuzzerTestOneInput/CustomMutator) to TargetSpec for hunt")
    p_prb.add_argument("--revision", default="HEAD", help="git revision for --promote")
    p_prb.add_argument("--question", default="", help="optional linked node ID")
    p_prb.add_argument("--actor", default="ai")
    p_prb.add_argument("--timeout", type=float, default=10.0)
    p_prb.set_defaults(func=_cmd_probe)

    p_bctx = sub.add_parser("build-context", help="extract compile_commands.json flags, generated headers, and static .a/.o archives for white-box harnesses")
    p_bctx.add_argument("--source", required=True, type=Path)
    p_bctx.add_argument("--file", default="", help="target source file relative to --source")
    p_bctx.add_argument("--build-dir", type=Path, help="optional explicit build directory containing compile_commands.json / .a / .o")
    p_bctx.set_defaults(func=_cmd_build_context)

    p_map = sub.add_parser("map", help="Territory Read-and-Decomposition Odometer (pure bookkeeping, <=300-line bounded chunks)")
    m_sub = p_map.add_subparsers(dest="action", required=True)
    m_st = m_sub.add_parser("status", help="list unmapped production files and exact unmapped line ranges")
    m_st.add_argument("--entrypoints", action="store_true", help="sort unmapped files outside-in (Trailmark single-revision compass; 0 map credit)")
    m_st.add_argument("--scope-dir", action="append", default=[], help="scope odometer to relative dir(s)")
    m_st.add_argument("--scope-subsystem", action="append", default=[], help="scope odometer to subsystem name(s)")
    m_rec = m_sub.add_parser("record", help="record a <=300-line AI decomposition chunk (invariants, state flow, creepy notes)")
    m_rec.add_argument("--file-path", required=True)
    m_rec.add_argument("--start-line", required=True, type=int)
    m_rec.add_argument("--end-line", required=True, type=int)
    m_rec.add_argument("--actor", required=True)
    m_rec.add_argument("--invariants", required=True)
    m_rec.add_argument("--state-flow", required=True)
    m_rec.add_argument("--creepy", default="")
    m_skip = m_sub.add_parser("justify-skip", help="justify skipping pure dead/generated data (subject to Challenger review)")
    m_skip.add_argument("--file-path", required=True)
    m_skip.add_argument("--actor", required=True)
    m_skip.add_argument("--reason", required=True)
    for mp in (m_st, m_rec, m_skip):
        mp.add_argument("--source", required=True, type=Path)
        mp.set_defaults(func=_cmd_map)

    p_nb = sub.add_parser("notebook", help="AI-authored persistent Research Blackboard (invariants, ownership, lock order, trust state)")
    nb_sub = p_nb.add_subparsers(dest="action", required=True)
    nb_add = nb_sub.add_parser("add", help="record an AI-discovered invariant or ownership transfer rule")
    nb_add.add_argument("--module", required=True)
    nb_add.add_argument("--category", required=True, choices=NOTEBOOK_CATEGORIES)
    nb_add.add_argument("--subject", required=True)
    nb_add.add_argument("--note", required=True)
    nb_add.add_argument("--site", default="")
    nb_add.add_argument("--source", type=Path)
    nb_add.add_argument("--actor", default="ai")
    nb_show = nb_sub.add_parser("show", help="list recorded notebook entries")
    nb_show.add_argument("--module", default="")
    nb_show.add_argument("--file-path", default="")
    nb_card = nb_sub.add_parser("card", help="render compact invariant card for fresh subagent injection")
    nb_card.add_argument("--module", action="append", default=[])
    nb_card.add_argument("--file-path", default="")
    for np in (nb_add, nb_show, nb_card):
        np.set_defaults(func=_cmd_notebook)

    p_qu = sub.add_parser("queue", help="AI-authored Cross-File Tension Queue (push, list, claim for fork_turns=none workers, submit)")
    q_sub = p_qu.add_subparsers(dest="action", required=True)
    q_push = q_sub.add_parser("push", help="push an AI-spotted creepy cross-file tension (TENSION-*) onto the queue")
    q_push.add_argument("--title", required=True)
    q_push.add_argument("--site", required=True, help="primary FILE:LINE")
    q_push.add_argument("--second-site", default="", help="optional second interacting FILE:LINE")
    q_push.add_argument("--module", default="")
    q_push.add_argument("--question", required=True)
    q_push.add_argument("--priority", default="high", choices=TENSION_PRIORITIES)
    q_push.add_argument("--rea", default="", help="optional OBS-TOOL-REA-* observation for source-vs-artifact differentials")
    q_push.add_argument("--source", type=Path)
    q_push.add_argument("--actor", default="ai")
    q_list = q_sub.add_parser("list", help="list tensions on the queue")
    q_list.add_argument("--status", default="all", choices=("all", "open", "claimed", "resolved"))
    q_claim = q_sub.add_parser("claim", help="claim next open TENSION-* with auto-injected Notebook card for a fresh subagent")
    q_claim.add_argument("--worker", required=True)
    q_claim.add_argument("--tension", default="")
    q_claim.add_argument("--source", type=Path)
    q_subm = q_sub.add_parser("submit", help="close a TENSION-* with VRD-* confirmed bug, confirmed-primitive (PRIM-* + TENSION-ESC-*), OR reached:true EXP-* + --guard")
    q_subm.add_argument("--tension", required=True)
    q_subm.add_argument("--worker", required=True)
    q_subm.add_argument("--resolution", required=True, choices=TENSION_RESOLUTIONS)
    q_subm.add_argument("--evidence", default="")
    q_subm.add_argument("--guard", action="append", default=[])
    q_subm.add_argument("--produces", action="append", default=[], help="capability/effect produced by confirmed-primitive (repeatable)")
    q_subm.add_argument("--requires", action="append", default=[], help="optional capability required by confirmed-primitive")
    q_subm.add_argument("--apparent-limit", default="", help="why confirmed-primitive currently appears limited/non-exploitable")
    q_subm.add_argument("--rubric-authority", default="", help="Weaponization Rubric Q1 answer (authority-carrier composition) when closing TENSION-ESC-* as falsified-safe/condition-blocked")
    q_subm.add_argument("--rubric-two-principal", default="", help="Weaponization Rubric Q2 answer (2-principal confused deputy) when closing TENSION-ESC-* as falsified-safe/condition-blocked")
    q_subm.add_argument("--rubric-desync", default="", help="Weaponization Rubric Q3 answer (UI/validator vs execution desync) when closing TENSION-ESC-* as falsified-safe/condition-blocked")
    q_subm.add_argument("--rubric-session-swap", default="", help="Escalation Rubric Q4 answer (Login CSRF / transferable device-code or flow-session swap) for self-only/flow primitives")
    q_subm.add_argument("--rubric-downstream-readers", default="", help="Escalation Rubric Q5 answer (secondary readers: Colab/PDF export, media reprocessor, scheduled/admin report SQL) for stored/upload primitives")
    q_subm.add_argument("--consumer-query", default="", help="OBS-TOOL-CPG-* callers|paired-consumers query on the defective carrier (required by Exhaust-All-Consumers gate)")
    q_subm.add_argument("--consumer-tested", action="append", default=[], help="'CONSUMER_OR_LIFETIME|EXP-...' proving each distinct consumer/lifetime was dynamically tested (repeatable)")
    q_subm.add_argument("--compose-probe", default="", help="PRB-* compose-multi-tier probe ID required before closing HTTP header/framing differential tensions")
    q_subm.add_argument(
        "--rollback-reuse-verified",
        action="store_true",
        help="confirm [1. trigger late error/reset -> 2. free/close -> 3. reallocate & access surviving handle/queue] was executed on setup/map/reset/error paths",
    )
    q_subm.add_argument("--notes", required=True)
    q_subm.add_argument("--source", type=Path)
    for qp in (q_push, q_list, q_claim, q_subm):
        qp.set_defaults(func=_cmd_queue)

    p_ch = sub.add_parser("challenge", help="mandatory originator-disjoint adversarial critique (REJECT_SHALLOW / ATTEST_DEEP)")
    ch_sub = p_ch.add_subparsers(dest="action", required=True)
    ch_pkt = ch_sub.add_parser("packet", help="emit blind-read adversarial packet for a fresh fork_turns=none Challenger")
    ch_pkt.add_argument("--subsystem", required=True)
    ch_pkt.add_argument("--source", required=True, type=Path)
    ch_subm = ch_sub.add_parser("submit", help="submit REJECT_SHALLOW (pushing new tensions) or ATTEST_DEEP (with counter-experiment)")
    ch_subm.add_argument("--subsystem", required=True)
    ch_subm.add_argument("--challenger", required=True)
    ch_subm.add_argument("--originator", default="")
    ch_subm.add_argument("--verdict", required=True, choices=CHALLENGE_VERDICTS)
    ch_subm.add_argument("--counter-experiment", default="")
    ch_subm.add_argument("--new-tension", action="append", default=[], help="FILE:LINE|title|question (repeatable on REJECT_SHALLOW)")
    ch_subm.add_argument("--primitive-attest", action="append", default=[], help="PRIM-* ID attested non-escalatable after independent counter-experiment (required on ATTEST_DEEP)")
    ch_subm.add_argument("--notes", required=True)
    ch_subm.add_argument("--source", type=Path)
    ch_inf = ch_sub.add_parser("infer", help="Epoch 3 Challenger-only Infer Pulse run (locked in Epochs 1 & 2)")
    ch_inf.add_argument("--subsystem", required=True)
    ch_inf.add_argument("--challenger", required=True)
    ch_inf.add_argument("--build-spec", required=True, type=Path, help="JSON argv build recipe ({command: [...], workingDirectory: '.'})")
    ch_inf.add_argument("--source", required=True, type=Path)
    ch_inf.add_argument("--timeout", type=float, default=120.0)
    for chp in (ch_pkt, ch_subm, ch_inf):
        chp.set_defaults(func=_cmd_challenge)

    p_cpg = sub.add_parser("cpg", help="read-before-query CPG/SVF/PhASAR microscope (inert OBS-TOOL-CPG-*, zero leads)")
    cpg_sub = p_cpg.add_subparsers(dest="action", required=True)
    cpg_idx = cpg_sub.add_parser("index", help="build/cache unified CPG index (Joern/AISEC/Go-callgraph; zero heuristic leads)")
    cpg_idx.add_argument("--source", required=True, type=Path)
    cpg_idx.add_argument("--joern-endpoint", default="")
    cpg_idx.add_argument("--scope-dir", action="append", default=[], help="scope CPG indexing to relative dir(s)")
    cpg_idx.add_argument("--scope-subsystem", action="append", default=[], help="scope CPG indexing to subsystem name(s)")
    cpg_idx.add_argument("--actor", default="ai")
    cpg_idx.add_argument("--timeout", type=float, default=20.0)
    cpg_q = cpg_sub.add_parser("query", help="exact-symbol query gated by --from-map MAP-* and 3-query throttle")
    cpg_q.add_argument("--from-map", required=True, help="valid MAP-* chunk proving code was read first")
    cpg_q.add_argument("--kind", required=True, choices=CPG_QUERY_KINDS)
    cpg_q.add_argument("--target", required=True, help="exact symbol or struct.field (no regex wildcards)")
    cpg_q.add_argument("--source", type=Path)
    cpg_q.add_argument("--depth", type=int, default=6)
    cpg_q.add_argument("--llvm-module", type=Path, help="pinned LLVM bitcode/IR (.bc/.ll) for may-alias / typestate")
    cpg_q.add_argument("--phasar-config", type=Path, help="AI-authored PhASAR JSON config for --kind typestate")
    cpg_q.add_argument("--joern-endpoint", default="")
    cpg_q.add_argument("--actor", default="ai")
    cpg_q.add_argument("--timeout", type=float, default=30.0)
    for cp_p in (cpg_idx, cpg_q):
        cp_p.set_defaults(func=_cmd_cpg)

    p_z3 = sub.add_parser("z3-solve", help="source-bound Z3 seed solver (mandatory --from-map & implementationBinding; runtimeValidated=false)")
    p_z3.add_argument("--from-map", required=True, help="valid MAP-* chunk proving code was read first")
    p_z3.add_argument("--spec", required=True, type=Path, help="JSON constraint spec with implementationBinding")
    p_z3.add_argument("--source", required=True, type=Path)
    p_z3.add_argument("--emit-dir", type=Path, help="directory to write concrete endian/UTF-8 seed files")
    p_z3.add_argument("--actor", default="ai")
    p_z3.add_argument("--timeout", type=int, default=30)
    p_z3.set_defaults(func=_cmd_z3_solve)

    p_rea = sub.add_parser("rea", help="REA reverse-engineering artifact differential gate (CAS-pinned, untrusted OBS-TOOL-REA-*)")
    rea_sub = p_rea.add_subparsers(dest="action", required=True)
    rea_ing = rea_sub.add_parser("ingest", help="validate and pin an REA static Evidence bundle against an artifact SHA-256")
    rea_ing.add_argument("--artifact", required=True, type=Path)
    rea_ing.add_argument("--evidence-json", required=True, type=Path)
    rea_ing.add_argument("--operation", required=True, choices=REA_OPERATIONS)
    rea_ing.add_argument("--source", type=Path)
    rea_ing.add_argument("--from-map", default="", help="optional MAP-* chunk for source-vs-artifact differential")
    rea_ing.add_argument("--actor", default="ai")
    rea_ing.set_defaults(func=_cmd_rea)

    p_swp = sub.add_parser("sweep", help="AI-authored custom .ql / .pysa sibling variant sweep (stock packs banned; 3-query throttle)")
    p_swp.add_argument("--source", required=True, type=Path)
    p_swp.add_argument("--from-verdict", default="", help="confirmed/recorded VRD-* ID motivating this sibling sweep")
    p_swp.add_argument("--from-map", default="", help="valid MAP-* chunk motivating this sibling sweep")
    p_swp.add_argument("--query", type=Path, help="AI-authored local .ql query file (stock packs banned)")
    p_swp.add_argument("--pysa-models", type=Path, help="directory of AI-authored .pysa boundary models")
    p_swp.add_argument("--codeql-db", type=Path, help="optional pinned CodeQL database directory")
    p_swp.add_argument("--actor", default="ai")
    p_swp.add_argument("--timeout", type=float, default=60.0)
    p_swp.set_defaults(func=_cmd_sweep)

    p_ep = sub.add_parser("epoch", help="inspect or advance the 3 mandatory exploration epochs (Epoch 1 -> 2 -> 3)")
    p_ep.add_argument("--source", type=Path)
    p_ep.add_argument("--scope-dir", action="append", default=[], help="scope epoch check to relative dir(s)")
    p_ep.add_argument("--scope-subsystem", action="append", default=[], help="scope epoch check to subsystem name(s)")
    p_ep.add_argument("--advance", action="store_true", help="advance to the next epoch when exit gates are satisfied")
    p_ep.set_defaults(func=_cmd_epoch)

    p_asm = sub.add_parser("assume", help="record/resolve typed Global Assumptions (ASSUME-*) linked to clean claims")
    p_asm.add_argument("--symbol", help="symbol or struct.field assumed (e.g. stream->dep_prev)")
    p_asm.add_argument("--precondition", help="invariant assumed to hold across callers/files")
    p_asm.add_argument("--site", default="", help="FILE:LINE relying on this assumption")
    p_asm.add_argument("--source", type=Path)
    p_asm.add_argument("--cell", default="", help="CELL-* ID relying on this assumption")
    p_asm.add_argument("--surface", default="", help="SURF-* ID")
    p_asm.add_argument("--resolve", default="", help="ASSUME-* ID to resolve")
    p_asm.add_argument("--outcome", choices=("held", "falsified"))
    p_asm.add_argument("--evidence", default="")
    p_asm.add_argument("--notes", default="")
    p_asm.add_argument("--actor", default="ai")
    p_asm.add_argument("--list", action="store_true")
    p_asm.add_argument("--open-only", action="store_true")
    p_asm.set_defaults(func=_cmd_assume)

    p_mod = sub.add_parser("model", help="maintain Target Mental Model & Invariant Card (ownership, lock_order, trust_state, field/endpoint/lifecycle policies)")
    p_mod.add_argument("--category", choices=MODEL_CATEGORIES)
    p_mod.add_argument("--subject", help="type, struct, or subsystem name")
    p_mod.add_argument("--rule", help="invariant rule (e.g. 'L1 -> L2 -> L3' or '+1 on submit; caller frees on <0')")
    p_mod.add_argument("--site", default="")
    p_mod.add_argument("--source", type=Path)
    p_mod.add_argument("--card", action="store_true", help="render compact <=25-line Type Invariant Card")
    p_mod.add_argument("--symbol", action="append", default=[])
    p_mod.add_argument("--file-path", default="")
    p_mod.add_argument("--check", action="store_true", help="flag code sites contradicting recorded Mental Model rules")
    p_mod.add_argument("--slices", action="store_true", help="emit vertical end-to-end slices paired with the Invariant Card")
    p_mod.add_argument("--max-slices", type=int, default=12)
    p_mod.add_argument("--list", action="store_true")
    p_mod.add_argument("--actor", default="ai")
    p_mod.set_defaults(func=_cmd_model)

    p_spc = sub.add_parser("spec", help="Normative Rule Matrix (SPEC-*) for RFC/contract MUST/MUST NOT must-reject oracles")
    p_spc.add_argument("--source-ref", help="spec citation (e.g. 'RFC 9113 §8.3.1')")
    p_spc.add_argument("--modality", choices=("MUST", "MUST NOT"))
    p_spc.add_argument("--rule-text", help="normative security requirement")
    p_spc.add_argument("--must-reject", default="", help="input payload/JSON that compliant code MUST reject")
    p_spc.add_argument("--expected-reject-status", type=int)
    p_spc.add_argument("--surface", default="")
    p_spc.add_argument("--bug-class", default="")
    p_spc.add_argument("--evaluate", default="", help="SPEC-* ID to dynamically evaluate against target or sibling backend/mode matrix")
    p_spc.add_argument("--spec-id", default="")
    p_spc.add_argument("--matrix-spec-ids", action="append", default=[], help="comma-separated sibling TargetSpec IDs (e.g. openssl,gnutls,wolfssl)")
    p_spc.add_argument("--matrix-driver", action="append", default=[], type=Path, help="repeatable sibling driver path for parity matrix evaluation")
    p_spc.add_argument("--matrix-input", action="append", default=[], help="repeatable LABEL:FILE sibling input mode (e.g. ip:ip.bin, hostname:host.bin)")
    p_spc.add_argument("--matrix-input-text", action="append", default=[], help="repeatable LABEL:TEXT sibling input mode")
    p_spc.add_argument("--driver", type=Path)
    p_spc.add_argument("--source", type=Path)
    p_spc.add_argument("--input", type=Path)
    p_spc.add_argument("--input-hex", default="")
    p_spc.add_argument("--stdin-text", default="")
    p_spc.add_argument("--actor", default="ai")
    p_spc.add_argument("--list", action="store_true")
    p_spc.set_defaults(func=_cmd_spec)

    p_retract = sub.add_parser("retract", help="withdraw a finding and atomically retract prior exports")
    p_retract.add_argument("--finding-id", required=True)
    p_retract.add_argument("--actor", required=True)
    p_retract.add_argument("--reason", required=True)
    p_retract.add_argument("--export", action="append", required=True, type=Path)
    p_retract.set_defaults(func=_cmd_retract)

    p_trace = sub.add_parser("trace", help="record or report structured execution traces and honest metering")
    p_trace.add_argument("--event-json", type=Path)
    p_trace.set_defaults(func=_cmd_trace)

    p_doc = sub.add_parser("doctor", help="probe sandbox, compiler, SQLite WAL, disk, and optional teardown capabilities")
    p_doc.add_argument("--min-free-gib", type=float, default=2.0)
    p_doc.add_argument("--test-docker-teardown", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_ready = sub.add_parser("lab-readiness", help="wait for staged systemd/container/HTTP application readiness")
    p_ready.add_argument("--systemd-unit")
    p_ready.add_argument("--container")
    p_ready.add_argument("--host", default="127.0.0.1")
    p_ready.add_argument("--port", type=int)
    p_ready.add_argument("--path", default="/")
    p_ready.add_argument("--tls", action="store_true")
    p_ready.add_argument("--auth-marker", action="append", default=[])
    p_ready.add_argument("--business-marker", action="append", default=[])
    p_ready.add_argument("--timeout", type=float, default=60.0)
    p_ready.add_argument("--interval", type=float, default=1.0)
    p_ready.set_defaults(func=_cmd_lab_readiness)

    p_inspect = sub.add_parser("lab-inspect", help="read one live process-root file without executing a container shell")
    p_inspect.add_argument("--pid", required=True, type=int)
    p_inspect.add_argument("--path", required=True)
    p_inspect.add_argument("--max-bytes", type=int, default=1024 * 1024)
    p_inspect.set_defaults(func=_cmd_lab_inspect)

    p_reset = sub.add_parser("lab-reset", help="reset one explicitly named lab container or systemd unit")
    target = p_reset.add_mutually_exclusive_group(required=True)
    target.add_argument("--container")
    target.add_argument("--systemd-unit")
    p_reset.set_defaults(func=_cmd_lab_reset)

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
    p_lead.add_argument("--depends-on", action="append", default=[], help="verdict or node ID this lead stands on")
    for parser in (p_lead, chn_rec):
        parser.add_argument("--requires", action="append", default=[], help="capability the attacker needs first")
        parser.add_argument("--produces", action="append", default=[], help="capability the bug gives")
    p_lead.set_defaults(func=_cmd_record_lead)

    p_bld = sub.add_parser("blindspots", help="audit file/package coverage diff, oracle asymmetry, and lockfile version drift")
    p_bld.add_argument("--source", type=Path)
    p_bld.add_argument("--max-sample", type=int, default=40)
    p_bld.set_defaults(func=_cmd_blindspots)

    p_cov = sub.add_parser("coverage", help="track every entry point x bug class as untested, clean, vulnerable or waived")
    cov = p_cov.add_subparsers(dest="action", required=True)
    cov_seed = cov.add_parser("seed", help="add discovered routes, Next.js entry points and registered targets")
    cov_add = cov.add_parser("add", help="add one entry point by hand")
    cov_add.add_argument("--kind", required=True, choices=SURFACE_KINDS)
    cov_add.add_argument("--name", required=True)
    cov_add.add_argument("--file-path", default="")
    cov_add.add_argument("--spec-id", default="")
    cov_add.add_argument("--bug-class", action="append", default=[], choices=tuple(BUG_CLASSES), help="extra class to track")
    cov_mark = cov.add_parser("mark", help="decide one or more cells, with evidence")
    cov_mark.add_argument("--surface", action="append", required=True, help="surface ID, or 'all' when waiving")
    cov_mark.add_argument("--bug-class", action="append", required=True, choices=(*BUG_CLASSES, "all"))
    cov_mark.add_argument("--status", required=True, choices=("untested", "clean", "vulnerable", "waived"))
    cov_mark.add_argument("--actor", required=True)
    cov_mark.add_argument("--notes", required=True, help="what was tested, or why the cell is waived")
    cov_mark.add_argument("--evidence", action="append", default=[], help="verdict ID, experiment/probe/run node ID, or blob SHA-256")
    cov_mark.add_argument("--evidence-file", action="append", default=[], type=Path)
    cov_mark.add_argument("--guard", action="append", default=[], help="structured guard citation FILE:START-END enforcing the invariant (required for clean)")
    cov_mark.add_argument("--assume", action="append", default=[], help="ASSUME-* ID(s) this clean claim relies on (auto-reopens cell if falsified)")
    cov_show = cov.add_parser("show", help="list open cells with their guides and oracles")
    p_fin = sub.add_parser("finish", help="close the campaign; exits 1 while ledger, blindspots, frontiers, or depth budgets are unmet")
    p_fin.add_argument("--depth", default="standard", choices=("standard", "deep", "exhaustive"), help="campaign depth budget enforcement tier")
    p_fin.add_argument("--scope-dir", action="append", default=[], help="scope closure check to relative dir(s)")
    p_fin.add_argument("--scope-subsystem", action="append", default=[], help="scope closure check to subsystem name(s)")
    for parser in (cov_show, p_fin):
        parser.add_argument("--max-items", type=int, default=40)
    for parser in (cov_seed, cov_add, cov_mark, cov_show, p_fin):
        parser.add_argument("--source", type=Path)
        parser.set_defaults(func=_cmd_finish if parser is p_fin else _cmd_coverage)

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
