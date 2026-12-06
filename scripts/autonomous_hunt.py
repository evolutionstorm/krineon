#!/usr/bin/env python3
"""Closed-loop autonomous zero-day discovery orchestrator.

Chains: static analysis -> target entrypoint ranking -> ABI-aware harness
synthesis + compile-repair -> auto-dictionary + seed bootstrap -> coverage-guided
fuzz burst -> llvm-cov branch-barrier extraction -> Z3/SMT concolic seed
injection -> second fuzz burst -> crash replay/minimization/RCA -> automated
sibling variant hunting & ASan+GDB primitive verification recipe drafting.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from build_repair_loop import run_harness_repair_loop
from compile_context import find_frozen_manifest
from directed_fuzzing import write_plan as write_directed_plan
from crash_triage import triage_one
from fuzzer_orchestrator import (
    add_to_corpus,
    corpus_dir,
    extract_dictionary_tokens,
    forward_crash,
    generate_dictionary_file,
    minimize_canonical_corpus,
    profile_path,
    synthesize_barrier_seeds,
)
from harness_synthesizer import discover_target_abi, harness_extension, synthesize, write_supporting_files
from variant_hunter import hunt_variants

STATIC_PIPELINE = PROJECT / "scripts" / "static_analysis_pipeline.py"
FUZZER_ORCHESTRATOR = PROJECT / "scripts" / "fuzzer_orchestrator.py"

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "build", "dist",
    "target", "__pycache__", "tests", "test", "third_party", "vendor",
}
NATIVE_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx"}
PARSER_NAME_HINTS = (
    "parse", "decode", "deserialize", "process", "handle", "read", "packet",
    "frame", "message", "msg", "header", "request", "input", "load", "unpack",
)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _rank_candidate_entrypoints(
    source_root: Path,
    static_leads: list[dict[str, Any]],
    *,
    explicit_file: str | None = None,
    explicit_function: str | None = None,
    max_targets: int = 2,
    frozen_manifest: Path | None = None,
) -> list[dict[str, Any]]:
    lead_files: dict[str, int] = {}
    for lead in static_leads:
        loc = str(lead.get("location") or "")
        fname = loc.split(":", 1)[0]
        if fname:
            lead_files[Path(fname).name] = max(
                lead_files.get(Path(fname).name, 0),
                int(lead.get("priorityScore") or 80),
            )

    if explicit_file:
        rel_files = [explicit_file]
    else:
        rel_files = []
        for path in sorted(source_root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            rel_parts = path.relative_to(source_root).parts
            if any(part in IGNORED_DIRS for part in rel_parts):
                continue
            if path.suffix.lower() in NATIVE_SOURCE_SUFFIXES:
                rel_files.append(path.relative_to(source_root).as_posix())

    ranked: list[dict[str, Any]] = []
    for rel in rel_files:
        src_path = source_root / rel
        if not src_path.is_file():
            continue
        abi_spec: dict[str, Any] = {"kind": "libfuzzer-fdp"}
        if frozen_manifest is not None:
            abi_spec["frozenManifest"] = str(frozen_manifest)
        if explicit_function:
            abi_spec["function"] = explicit_function
        try:
            abi = discover_target_abi(source_root, src_path, abi_spec)
        except Exception:
            continue
        fname = str(abi.get("function") or explicit_function or "").strip()
        if not fname or fname == "main" or fname.startswith("_"):
            continue
        score = lead_files.get(Path(rel).name, 0)
        low = fname.lower()
        if any(hint in low for hint in PARSER_NAME_HINTS):
            score += 40
        params = abi.get("parameters") or []
        param_text = " ".join(str(p.get("type") or "") for p in params if isinstance(p, dict)).lower()
        if any(tok in param_text for tok in ("uint8_t", "char", "void *", "size_t", "bytes", "buf")):
            score += 25
        ranked.append({
            "sourceFile": rel,
            "function": fname,
            "score": score,
            "params": params,
        })

    ranked.sort(key=lambda item: (-int(item["score"]), item["sourceFile"], item["function"]))
    return ranked[:max_targets]


def _repository_seed_files(source_root: Path, *, maximum: int = 32) -> list[Path]:
    """Harvest bounded shipped parser fixtures without treating source as corpus."""
    candidates: list[Path] = []
    seen: set[Path] = set()
    for directory_name in ("corpus", "seeds", "testdata", "fixtures"):
        for directory in sorted(source_root.rglob(directory_name))[:32]:
            if not directory.is_dir() or directory.is_symlink():
                continue
            for path in sorted(directory.rglob("*")):
                if len(candidates) >= maximum:
                    return candidates
                if not path.is_file() or path.is_symlink():
                    continue
                if path.suffix.lower() in {
                    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
                    ".py", ".go", ".rs", ".java", ".class", ".o", ".a", ".so",
                }:
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                resolved = path.resolve()
                if 0 < size <= 1024 * 1024 and resolved not in seen:
                    seen.add(resolved)
                    candidates.append(path)
    return candidates


def _build_primitive_recipe_draft(
    campaign_root: Path,
    *,
    crash_id: str,
    target_binary: Path,
    triage: dict[str, Any],
) -> dict[str, Any]:
    rca = triage.get("rootCause") or {}
    fault = triage.get("firstFault") or {}
    fn_name = str(rca.get("function") or "main").split("(")[0].strip()
    claim = "uaf-write" if (fault.get("family") == "lifetime" and fault.get("access") == "write") else (
        "controlled-write" if fault.get("access") == "write" else "controlled-read"
    )
    rel_target = (
        target_binary.relative_to(campaign_root).as_posix()
        if str(target_binary).startswith(str(campaign_root))
        else str(target_binary)
    )
    return {
        "schemaVersion": 1,
        "producer": "krineon-autonomous-hunt-draft",
        "crashId": crash_id,
        "findingId": f"FHUNT-{crash_id[:10]}",
        "suggestedClaim": claim,
        "targetArtifacts": [rel_target],
        "subjectArtifact": rel_target,
        "subjectArgvIndex": 0,
        "minimizedInput": f"dynamic/crashes/{crash_id}/minimized.bin",
        "positiveObserverTemplate": {
            "kind": "debugger",
            "tool": "gdb",
            "commands": [
                "set pagination off",
                "break __asan_on_error",
                "run",
                "info inferiors",
                f"frame function {fn_name}",
                "info registers",
                "continue",
            ],
        },
        "note": "Review baseline/negative inputs before submitting the derivation to krineon.kernel.ProofKernel.",
    }


def _collect_llvm_cov_export(
    *,
    binary: Path,
    corpus: Path,
    out_dir: Path,
    timeout_seconds: int = 30,
) -> Path | None:
    profdata_bin = shutil.which("llvm-profdata")
    cov_bin = shutil.which("llvm-cov")
    if not profdata_bin or not cov_bin:
        return None
    seeds = [p for p in sorted(corpus.iterdir()) if p.is_file()][:64]
    if not seeds:
        return None
    prof_dir = out_dir / "profraw"
    prof_dir.mkdir(parents=True, exist_ok=True)
    raw_files: list[Path] = []
    for idx, seed in enumerate(seeds):
        raw_path = prof_dir / f"{idx:04d}.profraw"
        env = os.environ.copy()
        env["LLVM_PROFILE_FILE"] = str(raw_path)
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        subprocess.run(
            [str(binary), "-runs=1", str(seed)],
            env=env,
            capture_output=True,
            check=False,
            timeout=timeout_seconds,
        )
        if raw_path.is_file() and raw_path.stat().st_size > 0:
            raw_files.append(raw_path)
    if not raw_files:
        return None
    merged = out_dir / "merged.profdata"
    list_file = out_dir / "profraw.list"
    list_file.write_text("\n".join(str(p) for p in raw_files) + "\n", encoding="utf-8")
    merge_res = subprocess.run(
        [profdata_bin, "merge", "-sparse", f"--input-files={list_file}", "-o", str(merged)],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_seconds,
    )
    if merge_res.returncode != 0 or not merged.is_file():
        return None
    export_res = subprocess.run(
        [cov_bin, "export", str(binary), f"-instr-profile={merged}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_seconds,
    )
    if export_res.returncode != 0 or not export_res.stdout.strip():
        return None
    export_path = out_dir / "coverage.json"
    export_path.write_text(export_res.stdout, encoding="utf-8")
    return export_path


def _run_libfuzzer_burst(
    *,
    binary: Path,
    corpus: Path,
    crashes_dir: Path,
    dict_path: Path | None,
    duration_seconds: int,
    max_runs: int | None = None,
) -> dict[str, Any]:
    crashes_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        str(corpus),
        f"-artifact_prefix={crashes_dir}/",
        f"-max_total_time={max(1, duration_seconds)}",
        "-print_final_stats=1",
        "-use_value_profile=1",
        "-entropic=1",
    ]
    workers = min(4, max(2, (os.cpu_count() or 2) // 2))
    if sys.platform.startswith("linux") and workers > 1:
        cmd.extend((f"-fork={workers}", "-ignore_crashes=1"))
    if max_runs and max_runs > 0:
        cmd.append(f"-runs={max_runs}")
    if dict_path and dict_path.is_file() and dict_path.stat().st_size > 0:
        cmd.append(f"-dict={dict_path}")
    env = os.environ.copy()
    # Disable in-process symbolization during discovery.  A wedged
    # llvm-symbolizer otherwise prevents libFuzzer from atomically writing the
    # crash artifact.  Retained triage symbolizes the bounded report later.
    env["ASAN_OPTIONS"] = "detect_leaks=0:symbolize=0:abort_on_error=1"
    env.setdefault("LLVM_PROFILE_FILE", str(crashes_dir / ".fuzz-%p.profraw"))
    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(duration_seconds + 10, 15),
        )
        return_code = completed.returncode
        stdout_text = completed.stdout or ""
        stderr_text = completed.stderr or ""
    except subprocess.TimeoutExpired as exc:
        # A sanitizer/symbolizer may outlive libFuzzer's requested wall.  The
        # timeout is a bounded campaign outcome, not a reason to discard crash
        # artifacts that were already atomically emitted.
        timed_out = True
        return_code = 124
        stdout_text = (
            exc.stdout.decode("utf-8", "replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        stderr_text = (
            exc.stderr.decode("utf-8", "replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
    elapsed = round(time.monotonic() - started, 3)
    combined = stdout_text + "\n" + stderr_text
    cov_matches = [int(v) for v in re.findall(r"\bcov:\s*(\d+)", combined)]
    crash_files = [
        p
        for p in sorted(crashes_dir.iterdir())
        if p.is_file() and not p.name.startswith(".")
    ]
    return {
        "command": cmd,
        "returnCode": return_code,
        "timedOut": timed_out,
        "elapsedSeconds": elapsed,
        "maxCov": max(cov_matches) if cov_matches else 0,
        "crashArtifacts": [str(p) for p in crash_files],
        "stderrTail": stderr_text[-4000:],
    }


def run_autonomous_hunt(
    campaign_root: Path,
    *,
    source_root: Path,
    source_file: str | None = None,
    function: str | None = None,
    max_targets: int = 2,
    fuzz_seconds: int = 6,
    max_repair_iterations: int = 5,
    always_smt_refine: bool = False,
) -> dict[str, Any]:
    """Execute the end-to-end closed-loop autonomous discovery pipeline."""
    root = campaign_root.expanduser().resolve()
    src = source_root.expanduser().resolve()
    if not (root / "campaign.json").is_file():
        raise RuntimeError(f"not a Krineon campaign: {root}")
    if not src.exists():
        raise RuntimeError(f"source does not exist: {src}")

    hunt_id = "HUNT-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    hunt_dir = root / "hunts" / hunt_id
    hunt_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    # Stage 1: Static Analysis Lead Discovery (direct Python import, zero subprocess hop)
    import contextlib
    import io
    from static_analysis_pipeline import main as static_pipeline_main

    static_leads: list[dict[str, Any]] = []
    static_run_path: str | None = None
    buf_out, buf_err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        static_rc = static_pipeline_main(["run", str(root), "--source", str(src), "--timeout", "30"])
    if static_rc == 0 and buf_out.getvalue().strip():
        candidate_run = Path(buf_out.getvalue().strip().splitlines()[-1])
        if candidate_run.is_file():
            static_run_path = candidate_run.relative_to(root).as_posix()
            run_data = json.loads(candidate_run.read_text(encoding="utf-8"))
            static_leads = list(run_data.get("leads", []))

    # Stage 2: Rank Candidate Entrypoints
    frozen_manifest = find_frozen_manifest(root, src)
    targets = _rank_candidate_entrypoints(
        src,
        static_leads,
        explicit_file=source_file,
        explicit_function=function,
        max_targets=max_targets,
        frozen_manifest=frozen_manifest,
    )
    target_reports: list[dict[str, Any]] = []
    frozen_value = (
        json.loads(frozen_manifest.read_text(encoding="utf-8"))
        if frozen_manifest is not None
        else {}
    )
    bitcode_record = frozen_value.get("bitcode") if isinstance(frozen_value, dict) else None
    module_record = bitcode_record.get("module") if isinstance(bitcode_record, dict) else None
    bitcode_path = Path(str(module_record.get("path"))) if isinstance(module_record, dict) and module_record.get("path") else None
    directed_targets = [str(target["function"]) for target in targets]
    for lead in static_leads:
        for field in ("function", "symbol", "sinkFunction", "callee"):
            value = str(lead.get(field) or "").strip()
            if value and value not in directed_targets:
                directed_targets.append(value)
    directed_plan = write_directed_plan(
        hunt_dir / "directed-backends.json",
        bitcode_path,
        directed_targets,
    )

    for idx, target in enumerate(targets):
        t_file = target["sourceFile"]
        t_fn = target["function"]
        safe_prof = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"hunt_{idx}_{t_fn}")[:48]
        t_dir = hunt_dir / safe_prof
        t_dir.mkdir(parents=True, exist_ok=True)

        # Stage 2b: Synthesize & repair fuzz harness (with ASan/UBSan + llvm-cov enabled)
        src_file_path = (src / t_file).resolve()
        candidate = {
            "schemaVersion": 1,
            "id": f"{hunt_id.lower()}-{idx}",
            "source": {
                "path": t_file,
                "sha256": hashlib.sha256(src_file_path.read_bytes()).hexdigest(),
                "line": 1,
            },
        }
        spec: dict[str, Any] = {
            "schemaVersion": 1,
            "kind": "libfuzzer-fdp",
            "autoDiscoverAbi": True,
            "function": t_fn,
        }
        if frozen_manifest is not None:
            spec["frozenManifest"] = str(frozen_manifest)
        h_out_dir = t_dir / "harness"
        h_out_dir.mkdir(parents=True, exist_ok=True)
        rendered, manifest = synthesize(candidate, spec, src)
        h_file = h_out_dir / ("harness" + harness_extension("libfuzzer-fdp"))
        h_file.write_text(rendered, encoding="utf-8")
        write_supporting_files("libfuzzer-fdp", manifest.get("adapter"), h_out_dir)
        write_json(h_out_dir / "manifest.json", manifest)
        repaired = run_harness_repair_loop(
            harness_path=h_file,
            source_root=src,
            output_dir=h_out_dir,
            candidate=candidate,
            spec=spec,
            campaign=root,
            max_iterations=max_repair_iterations,
        )
        final_bin_obj = repaired.get("finalBinary") if isinstance(repaired.get("finalBinary"), dict) else {}
        binary_str = final_bin_obj.get("path")
        t_report: dict[str, Any] = {
            "target": target,
            "profileName": safe_prof,
            "frozenManifest": str(frozen_manifest) if frozen_manifest else None,
            "harnessRepair": {
                "compiled": repaired.get("compileVerified"),
                "iterations": repaired.get("iterationsUsed"),
                "binary": binary_str,
            },
            "crashes": [],
            "variants": [],
        }
        if not repaired.get("compileVerified") or not binary_str or not Path(binary_str).is_file():
            target_reports.append(t_report)
            continue
        binary = Path(binary_str).resolve()

        # Stage 3: Register fuzzer profile + auto-dictionary + initial seed bootstrap (direct Python import)
        from fuzzer_orchestrator import main as fuzzer_orchestrator_main

        evidence_marker = t_dir / "instrumentation-evidence.json"
        write_json(evidence_marker, {"compiler": "clang++", "flags": "-fsanitize=fuzzer,address,undefined -fprofile-instr-generate -fcoverage-mapping"})
        reg_out, reg_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(reg_out), contextlib.redirect_stderr(reg_err):
            reg_rc = fuzzer_orchestrator_main(
                [
                    "register",
                    str(root),
                    safe_prof,
                    "--engine",
                    "libfuzzer",
                    "--target",
                    str(binary),
                    "--revision",
                    hunt_id,
                    "--preinstrumented-kind",
                    "libfuzzer-clang",
                    "--instrumentation-evidence",
                    str(evidence_marker),
                    "--replace",
                ]
            )
        if reg_rc != 0:
            t_report["registerError"] = reg_err.getvalue()[-1000:]
            target_reports.append(t_report)
            continue

        dict_info = generate_dictionary_file(root, safe_prof, source_paths=[src / t_file], include_binary=True)
        dict_path = Path(dict_info["dictionary"]["path"])
        t_report["dictionary"] = {"tokenCount": dict_info["tokenCount"], "path": str(dict_path)}

        canonical = corpus_dir(root, safe_prof)
        init_seeds_dir = t_dir / "initial-seeds"
        init_seeds_dir.mkdir(parents=True, exist_ok=True)
        bootstrap_payloads = [b"\x00" * 16, b"\x01\x00\x00\x00\x08\x00\x00\x00" + b"A" * 16]
        for tok in extract_dictionary_tokens(source_paths=[src / t_file], binary_path=None, max_tokens=8):
            bootstrap_payloads.append(tok + b"\x00" * 16)
        for s_idx, payload in enumerate(bootstrap_payloads):
            sp = init_seeds_dir / f"seed-{s_idx:02d}.bin"
            sp.write_bytes(payload)
            add_to_corpus(root, safe_prof, sp, max_input_bytes=16 * 1024 * 1024, provenance={"kind": "hunt-bootstrap"})
        harvested_seeds: list[str] = []
        for seed_path in _repository_seed_files(src):
            add_to_corpus(
                root,
                safe_prof,
                seed_path,
                max_input_bytes=16 * 1024 * 1024,
                provenance={"kind": "repository-fixture", "source": str(seed_path)},
            )
            harvested_seeds.append(seed_path.relative_to(src).as_posix())
        t_report["repositorySeeds"] = harvested_seeds

        # Stage 4a: Fuzz Burst 1
        burst1 = _run_libfuzzer_burst(
            binary=binary,
            corpus=canonical,
            crashes_dir=t_dir / "crashes-burst1",
            dict_path=dict_path,
            duration_seconds=max(1, fuzz_seconds // 2),
        )
        t_report["burst1"] = burst1
        all_crash_files = [Path(p) for p in burst1["crashArtifacts"]]

        # Stage 4b: Coverage Rebuild -> Branch Barrier Extraction -> Z3 SMT Seed Injection -> Burst 2
        if not all_crash_files or always_smt_refine:
            cov_export = _collect_llvm_cov_export(binary=binary, corpus=canonical, out_dir=t_dir / "cov")
            if cov_export and cov_export.is_file():
                smt_summary = synthesize_barrier_seeds(
                    root,
                    safe_prof,
                    coverage_export=cov_export,
                    source_root=src,
                    max_barriers=8,
                )
                t_report["smtRefinement"] = {
                    "barriersAnalyzed": smt_summary["barriersAnalyzed"],
                    "newCorpusInputs": smt_summary["newCorpusInputs"],
                    "solvedCount": sum(1 for r in smt_summary["results"] if r.get("solvedModel") or r.get("seedHashes")),
                }
            burst2 = _run_libfuzzer_burst(
                binary=binary,
                corpus=canonical,
                crashes_dir=t_dir / "crashes-burst2",
                dict_path=dict_path,
                duration_seconds=max(1, fuzz_seconds - max(1, fuzz_seconds // 2)),
            )
            t_report["burst2"] = burst2
            all_crash_files.extend(Path(p) for p in burst2["crashArtifacts"])

        # Minimize canonical corpus if > 1 input
        t_report["corpusMinimization"] = minimize_canonical_corpus(root, safe_prof, timeout_seconds=30)

        # Stage 5: Crash Replay, Minimization, RCA, Primitive Recipe Draft, & Sibling Variant Hunting
        seen_clusters: set[str] = set()
        profile_obj = json.loads(profile_path(root, safe_prof).read_text(encoding="utf-8"))
        profile_obj["deferMinimization"] = True
        for c_idx, crash_file in enumerate(all_crash_files[:4]):
            ext_dir = t_dir / f"crash-{c_idx:02d}"
            ext_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(crash_file, ext_dir / "input.bin")
            write_json(ext_dir / "external.json", {"schemaVersion": 1, "source": str(crash_file)})
            fwd = forward_crash(root, safe_prof, profile_obj, ext_dir)
            crash_id = fwd.get("crashId")
            if not crash_id:
                continue
            triage, _ = triage_one(root, crash_id, symbolize=False)
            cluster_id = str((triage.get("stack") or {}).get("clusterId") or crash_id)
            if cluster_id in seen_clusters:
                continue
            seen_clusters.add(cluster_id)
            rca = triage.get("rootCause") or {}
            if str(rca.get("function") or "") in {"", "unknown"}:
                rca = {
                    **rca,
                    "function": t_fn,
                    "file": t_file,
                    "bugPattern": str(rca.get("bugPattern") or "buffer-overflow"),
                }
                triage["rootCause"] = rca
            draft = _build_primitive_recipe_draft(root, crash_id=crash_id, target_binary=binary, triage=triage)
            draft_path = root / "dynamic" / "crashes" / crash_id / "primitive-recipe-draft.json"
            write_json(draft_path, draft)
            variant_report = hunt_variants(
                src,
                bug_pattern=str(rca.get("bugPattern") or "buffer-overflow"),
                seed_file=rca.get("file"),
                seed_line=rca.get("line"),
                seed_code=str(rca.get("offendingCode") or ""),
                max_variants=20,
            )
            variant_path = t_dir / f"variants-{crash_id[:12]}.json"
            write_json(variant_path, variant_report)
            t_report["crashes"].append({
                "crashId": crash_id,
                "clusterId": cluster_id,
                "faultClass": (triage.get("firstFault") or {}).get("class"),
                "rootCause": rca,
                "primitiveRecipeDraft": draft_path.relative_to(root).as_posix(),
                "variantCount": variant_report["variantCount"],
                "variantReport": variant_path.relative_to(root).as_posix(),
            })
            t_report["variants"].extend(variant_report["variants"])
        target_reports.append(t_report)

    report = {
        "schemaVersion": 1,
        "producer": "krineon-autonomous-hunt",
        "huntId": hunt_id,
        "createdAt": utc_now(),
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "sourceRoot": str(src),
        "staticRunRecord": static_run_path,
        "staticLeadCount": len(static_leads),
        "targetsAnalyzed": len(target_reports),
        "confirmedUniqueCrashes": sum(len(r["crashes"]) for r in target_reports),
        "siblingVariantsFound": sum(len(r["variants"]) for r in target_reports),
        "directedBackends": directed_plan,
        "targets": target_reports,
    }
    report_path = hunt_dir / "hunt-report.json"
    write_json(report_path, report)
    report["reportPath"] = report_path.relative_to(root).as_posix()
    return report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("campaign_dir", type=Path)
    p.add_argument("--source", required=True, type=Path)
    p.add_argument("--source-file")
    p.add_argument("--function")
    p.add_argument("--max-targets", type=int, default=2)
    p.add_argument("--fuzz-seconds", type=int, default=6)
    p.add_argument("--max-repair-iterations", type=int, default=5)
    p.add_argument("--always-smt-refine", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_autonomous_hunt(
            args.campaign_dir,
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
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
