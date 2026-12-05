#!/usr/bin/env python3
"""Run Krineon's built-in multi-class QA rediscovery benchmark suite and emit a scorecard."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from autonomous_hunt import run_autonomous_hunt
from binary_layout_analysis import audit_mitigations
from cpg_to_smt import build_query, run_z3
from fuzzer_orchestrator import synthesize_barrier_seeds
from source_ast import extract_guard_at_line
from variant_hunter import hunt_variants, verify_patch_fix

DEFAULT_SUITE_DIR = PROJECT / "benchmarks" / "suite"
HARNESS = PROJECT / "scripts" / "research_harness.py"
STATIC_PIPELINE = PROJECT / "scripts" / "static_analysis_pipeline.py"
FUZZER_ORCHESTRATOR = PROJECT / "scripts" / "fuzzer_orchestrator.py"


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _init_temp_campaign(tmp_root: Path, name: str) -> Path:
    campaign = tmp_root / "campaign"
    subprocess.run(
        [
            sys.executable,
            str(HARNESS),
            "init",
            str(campaign),
            "--target",
            name,
            "--repo",
            f"https://example.invalid/benchmarks/{name}",
            "--commit",
            "b" * 40,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    cpath = campaign / "campaign.json"
    cdata = json.loads(cpath.read_text(encoding="utf-8"))
    cdata["mode"] = "local-lab"
    cdata["authorization"]["confirmed"] = True
    cdata["authorization"]["allowedEnvironment"] = "local-benchmark-suite"
    cdata["authorization"]["basis"] = "built-in Krineon QA benchmark suite"
    cpath.write_text(json.dumps(cdata, indent=2) + "\n", encoding="utf-8")
    return campaign


def _run_case_autonomous_hunt(case_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    if not (shutil.which("clang++") and shutil.which("llvm-profdata") and shutil.which("llvm-cov")):
        return {"status": "skipped", "reason": "clang++/llvm-profdata/llvm-cov unavailable"}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="krineon-bench-01-") as tmp:
        tmp_path = Path(tmp)
        campaign = _init_temp_campaign(tmp_path, spec["id"])
        report = run_autonomous_hunt(
            campaign,
            source_root=case_dir,
            source_file=spec["sourceFile"],
            function=spec["function"],
            max_targets=1,
            fuzz_seconds=int(spec.get("fuzzSeconds") or 6),
        )
        elapsed = round(time.monotonic() - started, 3)
        target = report["targets"][0] if report.get("targets") else {}
        compiled = bool((target.get("harnessRepair") or {}).get("compiled"))
        crashes = target.get("crashes") or []
        crash_found = len(crashes) >= 1
        fault_ok = crash_found and spec["expectedFaultSubstring"] in str(crashes[0].get("faultClass") or "")
        rca_ok = crash_found and (crashes[0].get("rootCause") or {}).get("function") == spec["expectedRootCauseFunction"]
        variants = target.get("variants") or []
        variant_ok = any(spec["expectedVariantFile"] in str(v.get("location") or "") for v in variants)
        passed = compiled and crash_found and fault_ok and rca_ok and variant_ok
        return {
            "status": "passed" if passed else "failed",
            "elapsedSeconds": elapsed,
            "metrics": {
                "harnessCompiled": compiled,
                "crashDiscovered": crash_found,
                "faultClassified": fault_ok,
                "rootCauseMatched": rca_ok,
                "siblingVariantFound": variant_ok,
            },
        }


def _run_case_smt_variant_patch(case_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    z3_bin = shutil.which("z3")
    clang_bin = shutil.which("clang")
    if not (z3_bin and clang_bin):
        return {"status": "skipped", "reason": "z3 or clang unavailable"}
    started = time.monotonic()
    smt = build_query(spec["smtWitness"], invariant_break=True)
    z3_res = run_z3(smt, z3_bin, 15, ["count", "sz"])
    smt_ok = z3_res.get("verdict") == "sat"

    vrep = hunt_variants(
        case_dir,
        bug_pattern=spec["bugPattern"],
        seed_file=spec["primaryFile"],
        seed_line=int(spec["seedLine"]),
        seed_code=str(spec.get("seedCode") or ""),
    )
    variant_locs = [v["location"] for v in vrep.get("variants", [])]
    variant_ok = spec["expectedVariantLocation"] in variant_locs

    patch_res = verify_patch_fix(
        case_dir,
        patch_file=case_dir / spec["patchFile"],
        build_command=[clang_bin, "-O0", "-g", "-fsanitize=address", spec["primaryFile"], "-o", "{work}/dec"],
        repro_command=["{work}/dec", "repro"],
        test_command=["{work}/dec", "unit"],
    )
    patch_ok = bool(patch_res.get("rootCauseConfirmedByPatch"))
    elapsed = round(time.monotonic() - started, 3)
    passed = smt_ok and variant_ok and patch_ok
    return {
        "status": "passed" if passed else "failed",
        "elapsedSeconds": elapsed,
        "metrics": {
            "smtSolved": smt_ok,
            "siblingVariantFound": variant_ok,
            "patchVerified": patch_ok,
        },
    }


def _run_case_static_uaf(case_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    if not shutil.which("cppcheck"):
        return {"status": "skipped", "reason": "cppcheck unavailable"}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="krineon-bench-03-") as tmp:
        campaign = _init_temp_campaign(Path(tmp), spec["id"])
        proc = subprocess.run(
            [sys.executable, str(STATIC_PIPELINE), "run", str(campaign), "--source", str(case_dir), "--timeout", "30"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        static_ok = False
        if proc.returncode == 0 and proc.stdout.strip():
            run_rec = json.loads(Path(proc.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            leads = run_rec.get("leads", [])
            static_ok = any(
                lead.get("tool") == "cppcheck"
                and lead.get("kind") == spec["expectedStaticKind"]
                and spec["primaryFile"] in str(lead.get("location") or "")
                for lead in leads
            )
        vrep = hunt_variants(
            case_dir,
            bug_pattern="uaf-lifetime",
            seed_file=spec["primaryFile"],
            seed_line=13,
        )
        variant_ok = any(spec["expectedVariantFile"] in str(v.get("location") or "") for v in vrep.get("variants", []))
        elapsed = round(time.monotonic() - started, 3)
        passed = static_ok and variant_ok
        return {
            "status": "passed" if passed else "failed",
            "elapsedSeconds": elapsed,
            "metrics": {
                "staticLeadDetected": static_ok,
                "siblingVariantFound": variant_ok,
            },
        }


def _run_case_smt_branch_barrier(case_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    if not (shutil.which("clang++") and shutil.which("z3")):
        return {"status": "skipped", "reason": "clang++ or z3 unavailable"}
    started = time.monotonic()
    src_file = case_dir / spec["sourceFile"]
    guard = extract_guard_at_line(src_file, int(spec["barrierLine"]))
    guard_ok = bool(guard and guard.get("enclosingFunction") == spec["expectedFunction"] and guard.get("expression"))

    with tempfile.TemporaryDirectory(prefix="krineon-bench-04-") as tmp:
        tmp_path = Path(tmp)
        campaign = _init_temp_campaign(tmp_path, spec["id"])
        fuzzer_bin = tmp_path / "gate_fuzz"
        subprocess.run(
            ["clang++", "-O1", "-g", "-fsanitize=fuzzer,address", str(src_file), "-o", str(fuzzer_bin)],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        ev = tmp_path / "ev.txt"
        ev.write_text("libfuzzer-clang\n", encoding="utf-8")
        subprocess.run(
            [
                sys.executable, str(FUZZER_ORCHESTRATOR), "register", str(campaign), "gate",
                "--engine", "libfuzzer", "--target", str(fuzzer_bin), "--revision", "bench",
                "--preinstrumented-kind", "libfuzzer-clang", "--instrumentation-evidence", str(ev),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        cov_json = tmp_path / "cov.json"
        ln = int(spec["barrierLine"])
        cov_json.write_text(
            json.dumps({"data": [{"files": [{"filename": str(src_file), "branches": [[ln, 9, ln, 38, 0, 5]]}]}]}),
            encoding="utf-8",
        )
        smt_rec = synthesize_barrier_seeds(campaign, "gate", coverage_export=cov_json, source_root=case_dir)
        models = [r["solvedModel"] for r in smt_rec.get("results", []) if r.get("solvedModel")]
        expected_model = spec.get("expectedModel") or {}
        model_ok = bool(models) and all(models[0].get(k) == v for k, v in expected_model.items())
        seeds_injected = smt_rec.get("newCorpusInputs", 0) >= 1
        elapsed = round(time.monotonic() - started, 3)
        passed = guard_ok and model_ok and seeds_injected
        return {
            "status": "passed" if passed else "failed",
            "elapsedSeconds": elapsed,
            "metrics": {
                "guardExtracted": guard_ok,
                "guardProvider": guard.get("provider") if guard else None,
                "smtSolved": model_ok,
                "seedsInjected": seeds_injected,
            },
        }


def _run_case_binary_hardening(case_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    clang_bin = shutil.which("clang")
    if not (clang_bin and shutil.which("readelf")):
        return {"status": "skipped", "reason": "clang or readelf unavailable"}
    started = time.monotonic()
    src_file = case_dir / spec["sourceFile"]
    with tempfile.TemporaryDirectory(prefix="krineon-bench-05-") as tmp:
        tmp_path = Path(tmp)
        weak_bin = tmp_path / "weak"
        hard_bin = tmp_path / "hardened"
        subprocess.run(
            [
                clang_bin, "-O0", "-fno-stack-protector", "-no-pie",
                "-Wl,-z,norelro", "-Wl,-z,execstack",
                str(src_file), "-o", str(weak_bin),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        subprocess.run(
            [
                clang_bin, "-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong",
                "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
                str(src_file), "-o", str(hard_bin),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        weak_audit = audit_mitigations(weak_bin)
        hard_audit = audit_mitigations(hard_bin)
        wm = weak_audit["mitigations"]
        hm = hard_audit["mitigations"]
        weak_detected = (wm["nx"] is False) and (wm["pie"] is False) and (wm["relro"] == "none") and (wm["stackCanary"] is False)
        hard_detected = (hm["nx"] is True) and (hm["pie"] is True) and (hm["relro"] == "full") and (hm["stackCanary"] is True)
        score_delta = hard_audit["hardeningAudit"]["hardeningScore"] - weak_audit["hardeningAudit"]["hardeningScore"]
        passed = weak_detected and hard_detected and score_delta >= 60
        elapsed = round(time.monotonic() - started, 3)
        return {
            "status": "passed" if passed else "failed",
            "elapsedSeconds": elapsed,
            "metrics": {
                "weakHardeningScore": weak_audit["hardeningAudit"]["hardeningScore"],
                "hardenedHardeningScore": hard_audit["hardeningAudit"]["hardeningScore"],
                "scoreDelta": score_delta,
                "hardeningAuditAccurate": passed,
            },
        }


CATEGORY_RUNNERS = {
    "autonomous-hunt": _run_case_autonomous_hunt,
    "smt-variant-patch": _run_case_smt_variant_patch,
    "static-uaf-and-variants": _run_case_static_uaf,
    "smt-branch-barrier": _run_case_smt_branch_barrier,
    "binary-hardening-audit": _run_case_binary_hardening,
}


def run_benchmark_suite(
    *,
    suite_dir: Path = DEFAULT_SUITE_DIR,
    selected_cases: list[str] | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    suite = suite_dir.expanduser().resolve()
    if not suite.is_dir():
        raise RuntimeError(f"benchmark suite directory not found: {suite}")

    selected_set = set(selected_cases or [])
    case_dirs = [p.parent for p in sorted(suite.glob("*/case.json"))]
    results: list[dict[str, Any]] = []
    started = time.monotonic()

    for cdir in case_dirs:
        spec = json.loads((cdir / "case.json").read_text(encoding="utf-8"))
        cid = str(spec["id"])
        if selected_set and cid not in selected_set:
            continue
        category = str(spec.get("category") or "")
        runner = CATEGORY_RUNNERS.get(category)
        if runner is None:
            outcome = {"status": "failed", "error": f"unknown benchmark category: {category}"}
        else:
            try:
                outcome = runner(cdir, spec)
            except Exception as exc:
                outcome = {"status": "failed", "error": str(exc)}
        results.append({
            "id": cid,
            "title": spec.get("title"),
            "category": category,
            **outcome,
        })

    passed_n = sum(1 for r in results if r["status"] == "passed")
    skipped_n = sum(1 for r in results if r["status"] == "skipped")
    executed_n = len(results) - skipped_n
    elapsed_vals = [float(r["elapsedSeconds"]) for r in results if isinstance(r.get("elapsedSeconds"), (int, float))]

    def _rate(key: str) -> float | None:
        vals = [bool((r.get("metrics") or {}).get(key)) for r in results if key in (r.get("metrics") or {})]
        return round(sum(vals) / len(vals), 3) if vals else None

    scorecard = {
        "schemaVersion": 1,
        "producer": "krineon-benchmark-runner",
        "createdAt": utc_now(),
        "suiteDir": str(suite),
        "totalElapsedSeconds": round(time.monotonic() - started, 3),
        "summary": {
            "casesTotal": len(results),
            "casesExecuted": executed_n,
            "casesPassed": passed_n,
            "casesSkipped": skipped_n,
            "casesFailed": executed_n - passed_n,
            "passRate": round(passed_n / executed_n, 3) if executed_n else 0.0,
            "meanCaseSeconds": round(sum(elapsed_vals) / len(elapsed_vals), 3) if elapsed_vals else 0.0,
            "harnessCompileRate": _rate("harnessCompiled"),
            "smtSolveRate": _rate("smtSolved"),
            "variantRecall": _rate("siblingVariantFound"),
            "patchVerificationRate": _rate("patchVerified"),
            "hardeningAuditAccuracy": _rate("hardeningAuditAccurate"),
        },
        "cases": results,
    }
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    return scorecard


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--suite", type=Path, default=DEFAULT_SUITE_DIR)
    p.add_argument("--case", action="append", help="filter to specific benchmark case ID(s)")
    p.add_argument("--output", type=Path, help="optional path to write JSON scorecard")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        scorecard = run_benchmark_suite(
            suite_dir=args.suite,
            selected_cases=args.case,
            output_path=args.output,
        )
        print(json.dumps(scorecard, indent=2))
        return 0 if scorecard["summary"]["casesFailed"] == 0 else 1
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
