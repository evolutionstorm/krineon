"""One-command Repair Bundle (`krineon repair`).

Thin orchestrator invoking:
  1. ``ProofKernel.verify(TargetSpec, OracleId, WitnessBlob, PatchBlob)``
  2. Sibling variant sweep across the pinned source tree
  3. Stateless SARIF 2.1.0 + Markdown export from the canonical DAG store.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from krineon.discovery.code_intel import sweep_sibling_variants
from krineon.discovery.research_loop import spawn_post_verdict_sibling_tension
from krineon.export import export_markdown, export_sarif
from krineon.kernel import OracleId, ProofKernel, VerdictStatus
from krineon.store import CampaignStore


def run_repair_bundle(
    store: CampaignStore,
    kernel: ProofKernel,
    *,
    spec_id: str,
    oracle_id: OracleId,
    witness_bytes: bytes,
    patch_bytes: bytes,
    source_root: Path | None = None,
    output_dir: Path | None = None,
    file_path: str = "",
    start_line: int | None = None,
    repetitions: int = 2,
    require_sandbox: bool | None = None,
) -> dict[str, Any]:
    """Verify a patch via ProofKernel, sweep sibling sites, and export SARIF + Markdown."""
    receipt = kernel.verify(
        spec_id,
        oracle_id,
        witness_bytes,
        patch_diff=patch_bytes,
        repetitions=repetitions,
        require_sandbox=require_sandbox,
    ).to_dict()

    patch_info = (receipt.get("differentialMatrix") or {}).get("patch") or {}
    touched_files = list(patch_info.get("touchedFiles") or [])
    effective_file = file_path or (touched_files[0] if touched_files else "")
    verdict_row = store.record_receipt(receipt, file_path=effective_file, start_line=start_line)

    # Record the patch blob in CAS and link it as a `patch` node
    patch_sha = store.put_blob(patch_bytes, media_type="text/x-diff")
    patch_node_id = f"PAT-{patch_sha[:16]}"
    store.upsert_node(
        patch_node_id,
        "patch",
        fingerprint=patch_sha,
        payload={
            "specId": spec_id,
            "touchedFiles": touched_files,
            "verified": receipt.get("status") == VerdictStatus.CONFIRMED.value,
        },
        blob_sha256=patch_sha,
    )
    deriv_id = str(receipt.get("derivationSha256") or "")
    if deriv_id:
        store.link_if_exists(f"DRV-{deriv_id[:16]}", patch_node_id, "verified_patch")
    store.link_if_exists(patch_node_id, f"SPEC-{spec_id}", "patches_target")

    siblings: list[dict[str, Any]] = []
    calibration_passed: bool | None = None
    calibration_hits: list[dict[str, Any]] = []
    sweep_tokens: list[str] = []
    if source_root is not None and source_root.is_dir():
        sweep = sweep_sibling_variants(
            source_root,
            patch_diff=patch_bytes,
        )
        siblings = list(sweep["siblings"])
        calibration_passed = sweep["calibrationPassed"]
        calibration_hits = list(sweep["calibrationHits"])
        sweep_tokens = list(sweep["tokens"])
        for idx, hit in enumerate(siblings):
            sib_node_id = f"LEAD-SIB-{patch_sha[:10]}-{idx:02d}"
            store.upsert_node(
                sib_node_id,
                "lead",
                fingerprint=f"{hit['filePath']}:{hit['line']}:{hit['symbol']}",
                payload={"stage": "repair-sibling-sweep", **hit},
            )
            store.link_if_exists(patch_node_id, sib_node_id, "sibling_lead")

    sibling_tension_id: str | None = None
    if receipt.get("status") == VerdictStatus.CONFIRMED.value:
        sib_ten = spawn_post_verdict_sibling_tension(
            store,
            verdict_id=verdict_row["id"],
            spec_id=spec_id,
            oracle_id=oracle_id.value,
            file_path=effective_file,
            start_line=start_line,
            siblings=tuple(siblings),
            patch_sha=patch_sha,
        )
        sibling_tension_id = sib_ten["tensionId"]

    out_root = (output_dir or (store.root / "reports")).expanduser().resolve()
    sarif_path = out_root / f"{spec_id}-repair.sarif"
    md_path = out_root / f"{spec_id}-repair.md"
    scoped_verdicts = {verdict_row["id"]}
    sarif_doc = export_sarif(
        store,
        output_path=sarif_path,
        source_root=source_root,
        include_non_confirmed=False,
        verdict_ids=scoped_verdicts,
    )
    export_markdown(
        store,
        output_path=md_path,
        source_root=source_root,
        include_non_confirmed=False,
        verdict_ids=scoped_verdicts,
        include_leads=False,
    )

    return {
        "specId": spec_id,
        "oracleId": oracle_id.value,
        "status": receipt.get("status"),
        "proofTier": receipt.get("proofTier"),
        "verdictId": verdict_row["id"],
        "derivationSha256": receipt.get("derivationSha256"),
        "patchSha256": patch_sha,
        "patchVerified": bool(
            receipt.get("status") == VerdictStatus.CONFIRMED.value
            and patch_info.get("pinnedTestsPassed")
            and not patch_info.get("witnessViolatedAfterPatch")
        ),
        "touchedFiles": touched_files,
        "calibrationPassed": calibration_passed,
        "calibrationHits": calibration_hits,
        "sweepTokens": sweep_tokens,
        "siblingCount": len(siblings),
        "siblings": siblings,
        "siblingTensionId": sibling_tension_id,
        "sarifPath": str(sarif_path),
        "sarifResults": len(sarif_doc["runs"][0]["results"]),
        "markdownPath": str(md_path),
    }
