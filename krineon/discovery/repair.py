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

from krineon.discovery.code_intel import find_sibling_patterns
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
    store.upsert_node(
        f"PAT-{patch_sha[:16]}",
        "patch",
        fingerprint=patch_sha,
        payload={
            "specId": spec_id,
            "touchedFiles": touched_files,
            "verified": receipt.get("status") == VerdictStatus.CONFIRMED.value,
        },
        blob_sha256=patch_sha,
    )

    siblings: list[dict[str, Any]] = []
    if source_root is not None and source_root.is_dir():
        siblings = find_sibling_patterns(
            source_root,
            exclude_files=set(touched_files),
        )
        for idx, hit in enumerate(siblings):
            store.upsert_node(
                f"LEAD-SIB-{patch_sha[:10]}-{idx:02d}",
                "lead",
                fingerprint=f"{hit['filePath']}:{hit['line']}:{hit['symbol']}",
                payload={"stage": "repair-sibling-sweep", **hit},
            )

    out_root = (output_dir or (store.root / "reports")).expanduser().resolve()
    sarif_path = out_root / f"{spec_id}-repair.sarif"
    md_path = out_root / f"{spec_id}-repair.md"
    sarif_doc = export_sarif(
        store,
        output_path=sarif_path,
        source_root=source_root,
        include_non_confirmed=False,
    )
    export_markdown(
        store,
        output_path=md_path,
        source_root=source_root,
        include_non_confirmed=False,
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
        "siblingCount": len(siblings),
        "siblings": siblings,
        "sarifPath": str(sarif_path),
        "sarifResults": len(sarif_doc["runs"][0]["results"]),
        "markdownPath": str(md_path),
    }
