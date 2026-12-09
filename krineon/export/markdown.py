"""Stateless Markdown advisory exporter reading strictly from verdicts + nodes + blobs.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from krineon.kernel.exclusions import check_finding_exclusions
from krineon.store.dag import (
    CampaignStore,
    find_active_suppression,
    list_nodes,
    list_verdicts,
)


def _run_metadata_by_derivation(store: CampaignStore) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for node in list_nodes(store.conn, kind="run"):
        fp = str(node.get("fingerprint") or "")
        if fp:
            index[fp] = node.get("payload") or {}
    return index


def render_markdown(
    store: CampaignStore,
    *,
    source_root: Path | None = None,
    include_non_confirmed: bool = False,
) -> str:
    """Render a deterministic Markdown verification report from the canonical store."""
    run_meta = _run_metadata_by_derivation(store)
    verdict_entries: list[tuple[dict[str, Any], dict[str, Any], bool, list[dict[str, str]]]] = []
    for v in list_verdicts(store.conn):
        receipt = json.loads(store.get_blob(str(v["receiptBlobSha256"])).decode("utf-8"))
        rejection_reasons = check_finding_exclusions(receipt=receipt)
        is_rejected = bool((receipt.get("differentialMatrix") or {}).get("rejected")) or bool(
            rejection_reasons
        )
        if not include_non_confirmed and (str(v.get("status")) != "confirmed" or is_rejected):
            continue
        verdict_entries.append((v, receipt, is_rejected, rejection_reasons))
    suppressions = store.list_suppressions(source_root=source_root)
    active_sup_count = sum(1 for s in suppressions if s["active"])
    stale_sup_count = sum(1 for s in suppressions if s["stale"])
    worker_leads = [
        node
        for node in store.list_worker_leads()
        if not check_finding_exclusions(
            notes=f"{(node.get('payload') or {}).get('title', '')}. "
            f"{(node.get('payload') or {}).get('summary', '')}. "
            f"{(node.get('payload') or {}).get('blocker', '')}"
        )
    ]

    lines: list[str] = [
        "# Krineon Verification Report",
        "",
        f"- **Campaign:** `{store.root}`",
        f"- **Verdicts included:** {len(verdict_entries)}",
        f"- **Suppressions:** {active_sup_count} active, {stale_sup_count} stale (re-opened)",
        f"- **Recorded leads (unverified):** {len(worker_leads)}",
        "",
    ]

    if not verdict_entries:
        lines.append("No confirmed verdicts recorded.")
    else:
        lines.extend(
            [
                "## Summary",
                "",
                "| Verdict | Target | Oracle | Status | Proof Tier | Trust Boundary | Suppressed |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )

        sections: list[str] = []
        for verdict, receipt, is_rejected, rejection_reasons in verdict_entries:
            oracle_id = str(receipt.get("oracleId") or "unknown")
            target_id = str(receipt.get("targetSpecId") or "unknown")
            deriv_id = str(verdict["derivationId"])
            meta = run_meta.get(deriv_id, {})
            file_path = str(meta.get("filePath") or "")
            sup = (
                find_active_suppression(
                    store.conn,
                    oracle_id=oracle_id,
                    file_path=file_path,
                    source_root=source_root,
                    start_line=meta.get("startLine") if isinstance(meta.get("startLine"), int) else None,
                )
                if file_path
                else None
            )
            sup_label = f"yes ({sup['nodeId']})" if sup else "no"
            lines.append(
                f"| `{verdict['id']}` | `{target_id}` | `{oracle_id}` | "
                f"`{verdict['status']}` | `{verdict['proofTier']}` | "
                f"`{verdict['trustBoundary']}` | {sup_label} |"
            )

            patch_info = (receipt.get("differentialMatrix") or {}).get("patch")
            patch_summary = "not provided"
            if isinstance(patch_info, dict):
                if patch_info.get("applied") and patch_info.get("pinnedTestsPassed") and not patch_info.get("witnessViolatedAfterPatch"):
                    patch_summary = f"verified ({', '.join(patch_info.get('touchedFiles') or [])})"
                else:
                    patch_summary = "failed"

            section = [
                f"### {verdict['id']} — `{target_id}` (`{oracle_id}`)",
                "",
                f"- **Status:** `{verdict['status']}` ({receipt.get('reason', '')})",
                f"- **Proof Tier:** `{verdict['proofTier']}`",
                f"- **Trust Boundary:** `{verdict['trustBoundary']}`",
                f"- **Derivation SHA-256:** `{deriv_id}`",
                f"- **Receipt Blob SHA-256:** `{verdict['receiptBlobSha256']}`",
                f"- **Patch Verification:** {patch_summary}",
            ]
            if is_rejected:
                codes = ", ".join(sorted({r["code"] for r in rejection_reasons})) or "excluded"
                section.append(f"- **Rejected:** `{codes}`")
            if file_path:
                line_suffix = f":{meta['startLine']}" if meta.get("startLine") else ""
                section.append(f"- **Source Location:** `{file_path}{line_suffix}`")
            if sup:
                section.append(
                    f"- **Suppression:** `{sup['nodeId']}` — {sup.get('justification', '')}"
                )
            section.append("")
            sections.extend(section)

        lines.extend(["", "## Details", "", *sections])

    if worker_leads:
        lines.extend(
            [
                "",
                "## Recorded Security Leads (Unverified / Conditional)",
                "",
                "> Not Proof Kernel confirmed; retained for triage, follow-up, or non-Critical advisory review.",
                "",
                "| Lead | Severity | Confidence | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        lead_details: list[str] = []
        for node in worker_leads:
            p = node.get("payload") or {}
            loc = str(p.get("filePath") or "-")
            if p.get("filePath") and p.get("startLine"):
                loc = f"{p['filePath']}:{p['startLine']}"
            lines.append(
                f"| `{node['id']}` | `{p.get('severity', 'Medium')}` | "
                f"`{p.get('confidence', 'conditional')}` | `{loc}` | {p.get('title', '')} |"
            )
            detail = [
                f"### {node['id']} — {p.get('title', '')}",
                "",
                f"- **Severity / Confidence:** `{p.get('severity', 'Medium')}` / `{p.get('confidence', 'conditional')}`",
                f"- **Location:** `{loc}`",
                f"- **Summary:** {p.get('summary', '')}",
            ]
            if p.get("blocker"):
                detail.append(f"- **Promotion Blocker:** {p['blocker']}")
            if p.get("evidenceDigests"):
                detail.append(f"- **Evidence Digests:** {', '.join(f'`{d}`' for d in p['evidenceDigests'])}")
            detail.append("")
            lead_details.extend(detail)
        lines.extend(["", *lead_details])

    return "\n".join(lines).rstrip() + "\n"


def export_markdown(
    store: CampaignStore,
    output_path: Path | None = None,
    *,
    source_root: Path | None = None,
    include_non_confirmed: bool = False,
) -> str:
    """Render Markdown verification report and optionally write it to disk."""
    text = render_markdown(
        store,
        source_root=source_root,
        include_non_confirmed=include_non_confirmed,
    )
    if output_path is not None:
        dest = output_path.expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return text
