"""Stateless Markdown advisory exporter reading strictly from verdicts + nodes + blobs.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from krineon.export.common import chain_links, select_verdicts
from krineon.export.retraction import atomic_export
from krineon.kernel.exclusions import check_finding_exclusions
from krineon.store.coverage import coverage_status
from krineon.store.dag import (
    CampaignStore,
    find_active_suppression,
)


_LINK_EVIDENCE = {
    "patch": "a patch of this link alone stops the chain",
    "oracle": "an oracle shows the boundary it crosses",
    "capability": "it gives the attacker something the control does not",
    "necessary-only": "needed, but not shown to be a bug by itself",
    "environment": "part of the setup",
}


def _chain_section(links: list[dict[str, Any]], summary: dict[str, Any]) -> list[str]:
    """The causal matrix: what happens to the final effect when one link is taken away."""
    rows = [
        f"- **Chain:** {summary['necessaryLinks']} necessary links, {summary['defectLinks']} of them proven defects "
        f"(`{summary['sharedTopology']}`)",
        "",
        "| # | Link | Target | Location | Final effect without it | With it patched | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for number, link in enumerate(links, 1):
        ablation, patch = link.get("ablation"), link.get("patch") or {}
        location = f"`{link['filePath']}{':' + str(link['startLine']) if link.get('startLine') else ''}`" if link.get("filePath") else "-"
        without = f"{'still there' if ablation['terminalViolated'] else 'gone'} ({ablation['runs']} runs)" if ablation else "not run"
        fixed = {True: "still there", False: "gone"}.get(patch.get("terminalViolatedAfterPatch"), "not run")
        rows.append(
            f"| {number} | `{link['stepId']}` | `{link['targetSpecId']}` | {location} | {without} | {fixed} | "
            f"{_LINK_EVIDENCE.get(link.get('evidence') or '', 'not reached')} |"
        )
    return [*rows, "", *(f"- **Warning:** {text}" for text in summary["warnings"])]


def render_markdown(
    store: CampaignStore,
    *,
    source_root: Path | None = None,
    include_non_confirmed: bool = False,
    verdict_ids: Iterable[str] | None = None,
    spec_ids: Iterable[str] | None = None,
    include_leads: bool = True,
    deduplicate: bool | None = None,
) -> str:
    """Render a deterministic Markdown verification report from the canonical store."""
    verdict_entries = select_verdicts(
        store,
        include_non_confirmed=include_non_confirmed,
        verdict_ids=verdict_ids,
        spec_ids=spec_ids,
        deduplicate=deduplicate,
    )
    suppressions = store.list_suppressions(source_root=source_root)
    active_sup_count = sum(1 for s in suppressions if s["active"])
    stale_sup_count = sum(1 for s in suppressions if s["stale"])
    worker_leads = (
        [
            node
            for node in store.list_worker_leads()
            if not check_finding_exclusions(
                notes=f"{(node.get('payload') or {}).get('title', '')}. "
                f"{(node.get('payload') or {}).get('summary', '')}. "
                f"{(node.get('payload') or {}).get('blocker', '')}"
            )
        ]
        if include_leads
        else []
    )

    coverage = coverage_status(store)
    counts = ", ".join(f"{count} {status}" for status, count in coverage["counts"].items())
    coverage_line = (
        f"{counts} ({'finished' if coverage['finished'] else 'not finished'})" if coverage["cells"] else "no coverage ledger"
    )
    lines: list[str] = [
        "# Krineon Verification Report",
        "",
        f"- **Campaign:** `{store.root}`",
        f"- **Verdicts included:** {len(verdict_entries)}",
        f"- **Suppressions:** {active_sup_count} active, {stale_sup_count} stale (re-opened)",
        f"- **Recorded leads (unverified):** {len(worker_leads)}",
        f"- **Coverage:** {coverage_line}",
        "",
    ]

    if not verdict_entries:
        lines.append("No confirmed verdicts recorded.")
    else:
        lines.extend(
            [
                "## Summary",
                "",
                "| Verdict | Target | Oracle | Status | Proof Tier | Sandbox | Trust Boundary | Suppressed |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )

        sections: list[str] = []
        for entry in verdict_entries:
            verdict = entry.verdict
            receipt = entry.receipt
            meta = entry.meta
            oracle_id = str(receipt.get("oracleId") or "unknown")
            target_id = str(receipt.get("targetSpecId") or "unknown")
            deriv_id = str(verdict["derivationId"])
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
                f"`{entry.sandbox_kind}` | `{verdict['trustBoundary']}` | {sup_label} |"
            )

            patch_info = (receipt.get("differentialMatrix") or {}).get("patch")
            patch_summary = "not provided"
            if isinstance(patch_info, dict):
                if entry.patch_verified:
                    patch_summary = f"verified ({', '.join(patch_info.get('touchedFiles') or [])})"
                else:
                    patch_summary = "failed"

            section = [
                f"### {verdict['id']} — `{target_id}` (`{oracle_id}`)",
                "",
                f"- **Status:** `{verdict['status']}` ({receipt.get('reason', '')})",
                f"- **Proof Tier:** `{verdict['proofTier']}`",
                f"- **Sandbox:** `{entry.sandbox_kind}`",
                f"- **Trust Boundary:** `{verdict['trustBoundary']}`",
                f"- **Derivation SHA-256:** `{deriv_id}`",
                f"- **Receipt Blob SHA-256:** `{verdict['receiptBlobSha256']}`",
                f"- **Patch Verification:** {patch_summary}",
            ]
            reproduction = (receipt.get("differentialMatrix") or {}).get("reproduction")
            if isinstance(reproduction, dict):
                section.append(
                    f"- **Reproduction:** triggered in {reproduction.get('violations')} of {reproduction.get('runs')} runs"
                )
            witness_runs = (receipt.get("differentialMatrix") or {}).get("witnessRuns") or []
            if witness_runs and isinstance(witness_runs[0], dict):
                run_details = witness_runs[0].get("details") or {}
                if isinstance(run_details, dict) and "childEuid" in run_details:
                    section.append(
                        f"- **Observed Privilege (Numeric UID):** `uid={run_details.get('childUid', '?')}`, "
                        f"`euid={run_details.get('childEuid', '?')}`, `gid={run_details.get('childGid', '?')}`"
                    )
            if entry.superseded_verdict_ids:
                section.append(
                    "- **Supersedes:** "
                    + ", ".join(f"`{vid}`" for vid in entry.superseded_verdict_ids)
                )
            if entry.is_rejected:
                codes = ", ".join(sorted({r["code"] for r in entry.rejection_reasons})) or "excluded"
                section.append(f"- **Rejected:** `{codes}`")
            if file_path:
                line_suffix = f":{meta['startLine']}" if meta.get("startLine") else ""
                section.append(f"- **Source Location:** `{file_path}{line_suffix}`")
            if sup:
                section.append(
                    f"- **Suppression:** `{sup['nodeId']}` — {sup.get('justification', '')}"
                )
            links = chain_links(store, receipt)
            if links:
                section.extend(_chain_section(links, receipt["differentialMatrix"]["chain"]))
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
            if p.get("demonstratedFacts"):
                detail.append(
                    "- **Demonstrated Facts:** "
                    + "; ".join(str(x) for x in p["demonstratedFacts"])
                )
            if p.get("deploymentAssumptions"):
                detail.append(
                    "- **Deployment Assumptions (Unverified):** "
                    + "; ".join(str(x) for x in p["deploymentAssumptions"])
                )
            if p.get("matchedControls"):
                ctrl_str = ", ".join(
                    f"`{k}={v}`" for k, v in sorted(p["matchedControls"].items())
                )
                detail.append(f"- **Matched Controls:** {ctrl_str}")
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
    verdict_ids: Iterable[str] | None = None,
    spec_ids: Iterable[str] | None = None,
    include_leads: bool = True,
    deduplicate: bool | None = None,
) -> str:
    """Render Markdown verification report and optionally write it to disk."""
    text = render_markdown(
        store,
        source_root=source_root,
        include_non_confirmed=include_non_confirmed,
        verdict_ids=verdict_ids,
        spec_ids=spec_ids,
        include_leads=include_leads,
        deduplicate=deduplicate,
    )
    if output_path is not None:
        dest = output_path.expanduser().resolve()
        atomic_export(dest, text.encode("utf-8"))
    return text
