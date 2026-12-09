"""Stateless SARIF 2.1.0 exporter reading strictly from verdicts + nodes + blobs.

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

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_ORACLE_RULE_DESCRIPTIONS: dict[str, str] = {
    "asan-fault": "AddressSanitizer memory-safety violation verified via out-of-band private log.",
    "ubsan-fault": "UndefinedBehaviorSanitizer violation verified via out-of-band private log.",
    "controlled-pc": "Control-flow target register matched verifier nonce under pinned debugger observation.",
    "native-path-escape": "Unauthorized file creation, modification, or sentinel escape observed out-of-band in verifier-protected boundary.",
    "native-integrity-bypass": "Unauthenticated or tampered payload committed to verifier-protected artifact boundary with fresh run nonce.",
    "native-command-exec": "Verifier-owned command-execution canary binary triggered in a child process with verified secret and run nonce.",
    "kasan-splat": "Kernel AddressSanitizer report captured on offline MicroVM serial telemetry.",
    "kcsan-race": "Kernel Concurrency Sanitizer data race captured on offline MicroVM serial telemetry.",
    "web-cross-tenant-read": "Cross-tenant record disclosure verified with verifier-generated canary.",
    "web-authz-mutation": "Unauthorized cross-tenant state mutation verified across isolated sessions.",
    "web-ssrf-oob": "Out-of-band server callback verified with fresh verifier nonce.",
}


def _load_receipt(store: CampaignStore, blob_sha: str) -> dict[str, Any]:
    raw = store.get_blob(blob_sha)
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def _run_metadata_by_derivation(store: CampaignStore) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for node in list_nodes(store.conn, kind="run"):
        fp = str(node.get("fingerprint") or "")
        if fp:
            index[fp] = node.get("payload") or {}
    return index


def build_sarif(
    store: CampaignStore,
    *,
    source_root: Path | None = None,
    include_non_confirmed: bool = False,
    tool_version: str = "0.4.0",
) -> dict[str, Any]:
    """Generate a SARIF 2.1.0 document directly from store verdicts, nodes, and CAS blobs."""
    run_meta = _run_metadata_by_derivation(store)
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for verdict in list_verdicts(store.conn):
        status = str(verdict.get("status") or "")
        receipt = _load_receipt(store, str(verdict["receiptBlobSha256"]))
        rejection_reasons = check_finding_exclusions(receipt=receipt)
        is_rejected = bool((receipt.get("differentialMatrix") or {}).get("rejected")) or bool(
            rejection_reasons
        )
        if not include_non_confirmed and (status != "confirmed" or is_rejected):
            continue

        oracle_id = str(receipt.get("oracleId") or "unknown")
        rule_id = f"krineon/{oracle_id}"
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": oracle_id,
                "shortDescription": {
                    "text": _ORACLE_RULE_DESCRIPTIONS.get(
                        oracle_id, f"Krineon kernel-verified oracle {oracle_id}."
                    )
                },
                "properties": {"tags": ["krineon", oracle_id]},
            }

        deriv_id = str(verdict["derivationId"])
        meta = run_meta.get(deriv_id, {})
        file_path = str(meta.get("filePath") or "")
        start_line = meta.get("startLine")
        proof_tier = str(verdict["proofTier"])
        trust_boundary = str(verdict["trustBoundary"])
        patch_info = (receipt.get("differentialMatrix") or {}).get("patch")
        patch_verified = bool(
            isinstance(patch_info, dict)
            and patch_info.get("applied")
            and patch_info.get("pinnedTestsPassed")
            and not patch_info.get("witnessViolatedAfterPatch")
        )

        result_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": "error" if status == "confirmed" else "note",
            "message": {
                "text": (
                    f"{receipt.get('targetSpecId', 'target')} ({oracle_id}): "
                    f"{receipt.get('reason', status)} "
                    f"[proofTier={proof_tier}, trustBoundary={trust_boundary}]"
                )
            },
            "partialFingerprints": {
                "derivationSha256": deriv_id,
            },
            "properties": {
                "verdictId": verdict["id"],
                "status": status,
                "proofTier": proof_tier,
                "trustBoundary": trust_boundary,
                "targetSpecId": receipt.get("targetSpecId"),
                "targetSpecSha256": receipt.get("targetSpecSha256"),
                "derivationSha256": deriv_id,
                "receiptBlobSha256": verdict["receiptBlobSha256"],
                "patchVerified": patch_verified,
                "rejected": is_rejected,
                "rejectionReasons": rejection_reasons,
                "tags": [f"proofTier:{proof_tier}", f"trustBoundary:{trust_boundary}"],
            },
        }

        if file_path:
            phys: dict[str, Any] = {"artifactLocation": {"uri": file_path}}
            if isinstance(start_line, int) and start_line >= 1:
                phys["region"] = {"startLine": start_line}
            result_entry["locations"] = [{"physicalLocation": phys}]

            suppression = find_active_suppression(
                store.conn,
                oracle_id=oracle_id,
                file_path=file_path,
                source_root=source_root,
                start_line=start_line if isinstance(start_line, int) else None,
            )
            if suppression is not None:
                sup_kind = str(suppression.get("suppressionKind") or "external")
                if sup_kind not in {"inSource", "external"}:
                    sup_kind = "external"
                result_entry["suppressions"] = [
                    {
                        "kind": sup_kind,
                        "status": "accepted",
                        "justification": str(suppression.get("justification") or ""),
                        "properties": {
                            "nodeId": suppression["nodeId"],
                            "snippetSha256": suppression["recordedSnippetSha256"],
                            "author": suppression.get("author", ""),
                        },
                    }
                ]

        results.append(result_entry)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Krineon",
                        "version": tool_version,
                        "informationUri": "https://github.com/evolutionstorm/krineon",
                        "rules": [rules_seen[k] for k in sorted(rules_seen)],
                    }
                },
                "results": results,
            }
        ],
    }


def export_sarif(
    store: CampaignStore,
    output_path: Path | None = None,
    *,
    source_root: Path | None = None,
    include_non_confirmed: bool = False,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 report and optionally write it to disk."""
    document = build_sarif(
        store,
        source_root=source_root,
        include_non_confirmed=include_non_confirmed,
    )
    if output_path is not None:
        dest = output_path.expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document
