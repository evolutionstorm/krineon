"""Stateless SARIF 2.1.0 exporter reading strictly from verdicts + nodes + blobs.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from krineon import __version__
from krineon.export.common import chain_links, select_verdicts
from krineon.export.retraction import atomic_export
from krineon.store.dag import (
    CampaignStore,
    find_active_suppression,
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
    "web-server-rce": "HTTP request made a disposable server execute a verifier-owned canary command.",
    "web-dos": "A few requests stopped a healthy disposable server from answering its pinned health check.",
    "web-cache-poisoning": "Clean victim requests repeatedly received a verifier canary cached from another request.",
    "web-request-smuggling": "A verifier canary smuggled on one connection appeared in a victim's response on another.",
    "web-sql-injection": "Responses tracked a random sequence of conditions that only an SQL engine can evaluate.",
    "web-xss": "Payload script computed a run-time value inside the verifier's headless browser.",
    "web-limit-bypass": "Requests sent together changed a limited value further than the same requests sent one by one.",
    "web-state-leak": "An unprivileged or concurrent second visitor read or mutated another visitor's canary-bound state.",
    "web-interference": "Overlapped HTTP requests produced an observable state unreachable by any serial execution order.",
    "web-cost-amplification": "A small request caused disproportionate server latency relative to a benign control request.",
}


def _chain_flow(links: list[dict[str, Any]]) -> dict[str, Any]:
    """SARIF ``codeFlows`` and ``relatedLocations``: one entry per link, in attack order."""
    steps: list[dict[str, Any]] = []
    related: list[dict[str, Any]] = []
    # A service is part of the environment, so it is related to the flow but not a step of it.
    for number, link in enumerate(links, 1):
        location: dict[str, Any] = {
            "id": number,
            "logicalLocations": [{"name": link["stepId"], "fullyQualifiedName": f"{link['targetSpecId']}::{link['stepId']}"}],
            "message": {"text": f"{link['stepId']}: {link['targetSpecId']} (evidence: {link['evidence'] or 'none'})"},
        }
        if link.get("filePath"):
            location["physicalLocation"] = {"artifactLocation": {"uri": link["filePath"]}}
            if isinstance(link.get("startLine"), int) and link["startLine"] >= 1:
                location["physicalLocation"]["region"] = {"startLine": link["startLine"]}
        related.append(location)
        if not link.get("service"):
            steps.append({"executionOrder": number, "importance": "essential", "location": location})
    return {"codeFlows": [{"threadFlows": [{"locations": steps}]}], "relatedLocations": related}


def build_sarif(
    store: CampaignStore,
    *,
    source_root: Path | None = None,
    include_non_confirmed: bool = False,
    tool_version: str = __version__,
    verdict_ids: Iterable[str] | None = None,
    spec_ids: Iterable[str] | None = None,
    deduplicate: bool | None = None,
) -> dict[str, Any]:
    """Generate a SARIF 2.1.0 document directly from store verdicts, nodes, and CAS blobs."""
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    selected = select_verdicts(
        store,
        include_non_confirmed=include_non_confirmed,
        verdict_ids=verdict_ids,
        spec_ids=spec_ids,
        deduplicate=deduplicate,
    )

    for entry in selected:
        verdict = entry.verdict
        receipt = entry.receipt
        meta = entry.meta
        status = str(verdict.get("status") or "")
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
        file_path = str(meta.get("filePath") or "")
        start_line = meta.get("startLine")
        proof_tier = str(verdict["proofTier"])
        trust_boundary = str(verdict["trustBoundary"])
        sandbox_kind = entry.sandbox_kind

        props: dict[str, Any] = {
            "verdictId": verdict["id"],
            "status": status,
            "proofTier": proof_tier,
            "sandboxKind": sandbox_kind,
            "trustBoundary": trust_boundary,
            "targetSpecId": receipt.get("targetSpecId"),
            "targetSpecSha256": receipt.get("targetSpecSha256"),
            "derivationSha256": deriv_id,
            "receiptBlobSha256": verdict["receiptBlobSha256"],
            "patchVerified": entry.patch_verified,
            "rejected": entry.is_rejected,
            "rejectionReasons": entry.rejection_reasons,
            "tags": [
                f"proofTier:{proof_tier}",
                f"sandbox:{sandbox_kind}",
                f"trustBoundary:{trust_boundary}",
            ],
        }
        if entry.superseded_verdict_ids:
            props["supersededVerdictIds"] = list(entry.superseded_verdict_ids)

        result_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": "error" if status == "confirmed" else "note",
            "message": {
                "text": (
                    f"{receipt.get('targetSpecId', 'target')} ({oracle_id}): "
                    f"{receipt.get('reason', status)} "
                    f"[proofTier={proof_tier}, sandbox={sandbox_kind}, trustBoundary={trust_boundary}]"
                )
            },
            "partialFingerprints": {
                "derivationSha256": deriv_id,
            },
            "properties": props,
        }

        links = chain_links(store, receipt)
        if links:
            result_entry.update(_chain_flow(links))
            summary = receipt["differentialMatrix"]["chain"]
            props["chain"] = {key: summary[key] for key in ("sharedTopology", "necessaryLinks", "defectLinks", "warnings")}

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
    verdict_ids: Iterable[str] | None = None,
    spec_ids: Iterable[str] | None = None,
    deduplicate: bool | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 report and optionally write it to disk."""
    document = build_sarif(
        store,
        source_root=source_root,
        include_non_confirmed=include_non_confirmed,
        verdict_ids=verdict_ids,
        spec_ids=spec_ids,
        deduplicate=deduplicate,
    )
    if output_path is not None:
        dest = output_path.expanduser().resolve()
        atomic_export(dest, (json.dumps(document, indent=2, sort_keys=True) + "\n").encode())
    return document
