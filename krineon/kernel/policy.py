"""Minimal human policy sign-off strictly for scope & severity after Kernel Confirmed.

Replaces the 32-boolean CANDIDATE_GATES / REPORTABLE_GATES checklists, 9-field
prose `triggerAnalysis` validator, `path_proof.py` prose gate, and self-attested
web replay booleans.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from krineon.kernel.exclusions import (
    RejectionCode,
    check_finding_exclusions,
    format_rejection_summary,
)
from krineon.kernel.spec import KernelError, ProofTier, SAFE_ID_RE
from krineon.kernel.verifier import VerdictReceipt, VerdictStatus

VALID_SEVERITIES = frozenset({"Critical", "High", "Medium", "Low"})


@dataclass(frozen=True)
class PolicySignOff:
    """Minimal post-verification scope & severity decision."""

    derivation_sha256: str
    reviewer_id: str
    severity: str
    program_scope_confirmed: bool
    notes: str = ""
    allow_non_stock_tier: bool = False
    requires_untrusted_code: bool = False
    dev_server_only: bool = False
    demonstrated_facts: tuple[str, ...] = ()
    deployment_assumptions: tuple[str, ...] = ()
    matched_controls: dict[str, Any] = field(default_factory=dict)
    signed_at: str = ""

    def __post_init__(self) -> None:
        if not SAFE_ID_RE.fullmatch(self.reviewer_id):
            raise KernelError(f"invalid reviewer_id: {self.reviewer_id!r}")
        if self.severity not in VALID_SEVERITIES:
            raise KernelError(f"severity must be one of {sorted(VALID_SEVERITIES)}")
        if not self.program_scope_confirmed:
            raise KernelError("program_scope_confirmed must be True to approve filing")
        combined_notes = " ".join(
            [self.notes, *self.demonstrated_facts, *self.deployment_assumptions]
        ).strip()
        exclusions = check_finding_exclusions(
            requires_untrusted_code=self.requires_untrusted_code,
            dev_server_only=self.dev_server_only,
            notes=combined_notes,
        )
        if exclusions:
            raise KernelError(format_rejection_summary(exclusions))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": 1,
            "derivationSha256": self.derivation_sha256,
            "reviewerId": self.reviewer_id,
            "severity": self.severity,
            "programScopeConfirmed": self.program_scope_confirmed,
            "allowNonStockTier": self.allow_non_stock_tier,
            "requiresUntrustedCode": self.requires_untrusted_code,
            "devServerOnly": self.dev_server_only,
            "notes": self.notes,
            "demonstratedFacts": list(self.demonstrated_facts),
            "deploymentAssumptions": list(self.deployment_assumptions),
            "matchedControls": dict(self.matched_controls),
            "signedAt": self.signed_at
            or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        }


def evaluate_promotion(
    receipt: VerdictReceipt | dict[str, Any],
    policy: PolicySignOff | None = None,
    *,
    target_spec: Any = None,
) -> dict[str, Any]:
    """Mechanical promotion gate: Kernel Confirmed + non-waivable exclusions + scope/severity sign-off."""
    data = receipt.to_dict() if isinstance(receipt, VerdictReceipt) else dict(receipt)
    blockers: list[str] = []

    exclusions = check_finding_exclusions(
        target_spec=target_spec,
        receipt=data,
        requires_untrusted_code=bool(policy.requires_untrusted_code) if policy is not None else False,
        dev_server_only=bool(policy.dev_server_only) if policy is not None else False,
        notes=policy.notes if policy is not None else "",
    )
    for hit in exclusions:
        tag = f"rejected:{hit['code']}"
        if tag not in blockers:
            blockers.append(tag)

    if data.get("status") != VerdictStatus.CONFIRMED.value:
        blockers.append(f"kernel-status:{data.get('status')}")

    proof_tier = str(data.get("proofTier") or "")
    if policy is None:
        blockers.append("policy-signoff:missing")
    else:
        if policy.derivation_sha256 != data.get("derivationSha256"):
            blockers.append("policy-signoff:derivation-mismatch")
        if proof_tier != ProofTier.STOCK_INGRESS.value and not policy.allow_non_stock_tier:
            blockers.append(f"proof-tier:{proof_tier}:requires-stock-ingress-or-waiver")

    return {
        "schemaVersion": 1,
        "derivationSha256": data.get("derivationSha256"),
        "proofTier": proof_tier,
        "trustBoundary": data.get("trustBoundary"),
        "reportable": not blockers,
        "rejected": bool(exclusions),
        "rejectionReasons": exclusions,
        "blockers": blockers,
        "policy": policy.to_dict() if policy is not None else None,
    }
