"""Clean-room Krineon Proof Kernel (TCB).

ZERO imports from legacy ``scripts/``.
"""

from __future__ import annotations

from krineon.kernel.crypto import CryptoError, KeyVault, verify_receipt_signature
from krineon.kernel.daemon import VerifyAttestClient, VerifyAttestServer
from krineon.kernel.drivers import (
    Driver,
    ExecutionRequest,
    LocalNativeDriver,
    SandboxUnavailableError,
)
from krineon.kernel.oracles import OracleEvaluation, RawTelemetry, evaluate_oracle
from krineon.kernel.patch import PatchError, apply_confined_diff, validate_confined_diff
from krineon.kernel.spec import (
    Derivation,
    IngressSpec,
    KernelError,
    OracleId,
    ProofTier,
    TargetKind,
    TargetSpec,
    TargetSpecRegistry,
)
from krineon.kernel.verifier import (
    KernelBlobStore,
    ProofKernel,
    TrustBoundary,
    VerdictReceipt,
    VerdictStatus,
)

__all__ = [
    "CryptoError",
    "Derivation",
    "Driver",
    "ExecutionRequest",
    "IngressSpec",
    "KernelBlobStore",
    "KernelError",
    "KeyVault",
    "LocalNativeDriver",
    "OracleEvaluation",
    "OracleId",
    "PatchError",
    "ProofKernel",
    "ProofTier",
    "RawTelemetry",
    "SandboxUnavailableError",
    "TargetKind",
    "TargetSpec",
    "TargetSpecRegistry",
    "TrustBoundary",
    "VerdictReceipt",
    "VerdictStatus",
    "VerifyAttestClient",
    "VerifyAttestServer",
    "apply_confined_diff",
    "evaluate_oracle",
    "validate_confined_diff",
    "verify_receipt_signature",
]
