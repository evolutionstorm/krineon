"""Clean-room Krineon Proof Kernel (TCB).

ZERO imports from legacy ``scripts/``.
"""

from __future__ import annotations

from krineon.kernel.crypto import CryptoError, KeyVault, verify_receipt_signature
from krineon.kernel.daemon import VerifyAttestClient, VerifyAttestServer
from krineon.kernel.drivers import (
    ContainerDriver,
    Driver,
    ExecutionRequest,
    LocalNativeDriver,
    MicroVMDriver,
    PrincipalCredentials,
    PrincipalVault,
    SandboxUnavailableError,
    WebBrokerDriver,
    WebScopeContract,
    redact_secrets,
)
from krineon.kernel.oracles import OracleEvaluation, RawTelemetry, evaluate_oracle
from krineon.kernel.patch import PatchError, apply_confined_diff, validate_confined_diff
from krineon.kernel.policy import PolicySignOff, VALID_SEVERITIES, evaluate_promotion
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
    "ContainerDriver",
    "CryptoError",
    "Derivation",
    "Driver",
    "ExecutionRequest",
    "IngressSpec",
    "KernelBlobStore",
    "KernelError",
    "KeyVault",
    "LocalNativeDriver",
    "MicroVMDriver",
    "OracleEvaluation",
    "OracleId",
    "PatchError",
    "PolicySignOff",
    "PrincipalCredentials",
    "PrincipalVault",
    "ProofKernel",
    "ProofTier",
    "RawTelemetry",
    "SandboxUnavailableError",
    "TargetKind",
    "TargetSpec",
    "TargetSpecRegistry",
    "TrustBoundary",
    "VALID_SEVERITIES",
    "VerdictReceipt",
    "VerdictStatus",
    "VerifyAttestClient",
    "VerifyAttestServer",
    "WebBrokerDriver",
    "WebScopeContract",
    "apply_confined_diff",
    "evaluate_oracle",
    "evaluate_promotion",
    "redact_secrets",
    "validate_confined_diff",
    "verify_receipt_signature",
]
