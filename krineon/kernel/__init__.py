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
from krineon.kernel.exclusions import (
    DEV_SERVER_PATH_PREFIXES,
    RejectionCode,
    check_command_exclusions,
    check_finding_exclusions,
    check_text_exclusions,
    format_rejection_summary,
    is_dev_server_http_path,
    is_dev_server_only_path,
)
from krineon.kernel.oracles import OracleEvaluation, RawTelemetry, evaluate_oracle
from krineon.kernel.patch import PatchError, apply_confined_diff, validate_confined_diff
from krineon.kernel.policy import PolicySignOff, VALID_SEVERITIES, evaluate_promotion
from krineon.kernel.spec import (
    ALLOWED_BUILD_ENV_KEYS,
    CapabilityId,
    ChainDerivation,
    Derivation,
    IngressSpec,
    KernelError,
    OracleId,
    ProofTier,
    TargetKind,
    TargetSpec,
    TargetSpecRegistry,
    validate_build_env,
)
from krineon.kernel.verifier import (
    KernelBlobStore,
    ProofKernel,
    TrustBoundary,
    VerdictReceipt,
    VerdictStatus,
)

__all__ = [
    "ALLOWED_BUILD_ENV_KEYS",
    "CapabilityId",
    "ChainDerivation",
    "ContainerDriver",
    "CryptoError",
    "DEV_SERVER_PATH_PREFIXES",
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
    "RejectionCode",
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
    "check_command_exclusions",
    "check_finding_exclusions",
    "check_text_exclusions",
    "evaluate_oracle",
    "evaluate_promotion",
    "format_rejection_summary",
    "is_dev_server_http_path",
    "is_dev_server_only_path",
    "redact_secrets",
    "validate_build_env",
    "validate_confined_diff",
    "verify_receipt_signature",
]
