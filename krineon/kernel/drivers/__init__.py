"""Unified hermetic execution drivers for the Krineon Proof Kernel."""

from __future__ import annotations

from krineon.kernel.drivers.base import (
    Driver,
    ExecutionRequest,
    LocalNativeDriver,
    LoopbackDNSResponder,
    SandboxUnavailableError,
    signal_name_from_returncode,
)
from krineon.kernel.drivers.container import ContainerDriver
from krineon.kernel.drivers.electron import ElectronDriver
from krineon.kernel.drivers.microvm import MicroVMDriver
from krineon.kernel.drivers.web_broker import (
    PrincipalCredentials,
    PrincipalVault,
    WebBrokerDriver,
    WebScopeContract,
    redact_secrets,
)

__all__ = [
    "ContainerDriver",
    "Driver",
    "ElectronDriver",
    "ExecutionRequest",
    "LocalNativeDriver",
    "LoopbackDNSResponder",
    "MicroVMDriver",
    "PrincipalCredentials",
    "PrincipalVault",
    "SandboxUnavailableError",
    "WebBrokerDriver",
    "WebScopeContract",
    "redact_secrets",
    "signal_name_from_returncode",
]
