"""Krineon runtime client detection, skill linking, and tool installer helpers.

Zero imports from legacy ``scripts/``.
"""

from krineon.runtime.client_runtime import (
    build_worker_packet,
    detect_client_runtime,
    inspect_or_setup_clients,
    register_self_worker,
)
from krineon.runtime.tool_installer import main as tool_installer_main

__all__ = [
    "build_worker_packet",
    "detect_client_runtime",
    "inspect_or_setup_clients",
    "register_self_worker",
    "tool_installer_main",
]
