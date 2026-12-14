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
from krineon.runtime.doctor import run_doctor
from krineon.runtime.lab import inspect_process_root_file, process_identity, reset_lab, wait_for_readiness
from krineon.runtime.trace import record_trace, trace_report

__all__ = [
    "build_worker_packet",
    "detect_client_runtime",
    "inspect_or_setup_clients",
    "register_self_worker",
    "tool_installer_main",
    "run_doctor",
    "inspect_process_root_file",
    "process_identity",
    "reset_lab",
    "wait_for_readiness",
    "record_trace",
    "trace_report",
]
