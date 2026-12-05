"""Reduced worker command surface with no signing, execution, or promotion verbs."""

from __future__ import annotations

import argparse
import sys


ALLOWED = frozenset(
    {
        "probe",
        "observe",
        "query-code",
        "index-code",
        "build",
        "synthesize-harness",
        "hunt",
        "hunt-variants",
        "worker-packet",
        "register-self",
        "submit-task",
        "status",
        "client-info",
    }
)


def _command(argv: list[str]) -> str | None:
    skip = False
    for value in argv:
        if skip:
            skip = False
            continue
        if value in {"--campaign"}:
            skip = True
            continue
        if value.startswith("-"):
            continue
        return value
    return None


def main() -> int:
    command = _command(sys.argv[1:])
    if command not in ALLOWED:
        allowed = ", ".join(sorted(ALLOWED))
        raise SystemExit(
            f"krineon-worker cannot run coordinator command {command!r}; allowed: {allowed}"
        )
    from scripts.krineon_sdk import main as sdk_main

    return sdk_main()
