"""Installed CLI entry point.

The legacy scripts remain import-compatible while functionality is moved behind
package boundaries.  This shim gives users one stable executable during that
migration.
"""

from __future__ import annotations

def main() -> int:
    from scripts.krineon_sdk import main as sdk_main

    return sdk_main()
