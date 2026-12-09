#!/usr/bin/env python3
"""Compatibility re-export shim for ``krineon.runtime.tool_installer``."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from krineon.runtime.tool_installer import *  # noqa: F401,F403,E402
from krineon.runtime.tool_installer import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
