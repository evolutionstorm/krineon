#!/usr/bin/env python3
"""Compatibility re-export shim for ``krineon.runtime.client_runtime``."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from krineon.runtime.client_runtime import *  # noqa: F401,F403,E402
