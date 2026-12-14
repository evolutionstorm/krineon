#!/usr/bin/env python3
"""Compatibility shim delegating bounded WebSocket transport to krineon.discovery.websocket."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from krineon.discovery.websocket import (
    WebSocketDiscoveryError as WebSocketBrokerError,
    exchange_frames as execute_frames,
    read_frame as _frame,
)

__all__ = ["WebSocketBrokerError", "_frame", "execute_frames"]
