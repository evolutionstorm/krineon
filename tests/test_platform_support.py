from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


PROJECT = Path(__file__).resolve().parents[1]
SCRIPTS = PROJECT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from platform_support import (  # noqa: E402
    host_platform,
    normalize_architecture,
    resource_limit_plan,
)


class PlatformSupportTests(unittest.TestCase):
    def test_apple_silicon_aliases_normalize_to_arm64(self) -> None:
        for value in ("arm64", "arm64e", "aarch64", "armx64"):
            self.assertEqual(normalize_architecture(value), "arm64")

    def test_darwin_arm64_is_supported(self) -> None:
        record = host_platform(system="Darwin", machine="arm64")
        self.assertEqual(record["architecture"], "arm64")
        self.assertTrue(record["darwinArm64"])
        self.assertTrue(record["posixHarnessSupported"])

    def test_darwin_memory_limit_is_labelled_best_effort(self) -> None:
        plan = resource_limit_plan(
            {"memoryMb": 512, "timeoutMs": 1000}, system="Darwin"
        )
        self.assertIn(plan["addressSpace"], {"best-effort-darwin", "unavailable"})
        self.assertIn("not a security sandbox", plan["limitation"].lower())


if __name__ == "__main__":
    unittest.main()
