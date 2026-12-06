from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.fuzzer_orchestrator import instrumentation_environment
from scripts.harness_synthesizer import compile_recipe, synthesize
from scripts.tool_probe import command_probe

PROJECT = Path(__file__).resolve().parents[1]
KRINEON = PROJECT / "scripts" / "krineon"


class P0FastLoopAndFixesTests(unittest.TestCase):
    def test_afl_showmap_exit_one_banner_is_available(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "afl-showmap"
            executable.write_text("#!/bin/sh\necho 'afl-showmap++4.09c' >&2\nexit 1\n", encoding="utf-8")
            executable.chmod(0o700)
            with mock.patch("scripts.tool_probe.shutil.which", return_value=str(executable)):
                result = command_probe("afl-showmap", [["afl-showmap", "-h"]])
            self.assertTrue(result["available"])
            self.assertEqual(result["probeExitCode"], 1)

    def test_harness_system_headers_and_fuzzer_coverage_flags(self) -> None:
        flags = instrumentation_environment("libfuzzer-clang", {})
        self.assertIn("-fprofile-instr-generate", flags["CFLAGS"])
        self.assertIn("-fcoverage-mapping", flags["CFLAGS"])
        self.assertIn("-fcoverage-mapping", flags["LDFLAGS"])

        with tempfile.TemporaryDirectory() as temporary:
            campaign = Path(temporary) / "campaign"
            source_root = campaign / "worktrees" / "src"
            output_dir = source_root / "harnesses"
            output_dir.mkdir(parents=True)
            src_file = source_root / "api.cc"
            src_file.write_text("int fuzz(const uint8_t*, size_t);\n", encoding="utf-8")
            sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
            candidate = {"schemaVersion": 1, "id": "c1", "source": {"path": "api.cc", "sha256": sha, "line": 1}}
            spec = {
                "schemaVersion": 1,
                "kind": "libfuzzer",
                "adapter": {
                    "headers": ["<vector>", "<fuzzer/FuzzedDataProvider.h>", "api.h"],
                    "call": "fuzz({data}, {size});",
                },
                "build": {
                    "image": "example/clang@sha256:" + "c" * 64,
                    "command": ["clang++", "-fsanitize=fuzzer,address", "{harness}", "-o", "/evidence/fuzzer"],
                },
            }
            rendered, manifest = synthesize(candidate, spec, source_root)
            self.assertIn("#include <vector>", rendered)
            self.assertIn("#include <fuzzer/FuzzedDataProvider.h>", rendered)
            self.assertIn('#include "api.h"', rendered)
            (output_dir / "harness.cc").write_text(rendered, encoding="utf-8")
            (output_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            _, recipe = compile_recipe(campaign, output_dir, spec, manifest, "harness.cc", source_root=source_root)
            self.assertEqual(recipe["workspace"], "worktrees/src")
            self.assertEqual(recipe["tier"], "explore")
            self.assertIsNone(recipe["alternateObserver"])
            self.assertIn("/workspace/harnesses/harness.cc", recipe["command"])

    def test_init_creates_single_canonical_dag_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "campaign"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--compact",
                    "--campaign",
                    str(root),
                    "init",
                    "--target",
                    "fast-loop-fixture",
                    "--revision",
                    "b" * 40,
                    "--confirm-local-lab",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertLessEqual(len(out["tables"]), 6)
            self.assertTrue((root / "store" / "krineon.db").is_file())
            with sqlite3.connect(root / "store" / "krineon.db") as conn:
                tables = {
                    r[0]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
                    if not r[0].startswith("nodes_fts_")
                }
                self.assertEqual(
                    tables,
                    {"blobs", "nodes", "edges", "verdicts", "schema_migrations", "nodes_fts"},
                )


if __name__ == "__main__":
    unittest.main()
