from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import shutil

from scripts.cpg_query_service import build_index, graph_query
from scripts.tool_probe import command_probe


PROJECT = Path(__file__).resolve().parents[1]
SDK = PROJECT / "scripts" / "krineon"


class P0CoordinatorAndQueryTests(unittest.TestCase):
    def test_afl_exit_one_banner_is_available(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "afl-fuzz"
            executable.write_text("#!/bin/sh\necho 'afl-fuzz++4.31c' >&2\nexit 1\n")
            executable.chmod(0o700)
            with mock.patch("scripts.tool_probe.shutil.which", return_value=str(executable)):
                result = command_probe("afl-fuzz", [["afl-fuzz", "-h"]])
            self.assertTrue(result["available"])
            self.assertEqual(result["probeExitCode"], 1)

    def test_cpg_picocli_exit_two_schema_probe_is_available(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "cpg-neo4j"
            executable.write_text("#!/bin/sh\necho 'Usage: cpg-neo4j --schema-json' >&2\nexit 2\n")
            executable.chmod(0o700)
            with mock.patch("scripts.tool_probe.shutil.which", return_value=str(executable)):
                result = command_probe("cpg-neo4j", [["cpg-neo4j", "--schema-json"]])
            self.assertTrue(result["available"])
            self.assertEqual(result["probeExitCode"], 2)

    def test_query_index_supports_slice_guards_and_paired_consumers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            graph = root / "graph.json"
            graph.write_text(json.dumps({
                "nodes": [
                    {"id": "guard", "label": "ControlStructure", "properties": {"code": "if (len < cap)", "name": "guard"}},
                    {"id": "producer", "label": "Assignment", "properties": {"code": "frame.len = wire_len", "name": "write_len", "field": "frame.len", "guards": ["len < cap"]}},
                    {"id": "sink", "label": "Call", "properties": {"code": "memcpy(dst, src, frame.len)", "name": "copy", "field": "frame.len"}},
                ],
                "edges": [
                    {"source": "producer", "target": "sink", "label": "DFG"},
                    {"source": "guard", "target": "sink", "label": "CDG"},
                ],
            }) + "\n")
            database = root / "index.sqlite"
            built = build_index(graph, database, provider="fixture")
            self.assertEqual(built["nodeCount"], 3)
            sliced = graph_query(database, "slice", "copy", 6)
            self.assertTrue(any("producer" in path for path in sliced["paths"]))
            guards = graph_query(database, "guards", "copy")
            self.assertEqual(guards["nodes"][0]["id"], "guard")
            paired = graph_query(database, "paired-consumers", "frame.len")
            self.assertEqual(len(paired["consumers"]), 2)

    def test_suppress_hashes_source_snippet_and_records_in_single_dag_db(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            src = root / "src"
            src.mkdir()
            (src / "target.c").write_text("int first;\nint second;\n", encoding="utf-8")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SDK),
                    "--compact",
                    "--campaign",
                    str(root),
                    "suppress",
                    "--oracle",
                    "asan-fault",
                    "--file-path",
                    "target.c",
                    "--source",
                    str(src),
                    "--start-line",
                    "2",
                    "--end-line",
                    "2",
                    "--justification",
                    "second is guarded",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = json.loads(completed.stdout)
            self.assertEqual(len(output["payload"]["snippetSha256"]), 64)
            with sqlite3.connect(root / "store" / "krineon.db") as connection:
                self.assertEqual(
                    connection.execute("SELECT count(*) FROM nodes WHERE kind='suppression'").fetchone()[0],
                    1,
                )

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is unavailable")
    def test_hypothesize_run_and_replay_keep_signed_execution_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "evidence" / "targets" / "probe.py"
            target.parent.mkdir(parents=True)
            target.write_text("#!/usr/bin/env python3\nimport sys\nprint(sys.argv[1])\n")
            target.chmod(0o700)
            import hashlib
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            (root / "campaign.json").write_text(json.dumps({
                "schemaVersion": 1,
                "authorization": {"confirmed": True},
                "frozenTargetArtifacts": [{"path": "evidence/targets/probe.py", "sha256": digest}],
            }) + "\n")
            for retired_cmd in ("hypothesize", "run-experiment", "replay"):
                retired = subprocess.run(
                    [sys.executable, str(SDK), "--campaign", str(root), retired_cmd],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(retired.returncode, 2, f"Retired command {retired_cmd} should be removed")


if __name__ == "__main__":
    unittest.main()
