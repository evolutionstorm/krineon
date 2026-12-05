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
SDK = PROJECT / "scripts" / "krineon_sdk.py"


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

    def test_observe_hashes_source_snippet_and_records_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "campaign.json").write_text(json.dumps({"schemaVersion": 1}) + "\n")
            source = root / "target.c"
            source.write_text("int first;\nint second;\n")
            completed = subprocess.run(
                [sys.executable, str(SDK), "--campaign", str(root), "observe",
                 "--kind", "guard", "--source", f"{source}:2", "--claim", "second is guarded"],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = json.loads(completed.stdout)
            record = json.loads((root / output["record"]).read_text())
            self.assertEqual(record["source"]["startLine"], 2)
            self.assertEqual(len(record["source"]["snippetSha256"]), 64)
            self.assertTrue((root / record["contentAddressedSource"]["path"]).is_file())
            with sqlite3.connect(root / "tools" / "coordinator.db") as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM observations").fetchone()[0], 1)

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
            baseline = json.dumps({"command": ["evidence/targets/probe.py", "baseline"], "assertions": [{"id": "b", "kind": "stdout-not-contains-challenge"}]})
            negative = json.dumps({"command": ["evidence/targets/probe.py", "negative"], "assertions": [{"id": "n", "kind": "stdout-not-contains-challenge"}]})
            positive = json.dumps({"command": ["evidence/targets/probe.py", "{challengeHex}"], "assertions": [{"id": "p", "kind": "stdout-contains-challenge"}]})
            created = subprocess.run(
                [sys.executable, str(SDK), "--campaign", str(root), "hypothesize",
                 "--mechanism", "fixture", "--baseline", baseline, "--negative", negative,
                 "--positive", positive, "--target-artifact", "evidence/targets/probe.py",
                 "--subject-artifact", "evidence/targets/probe.py", "--finding-id", "fixture-run"],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            hypothesis_id = json.loads(created.stdout)["id"]
            for command in ("run-experiment", "replay"):
                completed = subprocess.run(
                    [sys.executable, str(SDK), "--campaign", str(root), command, hypothesis_id],
                    check=False, capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertTrue(json.loads(completed.stdout)["passed"])


if __name__ == "__main__":
    unittest.main()
