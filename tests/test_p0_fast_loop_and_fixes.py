from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from scripts.campaign_intelligence import IntelligenceStore
from scripts.fuzzer_orchestrator import instrumentation_environment
from scripts.harness_synthesizer import compile_recipe, synthesize
from scripts.tool_probe import command_probe
from scripts.web_contract import ExecutionLease, WebContractError


PROJECT = Path(__file__).resolve().parents[1]
KRINEON = PROJECT / "scripts" / "krineon"
BOOTSTRAP = PROJECT / "scripts" / "campaign_bootstrap.py"
HARNESS = PROJECT / "scripts" / "research_harness.py"


class ServerError500Handler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        auth = self.headers.get("Authorization", "")
        if self.path == "/tenant-a" and auth == "Bearer token-a":
            body = b'{"tenant":"tenant-a","secret":"owned-a"}'
            self.send_response(200)
        elif self.path == "/tenant-b" and auth == "Bearer token-b":
            body = b'{"tenant":"tenant-b","secret":"owned-b"}'
            self.send_response(200)
        elif self.path == "/crash-500":
            body = b'{"error":"unhandled parser exception"}'
            self.send_response(500)
        else:
            body = b'{"error":"forbidden"}'
            self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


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

    def test_bootstrap_probes_tools_into_tool_inventory_before_plan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            campaign = root / "campaign"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(BOOTSTRAP),
                    str(campaign),
                    "--repo",
                    "https://example.invalid/target",
                    "--commit",
                    "a" * 40,
                    "--json",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue((campaign / "tools" / "tool-inventory.json").is_file())
            self.assertTrue((campaign / "tools" / "tool-probe.json").is_file())
            activation = json.loads((campaign / "lane-activation.json").read_text(encoding="utf-8"))
            facts = activation.get("facts", {})
            if shutil.which("clang"):
                self.assertIn("tool.clang", facts)
                self.assertEqual(facts["tool.clang"].get("state") or facts["tool.clang"].get("status"), "present")

    def test_execution_lease_waits_for_concurrent_holder_instead_of_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            lock_path = Path(temporary) / "execution.lock"
            first = ExecutionLease(lock_path, "worker-1", timeout_seconds=1.0)
            first.acquire()

            zero_wait = ExecutionLease(lock_path, "worker-zero", timeout_seconds=0.0)
            with self.assertRaisesRegex(WebContractError, "execution lease"):
                zero_wait.acquire()

            def release_soon() -> None:
                time.sleep(0.12)
                first.release()

            releaser = threading.Thread(target=release_soon)
            releaser.start()
            second = ExecutionLease(lock_path, "worker-2", timeout_seconds=2.0)
            try:
                second.acquire()
            finally:
                second.release()
                releaser.join(timeout=2)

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

    def test_explore_runtime_runs_once_and_unifies_all_databases_into_orchestration_db(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "campaign"
            subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(root),
                    "quickstart",
                    "--repo",
                    "https://example.invalid/repo",
                    "--commit",
                    "b" * 40,
                    "--confirm-local-lab",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            intel = IntelligenceStore(root)
            try:
                self.assertEqual(intel.database_path, (root / "orchestration.db").resolve())
            finally:
                intel.close()

            probe = subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(root),
                    "probe",
                    "--claim",
                    "fast command probe works",
                    "--",
                    sys.executable,
                    "-c",
                    "print('FAST_PROBE_OK')",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            probe_out = json.loads(probe.stdout)
            self.assertEqual(probe_out["tier"], "explore")
            self.assertFalse(probe_out["promotionEligible"])

            with sqlite3.connect(root / "orchestration.db") as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertIn("tasks", tables)
                self.assertIn("pipeline_stages", tables)
                self.assertIn("sdk_probes", tables)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM sdk_probes").fetchone()[0], 1)

    @unittest.skipUnless(shutil.which("git"), "Git required")
    def test_shared_checkout_reuses_single_worktree_and_concise_submit_works(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "parser.c").write_text("int main() { return 0; }\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "parser.c"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            campaign = base / "campaign"
            subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(campaign),
                    "quickstart",
                    "--checkout",
                    str(repo),
                    "--confirm-local-lab",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            for wid in ("w-1", "w-2"):
                subprocess.run(
                    [sys.executable, str(HARNESS), "worker-register", str(campaign), wid, "--agent", f"codex:{wid}"],
                    check=True,
                    capture_output=True,
                    text=True,
                )
            claim1 = json.loads(
                subprocess.run(
                    [sys.executable, str(HARNESS), "claim", str(campaign), "w-1", "--json"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
            )
            submitted = subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(campaign),
                    "submit-task",
                    "--task-id",
                    claim1["taskId"],
                    "--worker-id",
                    "w-1",
                    "--lease-token",
                    claim1["leaseToken"],
                    "--summary",
                    "Completed setup quickly",
                    "--conclusion",
                    "Wave 1 unlocked",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(submitted.returncode, 0, submitted.stderr)

            claim2 = json.loads(
                subprocess.run(
                    [sys.executable, str(HARNESS), "claim", str(campaign), "w-2", "--json"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
            )
            meta1 = json.loads((Path(claim1["workspace"]) / "KRINEON_ASSIGNMENT.json").read_text())
            meta2 = json.loads((Path(claim2["workspace"]) / "KRINEON_ASSIGNMENT.json").read_text())
            self.assertEqual(meta1["workspaceMode"], "shared-checkout")
            self.assertEqual(meta1["sharedCheckout"], meta2["sharedCheckout"])
            shared_dirs = list((campaign / "worktrees" / "_shared").glob("source-*"))
            self.assertEqual(len(shared_dirs), 1)
            self.assertTrue((Path(claim2["workspace"]) / "parser.c").is_symlink())


if __name__ == "__main__":
    unittest.main()
