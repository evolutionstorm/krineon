from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from client_runtime import build_worker_packet, detect_client_runtime, inspect_or_setup_clients

KRINEON_BIN = PROJECT / "scripts" / "krineon"
HARNESS = PROJECT / "scripts" / "research_harness.py"


class MultiClientOptimizationTests(unittest.TestCase):
    def test_detect_client_runtime_identifies_omp_opencode_codex_and_generic(self) -> None:
        omp = detect_client_runtime({"PI_SESSION_ID": "pi-42"})
        self.assertEqual(omp["client"], "omp")
        self.assertEqual(omp["agentIdentity"], "omp:pi-42")
        self.assertEqual(omp["invocation"], "/skill:krineon")
        self.assertTrue(omp["adapterDoc"].startswith("skill://krineon/"))

        oc = detect_client_runtime({"OPENCODE_SESSION_ID": "oc-child-7"})
        self.assertEqual(oc["client"], "opencode")
        self.assertEqual(oc["agentIdentity"], "opencode:oc-child-7")
        self.assertEqual(oc["invocation"], "@krineon")

        cx = detect_client_runtime({"CODEX_THREAD_ID": "root/worker_01"})
        self.assertEqual(cx["client"], "codex")
        self.assertEqual(cx["agentIdentity"], "codex:root/worker_01")
        self.assertEqual(cx["invocation"], "$krineon")

        gen = detect_client_runtime({"PATH": "/usr/bin"})
        self.assertEqual(gen["client"], "generic")

    def test_setup_clients_dry_run_and_apply_links_codex_opencode_and_omp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_codex = fake_home / ".codex"
            fake_home.mkdir()

            # Dry-run creates zero symlinks
            dry = subprocess.run(
                [
                    str(KRINEON_BIN),
                    "--compact",
                    "setup-clients",
                    "--client",
                    "all",
                    "--home",
                    str(fake_home),
                    "--codex-home",
                    str(fake_codex),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(len(dry.stdout.strip().splitlines()), 1)  # --compact emits single-line JSON
            dry_data = json.loads(dry.stdout)
            self.assertFalse(dry_data["applied"])
            self.assertEqual({c["action"] for c in dry_data["clients"]}, {"would-link"})
            self.assertFalse((fake_codex / "skills" / "krineon").exists())

            # --apply links all three runtimes
            applied = inspect_or_setup_clients(
                clients=["all"],
                apply=True,
                home=fake_home,
                codex_home=fake_codex,
            )
            self.assertEqual({c["action"] for c in applied["clients"]}, {"linked"})
            for rel in (
                fake_codex / "skills" / "krineon",
                fake_home / ".config" / "opencode" / "skills" / "krineon",
                fake_home / ".omp" / "agent" / "skills" / "krineon",
            ):
                self.assertTrue(rel.is_symlink())
                self.assertEqual(rel.resolve(), PROJECT.resolve())

            # Second --apply is idempotent
            again = inspect_or_setup_clients(
                clients=["all"],
                apply=True,
                home=fake_home,
                codex_home=fake_codex,
            )
            self.assertEqual({c["action"] for c in again["clients"]}, {"already-linked"})

    def test_worker_packet_and_register_self_work_across_codex_opencode_and_omp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = root / "campaign"
            subprocess.run(
                [
                    sys.executable,
                    str(HARNESS),
                    "init",
                    str(campaign),
                    "--target",
                    "client-opt-fixture",
                    "--repo",
                    "https://example.invalid/opt",
                    "--commit",
                    "9" * 40,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run([sys.executable, str(HARNESS), "plan", str(campaign)], check=True, capture_output=True)
            subprocess.run([sys.executable, str(HARNESS), "queue", str(campaign)], check=True, capture_output=True)
            subprocess.run([sys.executable, str(HARNESS), "gate-self-test", str(campaign)], check=True, capture_output=True)

            # 1. Codex originator & reviewer packets
            cx_pkt = build_worker_packet(campaign, client="codex", task_id="T001", role="originator")
            self.assertEqual(cx_pkt["dispatch"]["tool"], "spawn_agent")
            self.assertEqual(cx_pkt["dispatch"]["arguments"]["fork_turns"], "none")
            self.assertLess(cx_pkt["promptChars"], 1200)

            # 2. OpenCode originator & reviewer packets
            oc_orig = build_worker_packet(campaign, client="opencode", task_id="T001", role="originator")
            oc_rev = build_worker_packet(campaign, client="opencode", role="reviewer", finding_id="F001")
            self.assertEqual(oc_orig["dispatch"]["tool"], "task")
            self.assertEqual(oc_orig["dispatch"]["arguments"]["subagent_type"], "krineon-researcher")
            self.assertEqual(oc_rev["dispatch"]["arguments"]["subagent_type"], "krineon-verifier")

            # 3. OMP batch packet with deduplicated shared context
            omp_pkt = build_worker_packet(campaign, client="omp", task_id="T001", role="originator")
            self.assertEqual(omp_pkt["dispatch"]["tool"], "task")
            self.assertIn("context", omp_pkt["dispatch"]["arguments"])
            self.assertEqual(len(omp_pkt["dispatch"]["arguments"]["tasks"]), 1)

            # 4. `register-self` binds immutable identity from runtime env vars in orchestration.db
            for env_key, env_val, expected_agent in (
                ("PI_SESSION_ID", "pi-session-abc", "omp:pi-session-abc"),
                ("OPENCODE_SESSION_ID", "oc-child-xyz", "opencode:oc-child-xyz"),
                ("CODEX_AGENT_ID", "root/parser_01", "codex:root/parser_01"),
            ):
                child_env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": os.environ.get("HOME", ""),
                    env_key: env_val,
                }
                res = subprocess.run(
                    [str(KRINEON_BIN), "--compact", "--campaign", str(campaign), "register-self"],
                    env=child_env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(res.returncode, 0, f"{res.stdout}\n{res.stderr}")
                payload = json.loads(res.stdout)
                self.assertEqual(payload["agentIdentity"], expected_agent)

            with sqlite3.connect(campaign / "orchestration.db") as conn:
                agents = {row[0] for row in conn.execute("SELECT agent FROM workers").fetchall()}
            self.assertTrue(
                {"omp:pi-session-abc", "opencode:oc-child-xyz", "codex:root/parser_01"}.issubset(agents),
                agents,
            )

    def test_native_agents_md_and_opencode_agents_and_commands_exist(self) -> None:
        agents_md = (PROJECT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("scripts/krineon", agents_md)
        self.assertIn("references/codex.md", agents_md)
        self.assertIn("references/opencode.md", agents_md)
        self.assertIn("references/omp.md", agents_md)

        for rel in (
            ".opencode/agents/krineon-researcher.md",
            ".opencode/agents/krineon-verifier.md",
            ".opencode/commands/krineon-install-tools.md",
            ".opencode/commands/krineon-quickstart.md",
            ".opencode/commands/krineon-hunt.md",
            ".opencode/commands/krineon-benchmark.md",
        ):
            path = PROJECT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), f"missing YAML frontmatter in {rel}")


if __name__ == "__main__":
    unittest.main()
