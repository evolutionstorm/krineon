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

from antigravity_hook import evaluate_hook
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

        agy = detect_client_runtime({
            "ANTIGRAVITY_CONVERSATION_ID": "3c719c70-9a39-4f09-93b5-b94a33502c16",
            "ANTIGRAVITY_AGENT": "1",
            "CODEX_HOME": "/tmp/user-codex",  # must not shadow active Antigravity session
        })
        self.assertEqual(agy["client"], "antigravity")
        self.assertEqual(agy["agentIdentity"], "antigravity:3c719c70-9a39-4f09-93b5-b94a33502c16")
        self.assertEqual(agy["invocation"], "krineon")
        self.assertTrue(agy["adapterDoc"].endswith("references/antigravity.md"))
        self.assertTrue(agy["sandboxDefaultOffline"])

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

            # --apply links all four runtimes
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
                fake_home / ".gemini" / "config" / "skills" / "krineon",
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

            # 4. Antigravity originator, reviewer, and web read-only packets
            agy_orig = build_worker_packet(campaign, client="antigravity", task_id="T001", role="originator")
            agy_rev = build_worker_packet(campaign, client="antigravity", role="reviewer", finding_id="F001")
            self.assertEqual(agy_orig["dispatch"]["tool"], "invoke_subagent")
            self.assertEqual(agy_orig["dispatch"]["arguments"]["TypeName"], "self")
            self.assertEqual(agy_orig["dispatch"]["arguments"]["Workspace"], "share")
            self.assertLess(agy_orig["promptChars"], 1200)
            self.assertIn("run_workflow", agy_orig["dispatch"]["workflowHint"])
            self.assertEqual(agy_rev["dispatch"]["arguments"]["Role"], "Krineon Independent Verifier")

            web_campaign = root / "web_campaign"
            web_campaign.mkdir()
            (web_campaign / "campaign.json").write_text(
                json.dumps({"profile": "web-app", "mode": "authorized-web", "commit": "epoch-1"}),
                encoding="utf-8",
            )
            agy_web = build_worker_packet(web_campaign, client="antigravity", role="originator")
            self.assertEqual(agy_web["dispatch"]["arguments"]["TypeName"], "research")
            self.assertEqual(agy_web["dispatch"]["arguments"]["Workspace"], "inherit")

            # 5. `register-self` binds immutable identity from runtime env vars in orchestration.db
            for env_key, env_val, expected_agent in (
                ("PI_SESSION_ID", "pi-session-abc", "omp:pi-session-abc"),
                ("OPENCODE_SESSION_ID", "oc-child-xyz", "opencode:oc-child-xyz"),
                ("CODEX_AGENT_ID", "root/parser_01", "codex:root/parser_01"),
                ("ANTIGRAVITY_CONVERSATION_ID", "agy-conv-999", "antigravity:agy-conv-999"),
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
                {
                    "omp:pi-session-abc",
                    "opencode:oc-child-xyz",
                    "codex:root/parser_01",
                    "antigravity:agy-conv-999",
                }.issubset(agents),
                agents,
            )

    def test_native_agents_md_opencode_and_antigravity_configs_exist(self) -> None:
        agents_md = (PROJECT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("scripts/krineon", agents_md)
        self.assertIn("references/codex.md", agents_md)
        self.assertIn("references/opencode.md", agents_md)
        self.assertIn("references/omp.md", agents_md)
        self.assertIn("references/antigravity.md", agents_md)

        for rel in (
            ".opencode/agents/krineon-researcher.md",
            ".opencode/agents/krineon-verifier.md",
            ".opencode/commands/krineon-install-tools.md",
            ".opencode/commands/krineon-quickstart.md",
            ".opencode/commands/krineon-hunt.md",
            ".opencode/commands/krineon-benchmark.md",
            ".agents/skills/krineon/SKILL.md",
        ):
            path = PROJECT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), f"missing YAML frontmatter in {rel}")

        hooks_cfg = json.loads((PROJECT / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("krineon-campaign-guard", hooks_cfg)
        self.assertFalse(hooks_cfg["krineon-campaign-guard"]["enabled"])

        agy_adapter = (PROJECT / "references" / "antigravity.md").read_text(encoding="utf-8")
        for required in (
            "coordinator",
            "literal credentials",
            "browser profiles",
            "redacted",
            "campaign authorization",
            "independent",
            "invoke_subagent",
            "run_workflow",
            "ANTIGRAVITY_CONVERSATION_ID",
        ):
            self.assertIn(required, agy_adapter)

    def test_antigravity_lifecycle_hook_guards_secrets_and_open_leases(self) -> None:
        # 1. Normal command passes through without overriding permission policy
        benign = evaluate_hook({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "scripts/krineon --compact status"}},
        })
        self.assertEqual(benign, {})

        # 2. Accessing private Burp MCP / secret store is denied
        denied = evaluate_hook({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "cat /tmp/campaign/private/burp-mcp/request.json"},
            },
        })
        self.assertEqual(denied.get("decision"), "deny")

        # 3. Git history patch-diff mining blocked only when first-principles hook is opted in
        git_payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "git log -n 5 --patch"}},
        }
        self.assertEqual(evaluate_hook(git_payload, env={}), {})
        self.assertEqual(
            evaluate_hook(git_payload, env={"KRINEON_FIRST_PRINCIPLES_HOOK": "1"}).get("decision"),
            "deny",
        )

        # 4. Stop hook reminds worker once if an active lease remains unsubmitted in real orchestration.db
        with tempfile.TemporaryDirectory() as tmp:
            camp = Path(tmp) / "camp"
            subprocess.run(
                [
                    sys.executable,
                    str(HARNESS),
                    "init",
                    str(camp),
                    "--target",
                    "hook-fixture",
                    "--repo",
                    "https://example.invalid/hook",
                    "--commit",
                    "7" * 40,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run([sys.executable, str(HARNESS), "plan", str(camp)], check=True, capture_output=True)
            subprocess.run([sys.executable, str(HARNESS), "queue", str(camp)], check=True, capture_output=True)
            subprocess.run([sys.executable, str(HARNESS), "gate-self-test", str(camp)], check=True, capture_output=True)

            # Register & atomically claim a real task as an Antigravity subagent
            reg = subprocess.run(
                [str(KRINEON_BIN), "--compact", "--campaign", str(camp), "register-self", "--claim-task", "next"],
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": os.environ.get("HOME", ""),
                    "ANTIGRAVITY_CONVERSATION_ID": "conv-123",
                },
                capture_output=True,
                text=True,
                check=True,
            )
            reg_data = json.loads(reg.stdout)
            self.assertEqual(reg_data["agentIdentity"], "antigravity:conv-123")
            self.assertTrue(reg_data["claim"]["claimed"], reg_data)
            claimed_task_id = reg_data["claim"]["taskId"]
            self.assertTrue(reg_data["claim"]["leaseToken"])

            stop_res = evaluate_hook(
                {
                    "hookEventName": "Stop",
                    "conversationId": "conv-123",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": False,
                },
                env={"KRINEON_CAMPAIGN": str(camp)},
            )
            self.assertEqual(stop_res.get("decision"), "continue")
            self.assertIn(claimed_task_id, stop_res.get("reason", ""))

            # Does not loop when continuationActive is already True
            stop_again = evaluate_hook(
                {
                    "hookEventName": "Stop",
                    "conversationId": "conv-123",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": True,
                },
                env={"KRINEON_CAMPAIGN": str(camp)},
            )
            self.assertEqual(stop_again, {})

        # 5. CLI stdin/stdout JSON contract works end-to-end
        proc = subprocess.run(
            [sys.executable, str(PROJECT / "scripts" / "antigravity_hook.py")],
            input=json.dumps({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "cat campaign/private/secrets/tok"}},
            }),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(proc.stdout)["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
