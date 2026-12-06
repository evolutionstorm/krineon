from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "scripts"))

from reality_evidence import (  # noqa: E402
    evaluate_assertion,
    parse_debugger_observation,
    trusted_debugger_binary,
    validate_attestation,
)
from reality_runner import debugger_commands  # noqa: E402


REALITY = PROJECT / "scripts" / "reality_runner.py"


class RealityDebuggerTests(unittest.TestCase):
    def test_general_debugger_output_does_not_require_a_pc(self) -> None:
        raw = b"[Inferior 1 (process 4321) exited normally]\nwatchpoint: owner=freed\n"
        observation = parse_debugger_observation(raw, "gdb")
        self.assertIsNotNone(observation)
        assert observation is not None
        self.assertEqual(observation["targetPid"], 4321)
        self.assertEqual(observation["targetReturnCode"], 0)
        self.assertNotIn("observedHex", observation)
        matched, retained = evaluate_assertion(
            {
                "id": "watchpoint",
                "kind": "debugger-output-contains",
                "value": "owner=freed",
            },
            return_code=0,
            process_id=4321,
            challenge_hex="4141414141414141",
            stdout=b"",
            stderr=b"",
            trusted_observer=observation,
        )
        self.assertTrue(matched)
        self.assertTrue(retained["present"])
        self.assertNotIn("owner=freed", json.dumps(retained))

    def test_controlled_pc_still_requires_a_register(self) -> None:
        raw = b"[Inferior 1 (process 4321) exited normally]\n"
        observation = parse_debugger_observation(raw, "gdb")
        matched, retained = evaluate_assertion(
            {"id": "pc", "kind": "controlled-pc"},
            return_code=0,
            process_id=4321,
            challenge_hex="0000414141414141",
            stdout=b"",
            stderr=b"",
            trusted_observer=observation,
        )
        self.assertFalse(matched)
        self.assertIn("no PC register", retained["error"])

    def test_controlled_pc_requires_a_debugger_observed_crash(self) -> None:
        raw = b"rip 0x4141414141414141\n[Inferior 1 (process 4321) exited normally]\n"
        observation = parse_debugger_observation(raw, "gdb")
        matched, retained = evaluate_assertion(
            {"id": "pc", "kind": "controlled-pc"},
            return_code=0,
            process_id=4321,
            challenge_hex="4141414141414141",
            stdout=b"",
            stderr=b"",
            trusted_observer=observation,
        )
        self.assertFalse(matched)
        self.assertIn("crash signal", retained["error"])

    def test_debugger_recipe_cannot_mutate_state_or_print_the_challenge(self) -> None:
        common = {
            "kind": "gdb",
            "controlled_pc": True,
            "challenge": "4141414141414141",
            "case_name": "positive",
            "repetition": 0,
        }
        for commands in (
            ["run", "set $rip = 0x4141414141414141"],
            ["run", "printf \"rip 0x{challengeHex}\""],
        ):
            with self.assertRaises(RuntimeError):
                debugger_commands({"commands": commands}, **common)

    def test_user_owned_temp_debugger_is_rejected_and_host_pinned_or_system_is_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            campaign = base / "campaign"
            campaign.mkdir()
            installed = base / "toolchain" / "bin" / "gdb"
            installed.parent.mkdir(parents=True)
            installed.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            installed.chmod(0o755)
            # Phase 0.3: unpinned user-owned binaries in /tmp are rejected
            trusted, reason = trusted_debugger_binary(campaign, installed, "gdb")
            self.assertFalse(trusted, reason)

            campaign_copy = campaign / "gdb"
            campaign_copy.write_bytes(installed.read_bytes())
            campaign_copy.chmod(0o755)
            trusted, reason = trusted_debugger_binary(campaign, campaign_copy, "gdb")
            self.assertFalse(trusted)
            self.assertIn("campaign", reason)

            installed.chmod(0o775)
            trusted, reason = trusted_debugger_binary(campaign, installed, "gdb")
            self.assertFalse(trusted)
            self.assertIn("group- or world-writable", reason)

            # Host-pinned SHA-256 allowlist outside campaign is trusted
            installed.chmod(0o755)
            import hashlib
            allowlist = base / "host-debuggers.json"
            allowlist.write_text(
                json.dumps(
                    {
                        "gdb": {
                            "path": str(installed.resolve()),
                            "sha256": hashlib.sha256(installed.read_bytes()).hexdigest(),
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            allowlist.chmod(0o600)
            old_env = os.environ.get("KRINEON_TRUSTED_DEBUGGER_ALLOWLIST")
            os.environ["KRINEON_TRUSTED_DEBUGGER_ALLOWLIST"] = str(allowlist)
            try:
                trusted, reason = trusted_debugger_binary(campaign, installed, "gdb")
                self.assertTrue(trusted, reason)
                self.assertIn("host-pinned", reason)
            finally:
                if old_env is None:
                    os.environ.pop("KRINEON_TRUSTED_DEBUGGER_ALLOWLIST", None)
                else:
                    os.environ["KRINEON_TRUSTED_DEBUGGER_ALLOWLIST"] = old_env

            system_gdb = shutil.which("gdb")
            if system_gdb:
                trusted, reason = trusted_debugger_binary(campaign, Path(system_gdb), "gdb")
                self.assertTrue(trusted, reason)

    @unittest.skipUnless(shutil.which("gdb"), "GDB is not installed")
    def test_gdb_observer_accepts_stdin_custom_commands_and_mixed_assertions(self) -> None:
        if os.name != "posix":
            self.skipTest("the GDB integration fixture uses POSIX redirection")
        with tempfile.TemporaryDirectory() as temporary:
            campaign = Path(temporary) / "campaign"
            campaign.mkdir()
            (campaign / "campaign.json").write_text(
                json.dumps(
                    {
                        "authorization": {
                            "confirmed": True,
                            "basis": "owned local debugger fixture",
                        }
                    }
                ),
                encoding="utf-8",
            )
            subject = campaign / "evidence" / "bin" / "stdin_probe.py"
            subject.parent.mkdir(parents=True)
            subject.write_text(
                "import sys\n"
                "value = sys.stdin.buffer.read()\n"
                "print('stdin-ok:' + value.decode('ascii').strip())\n",
                encoding="utf-8",
            )
            recipe = campaign / "evidence" / "recipes" / "debugger.json"
            recipe.parent.mkdir(parents=True)
            case = {
                "command": [sys.executable, "evidence/bin/stdin_probe.py"],
                "stdinTemplate": "fixture-input\n",
                "observer": {
                    "kind": "debugger",
                    "tool": "gdb",
                    "commands": ["set pagination off", "run", "info inferiors"],
                },
                "assertions": [
                    {"id": "exit", "kind": "exit-code", "equals": 0},
                    {
                        "id": "stdin",
                        "kind": "stdout-contains",
                        "value": "stdin-ok:fixture-input",
                    },
                    {
                        "id": "debugger",
                        "kind": "debugger-output-contains",
                        "value": "exited normally",
                    },
                ],
            }
            recipe.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "findingId": "FDEBUG",
                        "targetArtifacts": ["evidence/bin/stdin_probe.py"],
                        "subjectArtifact": "evidence/bin/stdin_probe.py",
                        "subjectArgvIndex": 1,
                        "cases": [dict(case, name=name) for name in (
                            "baseline",
                            "negative",
                            "positive",
                        )],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    str(REALITY),
                    str(campaign),
                    "FDEBUG",
                    "--recipe",
                    "evidence/recipes/debugger.json",
                    "--worker-id",
                    "debugger-reviewer",
                    "--role",
                    "reviewer",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            run_summary = json.loads(completed.stdout) if completed.stdout.strip() else {}
            attestation_debug = ""
            if run_summary.get("attestation"):
                attestation_path = campaign / run_summary["attestation"]
                attestation_debug = attestation_path.read_text()
                attestation_record = json.loads(attestation_debug)
                runs = [
                    run
                    for values in attestation_record.get("cases", {}).values()
                    for run in values
                ]
                if runs and all(run.get("pid") == -1 for run in runs):
                    raw_path = campaign / runs[0]["observer"]["rawPath"]
                    raw = raw_path.read_text(encoding="utf-8", errors="replace")
                    if any(
                        marker in raw.lower()
                        for marker in (
                            "operation not permitted",
                            "ptrace",
                            "resource temporarily unavailable",
                        )
                    ):
                        self.skipTest("this test environment forbids debugger attach")
                if runs and not all(run.get("passed") for run in runs):
                    first = runs[0]
                    stdout_debug = (campaign / first["raw"]["stdoutPath"]).read_text(
                        encoding="utf-8", errors="replace"
                    )
                    stderr_debug = (campaign / first["raw"]["stderrPath"]).read_text(
                        encoding="utf-8", errors="replace"
                    )
                    debugger_debug = (campaign / first["observer"]["rawPath"]).read_text(
                        encoding="utf-8", errors="replace"
                    )
                    attestation_debug += (
                        f"\nfirst stdout:\n{stdout_debug}\nfirst stderr:\n{stderr_debug}"
                        f"\nfirst debugger:\n{debugger_debug}"
                    )
            self.assertEqual(
                completed.returncode,
                0,
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
                f"\nattestation:\n{attestation_debug}",
            )
            result = run_summary
            validation = validate_attestation(
                campaign,
                campaign / result["attestation"],
                expected_finding_id="FDEBUG",
            )
            self.assertTrue(validation["passed"], validation["errors"])


if __name__ == "__main__":
    unittest.main()
