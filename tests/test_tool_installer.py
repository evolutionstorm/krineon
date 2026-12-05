from __future__ import annotations

import json
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from tool_installer import (
    CATALOG_BY_ID,
    build_install_plan,
    execute_install_plan,
    render_shell_script,
)

KRINEON_BIN = PROJECT / "scripts" / "krineon"


class ToolInstallerTests(unittest.TestCase):
    def _empty_inventory(self) -> dict:
        return {"commands": {}, "pythonModules": {}}

    def test_plan_generates_correct_commands_for_apt_dnf_pacman_and_brew(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Ubuntu/Debian apt
            apt_plan = build_install_plan(
                tiers=["core", "python", "kernel"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Linux",
                machine_name="x86_64",
                package_manager="apt-get",
                use_sudo=False,
                inventory=self._empty_inventory(),
            )
            step_ids = [s["id"] for s in apt_plan["plannedSteps"]]
            self.assertEqual(step_ids[:4], ["system-apt-update", "system-packages", "python-venv-create", "python-venv-packages"])
            sys_cmd = apt_plan["plannedSteps"][1]["command"]
            self.assertIn("apt-get", sys_cmd)
            self.assertIn("clang", sys_cmd)
            self.assertIn("cppcheck", sys_cmd)
            self.assertIn("z3", sys_cmd)
            self.assertIn("afl++", sys_cmd)
            self.assertIn("qemu-system-x86", sys_cmd)
            pip_cmd = apt_plan["plannedSteps"][3]["command"]
            self.assertIn("tree-sitter-language-pack", pip_cmd)
            self.assertIn("z3-solver", pip_cmd)

            # macOS brew (skips Linux-only kernel tier; uses brew for infer + cask for chromium)
            brew_plan = build_install_plan(
                tiers=["all"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Darwin",
                machine_name="arm64",
                package_manager="brew",
                inventory=self._empty_inventory(),
            )
            brew_sys = next(s for s in brew_plan["plannedSteps"] if s["id"] == "system-packages")
            self.assertIn("infer", brew_sys["command"])
            self.assertIn("z3", brew_sys["command"])
            self.assertTrue(any(s["id"] == "system-casks" for s in brew_plan["plannedSteps"]))
            self.assertFalse(any(s["id"] == "qemu-kvm" for s in brew_plan["plannedSteps"]))

            # Fedora dnf + Arch pacman
            dnf_plan = build_install_plan(
                tools=["cppcheck", "z3"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Linux",
                machine_name="x86_64",
                package_manager="dnf",
                use_sudo=False,
                inventory=self._empty_inventory(),
            )
            self.assertEqual(dnf_plan["plannedSteps"][0]["command"][:3], ["dnf", "install", "-y"])

            pac_plan = build_install_plan(
                tools=["cppcheck", "z3"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Linux",
                machine_name="x86_64",
                package_manager="pacman",
                use_sudo=False,
                inventory=self._empty_inventory(),
            )
            self.assertEqual(pac_plan["plannedSteps"][0]["command"][:4], ["pacman", "-S", "--needed", "--noconfirm"])

    def test_plan_skips_already_installed_tools_unless_forced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inv = {
                "commands": {
                    "cppcheck": {"available": True},
                    "z3": {"available": True},
                },
                "pythonModules": {},
            }
            plan = build_install_plan(
                tools=["cppcheck", "z3", "joern"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Linux",
                machine_name="x86_64",
                package_manager="apt-get",
                inventory=inv,
            )
            self.assertEqual({i["id"] for i in plan["alreadyInstalled"]}, {"cppcheck", "z3"})
            self.assertEqual([s["id"] for s in plan["plannedSteps"]], ["joern"])

            forced = build_install_plan(
                tools=["cppcheck"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Linux",
                machine_name="x86_64",
                package_manager="apt-get",
                force=True,
                inventory=inv,
            )
            self.assertEqual(forced["alreadyInstalled"], [])
            self.assertTrue(any(s["id"] == "system-packages" for s in forced["plannedSteps"]))

    def test_render_shell_script_is_valid_bash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan = build_install_plan(
                tiers=["all"],
                venv_dir=root / "venv",
                tools_dir=root / "tools",
                system_name="Linux",
                machine_name="x86_64",
                package_manager="apt-get",
                use_sudo=False,
                inventory=self._empty_inventory(),
            )
            script = render_shell_script(plan)
            script_path = root / "install.sh"
            script_path.write_text(script, encoding="utf-8")
            self.assertIn("set -euo pipefail", script)
            self.assertIn("export PATH=", script)
            if shutil.which("bash"):
                check = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True, check=False)
                self.assertEqual(check.returncode, 0, check.stderr)

    def test_execute_install_plan_runs_commands_extracts_bundles_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools_dir = root / "tools"
            bin_dir = tools_dir / "bin"
            # Create a local zip bundle simulating a release download via file:// URL
            bundle_zip = root / "fake-codeql.zip"
            with zipfile.ZipFile(bundle_zip, "w") as zf:
                zf.writestr("codeql/codeql", "#!/usr/bin/env sh\necho 'CodeQL command-line toolchain release 2.19.4'\n")
            marker_file = root / "step-ran.txt"
            custom_plan = {
                "schemaVersion": 1,
                "producer": "krineon-tool-installer",
                "createdAt": "2026-01-01T00:00:00Z",
                "platform": {"system": "Linux", "machine": "x86_64", "packageManager": "apt-get"},
                "tiersRequested": ["custom"],
                "venvDir": str(root / "venv"),
                "toolsDir": str(tools_dir),
                "binDir": str(bin_dir),
                "alreadyInstalled": [],
                "plannedSteps": [
                    {
                        "id": "write-marker",
                        "tier": "core",
                        "kind": "command",
                        "description": "Write marker file",
                        "command": [
                            sys.executable,
                            "-c",
                            f"from pathlib import Path; Path({str(marker_file)!r}).write_text('ok')",
                        ],
                    },
                    {
                        "id": "codeql",
                        "tier": "static",
                        "kind": "release-bundle",
                        "description": "Extract local fake CodeQL bundle",
                        "url": bundle_zip.as_uri(),
                        "archiveKind": "zip",
                        "expectedSha256": hashlib.sha256(bundle_zip.read_bytes()).hexdigest(),
                        "installDir": str(tools_dir / "codeql"),
                        "binDir": str(bin_dir),
                    },
                ],
                "manualNotes": [],
                "pathExport": f'export PATH="{bin_dir}:$PATH"',
            }
            inv_out = root / "tool-inventory.json"
            result = execute_install_plan(custom_plan, verify=True, inventory_out=inv_out)
            self.assertEqual(result["summary"]["stepsCompleted"], 2, result)
            self.assertEqual(result["summary"]["stepsFailed"], 0, result)
            self.assertEqual(marker_file.read_text(encoding="utf-8"), "ok")
            self.assertTrue((bin_dir / "codeql").is_symlink())
            self.assertTrue((tools_dir / "env.sh").is_file())
            self.assertTrue(inv_out.is_file())
            self.assertIn("codeql", result["verification"]["availableCommands"])

    def test_krineon_cli_install_tools_dry_run_works_outside_campaign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_out = root / "setup.sh"
            proc = subprocess.run(
                [
                    str(KRINEON_BIN),
                    "install-tools",
                    "--tier",
                    "all",
                    "--venv",
                    str(root / "venv"),
                    "--tools-dir",
                    str(root / "tools"),
                    "--script-out",
                    str(script_out),
                    "--json",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertEqual(data["producer"], "krineon-tool-installer")
            self.assertTrue(script_out.is_file())
            self.assertTrue(len(data["alreadyInstalled"]) + len(data["plannedSteps"]) > 0)


if __name__ == "__main__":
    unittest.main()
