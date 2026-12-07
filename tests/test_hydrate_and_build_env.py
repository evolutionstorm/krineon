"""Neutral offline unit tests for locked dependency hydration and ProofKernel buildEnv."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import (
    hydrate_dependencies,
    load_hydrated_build_env,
    plan_dependency_hydration,
)
from krineon.kernel import (
    IngressSpec,
    KernelError,
    OracleId,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    validate_build_env,
)
from krineon.store import CampaignStore
from scripts.build_repair_loop import parse_diagnostics


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class HydrateAndBuildEnvTests(unittest.TestCase):
    def test_build_env_allowlist_and_timeout_validation(self) -> None:
        ok = validate_build_env(
            {
                "CARGO_HOME": "/tmp/cargo-home",
                "CARGO_TARGET_DIR": "{out}/cargo-target",
                "GOMODCACHE": "/tmp/gomod",
                "CC": "clang",
            }
        )
        self.assertEqual(ok["CARGO_HOME"], "/tmp/cargo-home")

        for disallowed in ("LD_PRELOAD", "ASAN_OPTIONS", "PYTHONPATH", "NODE_OPTIONS", "HTTP_PROXY", "BASH_ENV"):
            with self.assertRaises(KernelError, msg=f"expected {disallowed} to be rejected"):
                TargetSpec(
                    spec_id="bad-env",
                    kind=TargetKind.GIT_BUILD,
                    source_uri="/tmp/src",
                    revision="1" * 40,
                    ingress=IngressSpec(kind="stdin"),
                    metadata={"buildEnv": {disallowed: "1"}},
                )

        with self.assertRaises(KernelError):
            TargetSpec(
                spec_id="bad-timeout",
                kind=TargetKind.GIT_BUILD,
                source_uri="/tmp/src",
                revision="1" * 40,
                ingress=IngressSpec(kind="stdin"),
                metadata={"buildTimeoutSeconds": 99999},
            )

    @unittest.skipUnless(shutil.which("clang"), "clang is required for buildEnv propagation test")
    def test_proof_kernel_propagates_build_env_and_auto_enforces_offline_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int main(void) {\n"
                "    char buf[32] = {0};\n"
                "    size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);\n"
                "    buf[n] = '\\0';\n"
                "    if (strncmp(buf, \"BOOM\", 4) == 0) {\n"
                "        char *p = (char *)malloc(8);\n"
                "        free(p);\n"
                "        p[0] = 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            fake_cargo_home = root / "hydrated-cargo-home"
            fake_cargo_home.mkdir()
            env_capture = root / "captured_build_env.txt"

            kernel = ProofKernel(root / "verifier")
            spec = TargetSpec(
                spec_id="env-prop-demo",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="2" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=(
                    "sh",
                    "-c",
                    f'printf "%s|%s|%s\\n" "$CARGO_HOME" "$CARGO_NET_OFFLINE" "$CARGO_TARGET_DIR" > "{env_capture}" '
                    ' && clang -O0 -g -fsanitize=address "{src}/app.c" -o "{out}/target"',
                ),
                benign_baseline=b"OK\n",
                metadata={
                    "buildEnv": {
                        "CARGO_HOME": str(fake_cargo_home),
                        "CARGO_TARGET_DIR": "{out}/cargo-target",
                    },
                    "buildTimeoutSeconds": 60,
                },
            )
            kernel.registry.register(spec)
            receipt = kernel.verify("env-prop-demo", OracleId.ASAN_FAULT, b"BOOM\n", repetitions=1)
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)

            captured = env_capture.read_text(encoding="utf-8").strip().split("|")
            self.assertEqual(captured[0], str(fake_cargo_home))
            self.assertEqual(captured[1], "true")
            self.assertTrue(captured[2].endswith("/cargo-target"), captured[2])

    def test_plan_and_apply_hydration_for_cargo_with_lockfile_immutability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "rust-repo"
            repo.mkdir()
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text(
                'version = 3\n[[package]]\nname = "dep"\nversion = "0.1.0"\n'
                'source = "git+https://example.invalid/dep#abc123"\n',
                encoding="utf-8",
            )
            (repo / "go.mod").write_text("module example.invalid/demo\ngo 1.22\n", encoding="utf-8")
            (repo / "go.sum").write_text("example.invalid/mod v1.0.0 h1:abc=\n", encoding="utf-8")

            campaign = root / "campaign"
            plan = plan_dependency_hydration(repo, campaign)
            self.assertFalse(plan["applied"])
            self.assertEqual(plan["detectedEcosystems"], ["cargo", "go"])
            cargo_step = [s for s in plan["steps"] if s["ecosystem"] == "cargo"][0]
            self.assertEqual(cargo_step["gitDependencyCount"], 1)
            self.assertIn("--locked", cargo_step["command"])
            self.assertEqual(plan["recommendedBuildEnv"]["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(plan["recommendedBuildEnv"]["GOPROXY"], "off")

            # Create offline stub `cargo` that verifies --locked and CARGO_HOME without touching network
            bin_dir = root / "stub-bin"
            bin_dir.mkdir()
            stub_log = root / "stub_cargo.log"
            _write_executable(
                bin_dir / "cargo",
                "#!/bin/sh\n"
                f'printf "%s|%s|%s\\n" "$CARGO_HOME" "$CARGO_NET_OFFLINE" "$*" >> "{stub_log}"\n'
                'mkdir -p "$CARGO_HOME/git/db"\n'
                'touch "$CARGO_HOME/git/db/hydrated.stamp"\n'
                "exit 0\n",
            )

            patched_env = dict(os.environ)
            patched_env["PATH"] = f"{bin_dir}:{patched_env.get('PATH', '')}"
            patched_env["CARGO_NET_OFFLINE"] = "true"
            with mock.patch.dict(os.environ, patched_env, clear=True):
                with CampaignStore(campaign) as store:
                    res = hydrate_dependencies(store, repo, ecosystems=["cargo"], apply=True)
                    self.assertTrue(res["ok"], res)
                    self.assertTrue(res["applied"])
                    self.assertIsNotNone(res["nodeId"])
                    loaded_env = load_hydrated_build_env(store)
                    self.assertEqual(loaded_env["CARGO_HOME"], str((campaign / "deps" / "cargo-home").resolve()))
                    self.assertEqual(loaded_env["CARGO_NET_OFFLINE"], "true")

            log_line = stub_log.read_text(encoding="utf-8").strip()
            logged_home, logged_offline, logged_args = log_line.split("|", 2)
            self.assertEqual(logged_home, str((campaign / "deps" / "cargo-home").resolve()))
            self.assertEqual(logged_offline, "")  # stripped during hydration fetch
            self.assertIn("fetch --locked", logged_args)

            # A mutating tool that alters Cargo.lock MUST fail closed
            _write_executable(
                bin_dir / "cargo",
                "#!/bin/sh\n"
                f'echo "# mutated" >> "{repo / "Cargo.lock"}"\n'
                "exit 0\n",
            )
            with mock.patch.dict(os.environ, patched_env, clear=True):
                with CampaignStore(campaign) as store:
                    with self.assertRaises(RuntimeError) as ctx:
                        hydrate_dependencies(store, repo, ecosystems=["cargo"], apply=True)
                    self.assertIn("lockfile mutated", str(ctx.exception))

    def test_cli_hydrate_deps_and_register_target_use_hydrated_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            (repo / "Cargo.lock").write_text('version = 3\n', encoding="utf-8")

            bin_dir = root / "bin"
            bin_dir.mkdir()
            _write_executable(
                bin_dir / "cargo",
                '#!/bin/sh\nmkdir -p "$CARGO_HOME/registry"\nexit 0\n',
            )
            campaign = root / "campaign"
            env = dict(os.environ)
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

            # 1. Dry-run hydrate-deps
            dry = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "hydrate-deps",
                    "--source",
                    str(repo),
                    "--ecosystem",
                    "cargo",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(dry.returncode, 0, f"{dry.stdout}\n{dry.stderr}")
            dry_doc = json.loads(dry.stdout)
            self.assertFalse(dry_doc["applied"])
            self.assertIn("CARGO_HOME", dry_doc["recommendedBuildEnv"])

            # 2. Apply hydrate-deps
            applied = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "hydrate-deps",
                    "--source",
                    str(repo),
                    "--ecosystem",
                    "cargo",
                    "--apply",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(applied.returncode, 0, f"{applied.stdout}\n{applied.stderr}")
            self.assertTrue(json.loads(applied.stdout)["ok"])

            # 3. register-target --use-hydrated-env inherits buildEnv
            reg = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "register-target",
                    "--spec-id",
                    "cargo-demo",
                    "--source",
                    str(repo),
                    "--revision",
                    "3" * 40,
                    "--use-hydrated-env",
                    "--build-env",
                    "CC=clang",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(reg.returncode, 0, f"{reg.stdout}\n{reg.stderr}")
            reg_doc = json.loads(reg.stdout)
            self.assertIn("CARGO_HOME", reg_doc["buildEnvKeys"])
            self.assertIn("CARGO_NET_OFFLINE", reg_doc["buildEnvKeys"])
            self.assertIn("CC", reg_doc["buildEnvKeys"])

            # 4. register-target rejects disallowed --build-env LD_PRELOAD
            bad = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "register-target",
                    "--spec-id",
                    "bad-env-cli",
                    "--source",
                    str(repo),
                    "--revision",
                    "4" * 40,
                    "--build-env",
                    "LD_PRELOAD=/tmp/lib.so",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(bad.returncode, 2, f"{bad.stdout}\n{bad.stderr}")
            self.assertIn("disallowed TargetSpec.metadata.buildEnv key", bad.stderr)

    def test_build_repair_loop_classifies_offline_dependency_misses(self) -> None:
        cargo_err = (
            "error: failed to download `clap v4.5.51`\n\n"
            "Caused by:\n"
            "  attempting to make an HTTP request, but --offline was specified\n"
        )
        diags = parse_diagnostics(cargo_err)
        self.assertTrue(any(d["kind"] == "missing-offline-dependency" and d["dependency"] == "clap v4.5.51" for d in diags), diags)

        go_err = "go: example.invalid/pkg@v1.0.0: module lookup disabled by GOPROXY=off\n"
        go_diags = parse_diagnostics(go_err)
        self.assertTrue(any(d["kind"] == "missing-offline-dependency" for d in go_diags), go_diags)


if __name__ == "__main__":
    unittest.main()
