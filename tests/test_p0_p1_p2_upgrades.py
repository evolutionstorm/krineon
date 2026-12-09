"""Comprehensive neutral unit tests for Krineon P0, P1, and P2 upgrades."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import prune_campaign, run_budgeted_hunt, run_repair_bundle
from krineon.export import export_markdown, export_sarif
from krineon.kernel import (
    ContainerDriver,
    ExecutionRequest,
    IngressSpec,
    KernelError,
    OracleId,
    ProofKernel,
    ProofTier,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    evaluate_oracle,
)
from krineon.runtime import detect_client_runtime, tool_installer_main
from krineon.store import CampaignStore, find_active_suppression


class P0P1P2UpgradesTests(unittest.TestCase):
    def test_p0_line_ranged_suppressions_preserve_bounds_and_disambiguate_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "repo"
            src.mkdir()
            target_file = src / "mod.rs"
            target_file.write_text(
                "fn line1() {}\n"
                "fn line2() { /* a */ }\n"
                "fn line3() {}\n"
                "fn line4() {}\n"
                "fn line5() { /* b */ }\n",
                encoding="utf-8",
            )
            with CampaignStore(base / "campaign") as store:
                # Single-line suppression (end_line=None defaults to start_line=2, NOT EOF)
                store.suppress(
                    oracle_id="asan-fault",
                    file_path="mod.rs",
                    justification="reviewed line 2",
                    source_root=src,
                    start_line=2,
                )
                store.suppress(
                    oracle_id="asan-fault",
                    file_path="mod.rs",
                    justification="reviewed line 5",
                    source_root=src,
                    start_line=5,
                    end_line=5,
                )
                listed = store.list_suppressions(source_root=src)
                self.assertEqual(len(listed), 2)
                self.assertTrue(all(s["active"] and not s["stale"] for s in listed), listed)
                self.assertEqual({s["startLine"] for s in listed}, {2, 5})

                # Edit ONLY line 5 -> line 2 stays active, line 5 becomes stale
                target_file.write_text(
                    "fn line1() {}\n"
                    "fn line2() { /* a */ }\n"
                    "fn line3() {}\n"
                    "fn line4() {}\n"
                    "fn line5() { /* changed */ }\n",
                    encoding="utf-8",
                )
                sup2 = find_active_suppression(
                    store.conn, oracle_id="asan-fault", file_path="mod.rs", source_root=src, start_line=2
                )
                sup5 = find_active_suppression(
                    store.conn, oracle_id="asan-fault", file_path="mod.rs", source_root=src, start_line=5
                )
                self.assertIsNotNone(sup2)
                self.assertIsNone(sup5)

    def test_p0_record_lead_markdown_separation_sarif_isolation_and_prune_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = base / "campaign"

            # Record a conditional lead via CLI
            proc = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "record-lead",
                    "--title",
                    "Relay sender provenance ignored",
                    "--summary",
                    "Client decodes payload without checking authenticated RecvMessage.from",
                    "--severity",
                    "High",
                    "--confidence",
                    "conditional",
                    "--file-path",
                    "jobs-agent/src/client.rs",
                    "--start-line",
                    "43",
                    "--blocker",
                    "Relay server authorization policy resides outside this checkout",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
            lead_node = json.loads(proc.stdout)
            self.assertTrue(lead_node["id"].startswith("LEAD-W-"))

            # Excluded dev-server-only lead MUST fail closed
            bad_lead = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "record-lead",
                    "--title",
                    "HMR dev issue",
                    "--summary",
                    "Impacts only dev server during local HMR",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(bad_lead.returncode, 2)

            # Markdown surfaces unverified lead cleanly; SARIF stays strictly Proof-Kernel-only
            with CampaignStore(campaign) as store:
                md = export_markdown(store)
                self.assertIn("No confirmed verdicts recorded.", md)
                self.assertIn("Recorded Security Leads (Unverified / Conditional)", md)
                self.assertIn("Relay sender provenance ignored", md)
                sarif = export_sarif(store)
                self.assertEqual(sarif["runs"][0]["results"], [])

            # Prune removes intermediate build caches & empty worker dirs while preserving store/ and deps/
            (campaign / "worker-a" / "cargo-target").mkdir(parents=True)
            (campaign / "worker-a" / "cargo-target" / "blob.rlib").write_bytes(b"X" * 4096)
            (campaign / "worker-a" / "assessment.md").write_text("keep me\n", encoding="utf-8")
            (campaign / "worker-b" / "target" / "debug" / "deps").mkdir(parents=True)
            (campaign / "worker-b" / "target" / "CACHEDIR.TAG").write_text("Signature", encoding="utf-8")
            (campaign / "worker-empty").mkdir(parents=True)
            (campaign / "deps" / "cargo-home").mkdir(parents=True)
            (campaign / "deps" / "cargo-home" / "keep.stamp").write_text("ok", encoding="utf-8")

            dry = prune_campaign(campaign, apply=False)
            self.assertEqual(dry["candidateCount"], 3, dry)
            self.assertGreaterEqual(dry["reclaimableBytes"], 4096)
            self.assertTrue((campaign / "worker-a" / "cargo-target").exists())

            applied = prune_campaign(campaign, apply=True)
            self.assertEqual(applied["removedCount"], 3, applied)
            self.assertFalse((campaign / "worker-a" / "cargo-target").exists())
            self.assertFalse((campaign / "worker-b" / "target").exists())
            self.assertFalse((campaign / "worker-empty").exists())
            self.assertTrue((campaign / "worker-a" / "assessment.md").is_file())
            self.assertTrue((campaign / "deps" / "cargo-home" / "keep.stamp").is_file())
            self.assertTrue((campaign / "store" / "krineon.db").is_file())

    @unittest.skipUnless(shutil.which("clang"), "clang is required for P1 preflight and hunt tests")
    def test_p1_register_target_verify_baseline_and_file_ingress_hunt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = root / "campaign"

            # 1. Failing offline build rolls back registration with missingOfflineDependency hint
            broken_src = root / "broken_repo"
            broken_src.mkdir()
            broken_spec_json = root / "broken_spec.json"
            broken_spec_json.write_text(
                json.dumps(
                    {
                        "specId": "broken-cargo",
                        "kind": "git-build",
                        "sourceUri": str(broken_src),
                        "revision": "1" * 40,
                        "ingress": {"kind": "stdin"},
                        "buildCommand": [
                            "sh",
                            "-c",
                            "echo 'error: failed to download `clap v4.5.51` (attempting to make an HTTP request, but --offline was specified)' >&2; exit 101",
                        ],
                        "benignBaselineHex": b"ok\n".hex(),
                    }
                ),
                encoding="utf-8",
            )
            fail_reg = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "register-target",
                    "--spec-json",
                    str(broken_spec_json),
                    "--verify-baseline",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(fail_reg.returncode, 1, f"{fail_reg.stdout}\n{fail_reg.stderr}")
            fail_doc = json.loads(fail_reg.stdout)
            self.assertFalse(fail_doc["registered"])
            self.assertTrue(fail_doc["preflight"]["missingOfflineDependency"])
            self.assertFalse((campaign / "store" / "verifier" / "targets" / "broken-cargo.json").exists())

            # 2. Buildable file-ingress C target passes --verify-baseline and confirms via libFuzzer hunt
            file_repo = root / "file_repo"
            file_repo.mkdir()
            (file_repo / "file_parser.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc < 3 || strcmp(argv[1], \"--in\") != 0) return 0;\n"
                "    FILE *fp = fopen(argv[2], \"rb\");\n"
                "    if (!fp) return 0;\n"
                "    char buf[32] = {0};\n"
                "    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);\n"
                "    fclose(fp);\n"
                "    if (n >= 4 && memcmp(buf, \"ZAP!\", 4) == 0) {\n"
                "        char *p = (char *)malloc(8);\n"
                "        free(p);\n"
                "        p[0] = 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            file_spec_json = root / "file_spec.json"
            file_spec_json.write_text(
                json.dumps(
                    {
                        "specId": "file-cli",
                        "kind": "git-build",
                        "sourceUri": str(file_repo),
                        "revision": "2" * 40,
                        "ingress": {"kind": "file", "argv": ["--in"]},
                        "buildCommand": [
                            "clang",
                            "-O0",
                            "-g",
                            "-fsanitize=address",
                            "{src}/file_parser.c",
                            "-o",
                            "{out}/target",
                        ],
                        "benignBaselineHex": b"OKAY\n".hex(),
                    }
                ),
                encoding="utf-8",
            )

            ok_reg = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "register-target",
                    "--spec-json",
                    str(file_spec_json),
                    "--verify-baseline",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=45,
            )
            self.assertEqual(ok_reg.returncode, 0, f"{ok_reg.stdout}\n{ok_reg.stderr}")
            self.assertTrue(json.loads(ok_reg.stdout)["preflight"]["ok"])

            kernel = ProofKernel(campaign / "store" / "verifier")
            with CampaignStore(campaign) as store:
                hunt_res = run_budgeted_hunt(
                    store,
                    kernel,
                    ["file-cli"],
                    oracle_id=OracleId.ASAN_FAULT,
                    budget_minutes=0.2,
                    max_rounds=2,
                )
            self.assertEqual(hunt_res["rounds"][0]["driverMode"], "libfuzzer", hunt_res)
            self.assertGreaterEqual(len(hunt_res["confirmedVerdicts"]), 1, hunt_res)

    def test_p2_loopback_protocol_peer_harness_and_container_peer_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "proto_client_repo"
            repo.mkdir()
            # Minimal offline HTTP client using Python stdlib (simulating update-agent claim/chunk flow)
            (repo / "client.py").write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, urllib.request, urllib.error\n"
                "from pathlib import Path\n"
                "endpoint, dl_dir = sys.argv[1], Path(sys.argv[2])\n"
                "claim = json.loads(urllib.request.urlopen(endpoint + '/claim', timeout=5).read().decode())\n"
                "dest = dl_dir / claim['name']\n"
                "try:\n"
                "    data = urllib.request.urlopen(claim['url'], timeout=5).read()\n"
                "    dest.write_bytes(data)\n"
                "    # Second chunk returns 500 -> leaves partial file and exits 150\n"
                "    urllib.request.urlopen(claim['url'], timeout=5).read()\n"
                "except urllib.error.HTTPError:\n"
                "    raise SystemExit(150)\n",
                encoding="utf-8",
            )
            kernel = ProofKernel(root / "verifier")
            benign_script = json.dumps(
                {
                    "protocol": "http",
                    "responses": [
                        {"path": "/claim", "status": 200, "body": json.dumps({"name": "normal.bin", "url": "{peerUrl}/chunk"})},
                        {"path": "/chunk", "status": 200, "body": "ok-{krineonNonce}"},
                    ],
                }
            ).encode("utf-8")
            escape_script = json.dumps(
                {
                    "protocol": "http",
                    "responses": [
                        {
                            "path": "/claim",
                            "status": 200,
                            "body": json.dumps({"name": "{krineonProtectedDir}/planted.cfg", "url": "{peerUrl}/chunk"}),
                        },
                        {"path": "/chunk", "status": 206, "body": "PARTIAL:{krineonNonce}"},
                        {"path": "/chunk", "status": 500, "body": "err"},
                    ],
                }
            ).encode("utf-8")

            spec = TargetSpec(
                spec_id="proto-updater",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="3" * 40,
                ingress=IngressSpec(kind="protocol", argv=("{peerUrl}", "{allowedDir}")),
                build_command=("sh", "-c", "cp {src}/client.py {out}/target && chmod +x {out}/target"),
                benign_baseline=benign_script,
            )
            kernel.registry.register(spec)
            receipt = kernel.verify(
                "proto-updater",
                OracleId.NATIVE_PATH_ESCAPE,
                escape_script,
                repetitions=2,
            )
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)
            obs_sha = receipt.telemetry_blobs["witnessRuns"][0]["boundaryObservationsSha256"]
            obs = json.loads(kernel.blobs.get(obs_sha).decode("utf-8"))
            self.assertEqual(len(obs["protocolPeer"]["requests"]), 3)
            self.assertEqual([r["status"] for r in obs["protocolPeer"]["requests"]], [200, 206, 500])

            # ContainerDriver Docker protocol mount verification
            mock_bin = root / "bin"
            mock_bin.write_bytes(b"\x7fELF")
            ctr_spec = TargetSpec(
                spec_id="ctr-proto",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="4" * 40,
                ingress=IngressSpec(kind="protocol", argv=("{peerUrl}", "{allowedDir}")),
                build_command=("true",),
                benign_baseline=benign_script,
                metadata={"containerImage": "local/runner@sha256:" + "f" * 64},
            )
            captured: list[list[str]] = []

            def fake_runner(argv: list[str], *, stdin_bytes: bytes | None, timeout: float):
                captured.append(list(argv))
                for idx, tok in enumerate(argv):
                    if tok == "-v" and ":/krineon-protected:rw" in argv[idx + 1]:
                        pdir = Path(argv[idx + 1].split(":", 1)[0])
                        (pdir / "planted.cfg").write_text("PARTIAL:cafebabe", encoding="utf-8")
                return 150, b"", b"", False

            driver = ContainerDriver(
                backend="docker",
                which_fn=lambda n: "/usr/bin/docker" if n == "docker" else None,
                runner_fn=fake_runner,
            )
            tel = driver.execute(
                ExecutionRequest(
                    target_spec=ctr_spec,
                    work_dir=root,
                    binary_path=mock_bin,
                    witness_bytes=escape_script,
                    nonce_hex="cafebabe",
                    observe_boundary=True,
                )
            )
            argv = captured[0]
            self.assertIn("--network=none", argv)
            self.assertTrue(any(":/krineon-peer:ro" in tok for tok in argv), argv)
            self.assertIn("/krineon-peer/run_with_peer.py", argv)
            self.assertIn("http://127.0.0.1:18080", argv)
            self.assertTrue(evaluate_oracle(OracleId.NATIVE_PATH_ESCAPE, tel).violated)

    def test_p2_runtime_moved_to_krineon_and_dead_code_intel_deleted(self) -> None:
        self.assertFalse((PROJECT / "scripts" / "code_intel_service.py").exists())
        self.assertTrue(callable(tool_installer_main))
        info = detect_client_runtime({"PATH": "/usr/bin"})
        self.assertEqual(info["client"], "generic")

    def test_p0_fixes_base64_baseline_non_default_config_sandbox_preflight_and_nsjail_peer(self) -> None:
        # 1. benignBaselineBase64 + nonDefaultConfig parsed faithfully (no ProofTier inflation!)
        v8_spec = TargetSpec.from_dict(
            {
                "specId": "v8-d8",
                "kind": "git-build",
                "sourceUri": "/tmp/v8",
                "revision": "a" * 40,
                "ingress": {"kind": "file", "argv": ["--allow-natives-syntax"], "nonDefaultConfig": True},
                "benignBaselineBase64": "Y29uc29sZS5sb2coMSk7Cg==",
            }
        )
        self.assertEqual(v8_spec.benign_baseline, b"console.log(1);\n")
        self.assertEqual(v8_spec.compute_proof_tier(), ProofTier.NON_DEFAULT_CONFIG)

        with self.assertRaises(KernelError):
            TargetSpec.from_dict(
                {
                    "specId": "conflict-base",
                    "kind": "git-build",
                    "sourceUri": "/tmp/x",
                    "revision": "b" * 40,
                    "ingress": {"kind": "stdin"},
                    "benignBaselineHex": b"abc".hex(),
                    "benignBaselineBase64": "ZGVm",
                }
            )
        with self.assertRaises(KernelError):
            IngressSpec.from_dict({"kind": "file", "defaultConfig": True, "nonDefaultConfig": True})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "client.py").write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, urllib.request\n"
                "from pathlib import Path\n"
                "ep, dl = sys.argv[1], Path(sys.argv[2])\n"
                "doc = json.loads(urllib.request.urlopen(ep + '/cfg', timeout=5).read().decode())\n"
                "(dl / doc['name']).write_text(doc['body'], encoding='utf-8')\n",
                encoding="utf-8",
            )
            kernel = ProofKernel(root / "verifier")

            # 2. KRINEON_SANDBOX=require is NOT bypassed by run_repair_bundle
            plain_spec = TargetSpec(
                spec_id="plain-git",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="c" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("true",),
                test_command=("true",),
                benign_baseline=b"ok",
            )
            kernel.registry.register(plain_spec)
            with mock.patch.dict(os.environ, {"KRINEON_SANDBOX": "require"}):
                with mock.patch("shutil.which", return_value=None):
                    with CampaignStore(root / "camp") as store:
                        rep = run_repair_bundle(
                            store,
                            kernel,
                            spec_id="plain-git",
                            oracle_id=OracleId.ASAN_FAULT,
                            witness_bytes=b"w",
                            patch_bytes=b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
                        )
            self.assertEqual(rep["status"], VerdictStatus.NOT_VERIFIED.value, rep)
            self.assertFalse(rep["patchVerified"])

            # GIT_BUILD with metadata.containerImage selects isolated ContainerDriver when sandbox required
            ctr_git_spec = TargetSpec(
                spec_id="ctr-git",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="d" * 40,
                ingress=IngressSpec(kind="stdin"),
                metadata={"containerImage": "local/img@sha256:" + "e" * 64},
            )
            selected = kernel._select_driver(ctr_git_spec, sandbox_required=True)
            self.assertIsInstance(selected, ContainerDriver)
            self.assertTrue(selected.is_isolated)

            # 3. verify_target_baseline enables boundary/protocol staging cleanly
            proto_spec = TargetSpec(
                spec_id="proto-preflight",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="f" * 40,
                ingress=IngressSpec(kind="protocol", argv=("{peerUrl}", "{allowedDir}")),
                build_command=("sh", "-c", "cp {src}/client.py {out}/target && chmod +x {out}/target"),
                benign_baseline=json.dumps(
                    {
                        "protocol": "http",
                        "responses": [
                            {"path": "/cfg", "status": 200, "body": json.dumps({"name": "ok.txt", "body": "{krineonNonce}"})}
                        ],
                    }
                ).encode("utf-8"),
            )
            kernel.registry.register(proto_spec)
            pre_ok = kernel.verify_target_baseline("proto-preflight", require_sandbox=False)
            self.assertTrue(pre_ok["ok"], pre_ok)

            # 4. ContainerDriver nsjail backend wires run_with_peer.py for protocol ingress
            mock_bin = root / "bin"
            mock_bin.write_bytes(b"\x7fELF")
            captured: list[list[str]] = []
            nsjail_drv = ContainerDriver(
                backend="nsjail",
                which_fn=lambda n: f"/usr/bin/{n}" if n in {"nsjail", "python3"} else None,
                runner_fn=lambda argv, **_kw: (captured.append(list(argv)), (0, b"", b"", False))[1],
            )
            nsjail_drv.execute(
                ExecutionRequest(
                    target_spec=proto_spec,
                    work_dir=root,
                    binary_path=mock_bin,
                    witness_bytes=proto_spec.benign_baseline,
                    nonce_hex="1234abcd",
                    observe_boundary=True,
                )
            )
            self.assertTrue(any("run_with_peer.py" in tok for tok in captured[0]), captured[0])
            self.assertIn("http://127.0.0.1:18080", captured[0])

        # 5. OpenCode agents/commands contain zero deleted legacy commands
        for rel in (
            ".opencode/agents/krineon-researcher.md",
            ".opencode/agents/krineon-verifier.md",
            ".opencode/commands/krineon-hunt.md",
            ".opencode/commands/krineon-quickstart.md",
        ):
            txt = (PROJECT / rel).read_text(encoding="utf-8")
            for retired in ("register-self", "submit-task", "worker-packet", "reality_runner.py", "primitive_verifier.py"):
                self.assertNotIn(retired, txt, f"{retired} found in {rel}")

    def test_campaign_feedback_fixes_sandbox_export_dedup_rust_siblings_prune_and_dag_edges(self) -> None:
        from krineon.discovery.code_intel import find_sibling_patterns
        from krineon.export import build_sarif, render_markdown

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            camp = root / "campaign"
            src = root / "rust_repo"
            (src / "update-agent" / "src").mkdir(parents=True)
            (src / "update-agent" / "src" / "util.rs").write_text(
                "use std::path::{Path, PathBuf};\n"
                "pub fn make_component_path(parent: &Path, unique_name: &str) -> PathBuf {\n"
                "    parent.join(unique_name)\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "update-agent" / "src" / "claim.rs").write_text(
                "pub fn check(d: &std::path::Path, n: &str) {\n"
                "    let _p = util::make_component_path(d, n);\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "update-agent" / "src" / "component.rs").write_text(
                "pub fn process_helper(d: &std::path::Path, n: &str) {\n"
                "    let _p = util::make_component_path(d, n);\n"
                "}\n"
                "pub fn download(d: &std::path::Path, n: &str) {\n"
                "    let _q = util::make_component_path(d, n);\n"
                "}\n",
                encoding="utf-8",
            )

            # 1. Diff-aware Rust sibling sweep finds both same-file & cross-file unpatched call sites
            patch_bytes = (
                b"diff --git a/update-agent/src/component.rs b/update-agent/src/component.rs\n"
                b"--- a/update-agent/src/component.rs\n"
                b"+++ b/update-agent/src/component.rs\n"
                b"@@ -4,3 +4,4 @@\n"
                b" pub fn download(d: &std::path::Path, n: &str) {\n"
                b"+    validate(n);\n"
                b"     let _q = util::make_component_path(d, n);\n"
                b" }\n"
            )
            siblings = find_sibling_patterns(src, patch_diff=patch_bytes)
            sib_locs = {(h["filePath"], h["line"], h["symbol"]) for h in siblings}
            self.assertIn(("update-agent/src/claim.rs", 2, "make_component_path"), sib_locs)
            self.assertIn(("update-agent/src/component.rs", 2, "make_component_path"), sib_locs)
            # Patched hunk line 5 and definition line in util.rs are NOT reported as siblings
            self.assertNotIn(("update-agent/src/component.rs", 5, "make_component_path"), sib_locs)
            self.assertNotIn(("update-agent/src/util.rs", 2, "make_component_path"), sib_locs)

            # 2. Export sandboxKind, deduplication, scoping, and DAG edges
            with CampaignStore(camp) as store:
                store.upsert_node("CHECKOUT-1", "isolated_checkout", fingerprint="chk1", payload={})
                store.upsert_node("SPEC-spec-a", "target_spec", fingerprint="speca", payload={"specId": "spec-a"})
                store.upsert_node("SPEC-spec-b", "target_spec", fingerprint="specb", payload={"specId": "spec-b"})

                witness_sha = "1" * 64
                unpatched_receipt = {
                    "schemaVersion": 1,
                    "status": "confirmed",
                    "reason": "differential verification passed",
                    "derivationSha256": "a" * 64,
                    "targetSpecId": "spec-a",
                    "targetSpecSha256": "2" * 64,
                    "oracleId": "native-path-escape",
                    "proofTier": "harness-only",
                    "trustBoundary": "local-unisolated",
                    "differentialMatrix": {"witnessRuns": [{"violated": True}]},
                    "telemetryBlobs": {
                        "witnessSha256": witness_sha,
                        "baseline": {"sandboxKind": "container-docker"},
                        "witnessRuns": [{"sandboxKind": "container-docker"}],
                    },
                }
                patched_receipt = {
                    **unpatched_receipt,
                    "derivationSha256": "b" * 64,
                    "differentialMatrix": {
                        "witnessRuns": [{"violated": True}, {"violated": True}],
                        "patch": {
                            "applied": True,
                            "pinnedTestsPassed": True,
                            "witnessViolatedAfterPatch": False,
                            "touchedFiles": ["update-agent/src/component.rs"],
                        },
                    },
                }
                other_receipt = {
                    **unpatched_receipt,
                    "derivationSha256": "c" * 64,
                    "targetSpecId": "spec-b",
                    "oracleId": "native-integrity-bypass",
                    "telemetryBlobs": {
                        "witnessSha256": "9" * 64,
                        "baseline": {"sandboxKind": "container-nsjail"},
                        "witnessRuns": [{"sandboxKind": "container-nsjail"}],
                    },
                }
                v1 = store.record_receipt(unpatched_receipt, file_path="update-agent/src/util.rs", start_line=2)
                v2 = store.record_receipt(patched_receipt, file_path="update-agent/src/component.rs", start_line=5)
                v3 = store.record_receipt(other_receipt, file_path="update-agent/src/claim.rs", start_line=2)

                store.record_lead(
                    title="Conditional escape lead",
                    summary="Harness confirmed escape",
                    severity="High",
                    confidence="conditional",
                    file_path="update-agent/src/component.rs",
                    spec_id="spec-a",
                    evidence_digests=[witness_sha],
                )
                store.suppress(
                    oracle_id="native-integrity-bypass",
                    file_path="update-agent/src/claim.rs",
                    justification="reviewed non-stock",
                    source_root=src,
                    start_line=1,
                    end_line=3,
                )

                # Default SARIF & Markdown deduplicate v1+v2 -> 2 results total, preserving v2 with sandboxKind
                sarif = build_sarif(store, source_root=src)
                results = sarif["runs"][0]["results"]
                self.assertEqual(len(results), 2)
                by_id = {r["properties"]["verdictId"]: r for r in results}
                self.assertIn(v2["id"], by_id)
                self.assertNotIn(v1["id"], by_id)
                self.assertEqual(by_id[v2["id"]]["properties"]["sandboxKind"], "container-docker")
                self.assertIn("sandbox:container-docker", by_id[v2["id"]]["properties"]["tags"])
                self.assertIn("sandbox=container-docker", by_id[v2["id"]]["message"]["text"])
                self.assertEqual(by_id[v2["id"]]["properties"]["supersededVerdictIds"], [v1["id"]])
                self.assertEqual(by_id[v3["id"]]["properties"]["sandboxKind"], "container-nsjail")

                # Markdown shows Sandbox column & Supersedes line
                md = render_markdown(store, source_root=src)
                self.assertIn("| Sandbox |", md)
                self.assertIn("- **Sandbox:** `container-docker`", md)
                self.assertIn(f"- **Supersedes:** `{v1['id']}`", md)

                # Scoped export (e.g. repair bundle) includes only requested verdict and omits leads
                scoped_sarif = build_sarif(store, verdict_ids={v2["id"]})
                self.assertEqual(len(scoped_sarif["runs"][0]["results"]), 1)
                self.assertEqual(scoped_sarif["runs"][0]["results"][0]["properties"]["verdictId"], v2["id"])
                scoped_md = render_markdown(store, verdict_ids={v2["id"]}, include_leads=False)
                self.assertIn(v2["id"], scoped_md)
                self.assertNotIn(v3["id"], scoped_md)
                self.assertNotIn("Conditional escape lead", scoped_md)

                # deduplicate=False retains all 3 confirmed verdicts
                raw_sarif = build_sarif(store, deduplicate=False)
                self.assertEqual(len(raw_sarif["runs"][0]["results"]), 3)

                # DAG edges table populated cleanly
                edges = store.list_edges()
                relations = {e["relation"] for e in edges}
                self.assertTrue(
                    {"verifies_target", "uses_witness", "targets", "related_run", "cites_artifact", "suppresses"}.issubset(
                        relations
                    ),
                    edges,
                )

            # 3. prune detects custom-named Cargo target caches via CACHEDIR.TAG / .rustc_info.json
            #    while protecting directories containing Cargo.toml
            custom_cache = camp / "workers" / "w1" / "build-target"
            (custom_cache / "debug" / "deps").mkdir(parents=True)
            (custom_cache / "CACHEDIR.TAG").write_text(
                "Signature: 8a477f597d28d172789f06886806bc55\n# cargo\n",
                encoding="utf-8",
            )
            (custom_cache / "debug" / "deps" / "blob.rlib").write_bytes(b"x" * 1024)

            rustc_cache = camp / "workers" / "w2" / "build"
            rustc_cache.mkdir(parents=True)
            (rustc_cache / ".rustc_info.json").write_text("{}", encoding="utf-8")

            harness_dir = camp / "workers" / "w1" / "harness"
            harness_dir.mkdir(parents=True)
            (harness_dir / "Cargo.toml").write_text("[package]\nname='h'\n", encoding="utf-8")
            (harness_dir / "CACHEDIR.TAG").write_text(
                "Signature: 8a477f597d28d172789f06886806bc55\n",
                encoding="utf-8",
            )

            pruned = prune_campaign(camp, apply=False)
            cand_paths = {c["path"] for c in pruned["candidates"]}
            self.assertIn("workers/w1/build-target", cand_paths)
            self.assertIn("workers/w2/build", cand_paths)
            self.assertNotIn("workers/w1/harness", cand_paths)


if __name__ == "__main__":
    unittest.main()
