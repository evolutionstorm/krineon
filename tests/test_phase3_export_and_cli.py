"""Phase 3 neutral unit tests for SARIF 2.1.0 export, Markdown export, and unified CLI."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.cli import main as cli_main
from krineon.export import SARIF_SCHEMA_URI, SARIF_VERSION, export_markdown, export_sarif
from krineon.kernel import IngressSpec, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = cli_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class Phase3ExportAndCliTests(unittest.TestCase):
    def test_sarif_210_and_markdown_export_with_suppression_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src_root = base / "repo"
            src_root.mkdir()
            src_file = src_root / "codec.c"
            src_file.write_text(
                "int decode(int n) {\n"
                "    return n + 10;\n"
                "}\n",
                encoding="utf-8",
            )

            sample_receipt = {
                "schemaVersion": 1,
                "status": "confirmed",
                "reason": "differential verification passed",
                "derivationSha256": "a" * 64,
                "targetSpecId": "codec-cli",
                "targetSpecSha256": "b" * 64,
                "oracleId": "asan-fault",
                "proofTier": "stock-ingress",
                "trustBoundary": "isolated-verifier",
                "differentialMatrix": {
                    "patch": {
                        "applied": True,
                        "touchedFiles": ["codec.c"],
                        "witnessViolatedAfterPatch": False,
                        "pinnedTestsPassed": True,
                    }
                },
            }

            with CampaignStore(base / "campaign") as store:
                store.record_receipt(sample_receipt, file_path="codec.c", start_line=1)

                # 1. Export unsuppressed SARIF 2.1.0 + Markdown
                sarif_path = base / "out" / "report.sarif"
                sarif = export_sarif(store, output_path=sarif_path, source_root=src_root)
                self.assertTrue(sarif_path.is_file())
                self.assertEqual(sarif["$schema"], SARIF_SCHEMA_URI)
                self.assertEqual(sarif["version"], SARIF_VERSION)
                self.assertEqual(len(sarif["runs"]), 1)
                run = sarif["runs"][0]
                self.assertEqual(run["tool"]["driver"]["name"], "Krineon")
                self.assertEqual(len(run["results"]), 1)
                res = run["results"][0]
                self.assertEqual(res["ruleId"], "krineon/asan-fault")
                self.assertEqual(res["properties"]["proofTier"], "stock-ingress")
                self.assertTrue(res["properties"]["patchVerified"])
                self.assertNotIn("suppressions", res)

                md = export_markdown(store, output_path=base / "out" / "report.md", source_root=src_root)
                self.assertIn("# Krineon Verification Report", md)
                self.assertIn("`codec-cli`", md)
                self.assertIn("`stock-ingress`", md)

                # 2. Record suppression matching current snippet -> SARIF includes suppressions[]
                store.suppress(
                    oracle_id="asan-fault",
                    file_path="codec.c",
                    justification="accepted risk in local test fixture",
                    source_root=src_root,
                    start_line=1,
                    end_line=3,
                )
                sarif_sup = export_sarif(store, source_root=src_root)
                sup_res = sarif_sup["runs"][0]["results"][0]
                self.assertIn("suppressions", sup_res)
                self.assertEqual(sup_res["suppressions"][0]["status"], "accepted")
                self.assertIn("accepted risk", sup_res["suppressions"][0]["justification"])

                # 3. Edit source snippet -> suppression automatically invalidates & disappears from SARIF
                src_file.write_text(
                    "int decode(int n) {\n"
                    "    return n * 42;\n"
                    "}\n",
                    encoding="utf-8",
                )
                sarif_reopened = export_sarif(store, source_root=src_root)
                self.assertNotIn("suppressions", sarif_reopened["runs"][0]["results"][0])

    @unittest.skipUnless(shutil.which("clang"), "clang is required for end-to-end CLI verify test")
    def test_six_core_cli_verbs_and_thin_shim_compact_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = base / "campaign"
            src = base / "demo_repo"
            src.mkdir()
            (src / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")
            (src / "app.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int main(void) {\n"
                "    char buf[64] = {0};\n"
                "    size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);\n"
                "    buf[n] = '\\0';\n"
                "    if (strncmp(buf, \"CHECK\", 5) == 0) {\n"
                "        char *p = (char *)malloc(16);\n"
                "        free(p);\n"
                "        p[0] = 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            # 1. init via scripts/krineon thin shim with --compact
            shim_proc = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "init",
                    "--target",
                    "demo-app",
                    "--source",
                    str(src),
                    "--confirm-local-lab",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(shim_proc.returncode, 0, shim_proc.stderr)
            self.assertEqual(len(shim_proc.stdout.strip().splitlines()), 1)
            init_doc = json.loads(shim_proc.stdout)
            self.assertLessEqual(len(init_doc["tables"]), 6)

            # 2. prepass
            rc, out, err = _run_cli(["--compact", "--campaign", str(campaign), "prepass", "--source", str(src)])
            self.assertEqual(rc, 0, err)
            pre = json.loads(out)
            self.assertEqual(pre["manifestsFound"], 1)
            self.assertEqual(pre["leadsWritten"], 1)

            # 3. register-target + verify
            state_dir = campaign / "store" / "verifier"
            kernel = ProofKernel(state_dir)
            kernel.registry.register(
                TargetSpec(
                    spec_id="demo-app",
                    kind=TargetKind.GIT_BUILD,
                    source_uri=str(src),
                    revision="1" * 40,
                    ingress=IngressSpec(kind="stdin"),
                    build_command=("clang", "-O0", "-g", "-fsanitize=address", "{src}/app.c", "-o", "{out}/target"),
                    benign_baseline=b"OK\n",
                )
            )
            witness = base / "witness.bin"
            witness.write_bytes(b"CHECK\n")
            rc, out, err = _run_cli(
                [
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "verify",
                    "--spec-id",
                    "demo-app",
                    "--oracle",
                    "asan-fault",
                    "--witness",
                    str(witness),
                    "--file-path",
                    "app.c",
                    "--start-line",
                    "8",
                    "--repetitions",
                    "2",
                ]
            )
            self.assertEqual(rc, 0, err)
            ver = json.loads(out)
            self.assertEqual(ver["status"], "confirmed")

            # 4. suppress + export SARIF & Markdown
            rc, out, err = _run_cli(
                [
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "suppress",
                    "--oracle",
                    "asan-fault",
                    "--file-path",
                    "app.c",
                    "--source",
                    str(src),
                    "--justification",
                    "tracked in local fixture",
                ]
            )
            self.assertEqual(rc, 0, err)

            sarif_out = base / "demo.sarif"
            rc, out, err = _run_cli(
                [
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "export",
                    "--format",
                    "sarif",
                    "--source",
                    str(src),
                    "--output",
                    str(sarif_out),
                ]
            )
            self.assertEqual(rc, 0, err)
            exported = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(exported["version"], "2.1.0")
            self.assertEqual(len(exported["runs"][0]["results"][0]["suppressions"]), 1)

            # 5. retired freeze fails closed
            rc, _, _ = _run_cli(["--campaign", str(campaign), "freeze", "app.c"])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
