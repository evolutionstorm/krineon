from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from binary_layout_analysis import analyze, audit_mitigations
from benchmark_runner import DEFAULT_SUITE_DIR, run_benchmark_suite

BINARY_LAYOUT = PROJECT / "scripts" / "binary_layout_analysis.py"
BENCHMARK_RUNNER = PROJECT / "scripts" / "benchmark_runner.py"


class P4BinaryHardeningAndBenchmarksTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang") and shutil.which("readelf"), "clang and readelf required")
    def test_elf_hardening_audit_distinguishes_weak_hardened_stripped_and_asan_builds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "svc.c"
            src.write_text(
                "#include <stdio.h>\n#include <string.h>\n"
                "int main(int argc, char **argv) {\n"
                "    char buf[64];\n"
                "    const char *in = argc > 1 ? argv[1] : \"ok\";\n"
                "    snprintf(buf, sizeof(buf), \"%s\", in);\n"
                "    puts(buf);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            weak = root / "weak"
            hardened = root / "hardened"
            asan_bin = root / "asan_bin"

            subprocess.run(
                [
                    "clang", "-O0", "-fno-stack-protector", "-no-pie",
                    "-Wl,-z,norelro", "-Wl,-z,execstack", str(src), "-o", str(weak),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [
                    "clang", "-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong",
                    "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
                    str(src), "-o", str(hardened),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                ["clang", "-O1", "-g", "-fsanitize=address,undefined", str(src), "-o", str(asan_bin)],
                check=True,
                capture_output=True,
                text=True,
            )

            weak_res = audit_mitigations(weak)
            hard_res = audit_mitigations(hardened)
            asan_res = audit_mitigations(asan_bin)

            self.assertFalse(weak_res["mitigations"]["nx"])
            self.assertFalse(weak_res["mitigations"]["pie"])
            self.assertEqual(weak_res["mitigations"]["relro"], "none")
            self.assertFalse(weak_res["mitigations"]["stackCanary"])
            self.assertIn("-Wl,-z,noexecstack", weak_res["hardeningAudit"]["recommendedCompilerFlags"])

            self.assertTrue(hard_res["mitigations"]["nx"])
            self.assertTrue(hard_res["mitigations"]["pie"])
            self.assertEqual(hard_res["mitigations"]["relro"], "full")
            self.assertTrue(hard_res["mitigations"]["stackCanary"])
            self.assertTrue(hard_res["mitigations"]["fortifySource"])
            self.assertGreater(
                hard_res["hardeningAudit"]["hardeningScore"],
                weak_res["hardeningAudit"]["hardeningScore"] + 60,
            )
            self.assertIn("libc.so.6", hard_res["mitigations"]["sharedLibraries"])

            self.assertIn("asan", asan_res["mitigations"]["sanitizers"])
            self.assertIn("ubsan", asan_res["mitigations"]["sanitizers"])
            self.assertTrue(asan_res["mitigations"]["debugInfoPresent"])

            # Verify direct CLI binary_layout_analysis --mitigations-only and full analyze()
            cli_out = root / "mitigations.json"
            subprocess.run(
                [sys.executable, str(BINARY_LAYOUT), str(hardened), str(cli_out), "--mitigations-only"],
                capture_output=True,
                text=True,
                check=True,
            )
            cli_data = json.loads(cli_out.read_text(encoding="utf-8"))
            self.assertEqual(cli_data["mitigations"]["relro"], "full")

            full_layout = analyze(hardened)
            self.assertIn("mitigations", full_layout)
            self.assertIn("hardeningAudit", full_layout)

            if shutil.which("strip"):
                stripped = root / "stripped"
                shutil.copy2(hardened, stripped)
                subprocess.run(["strip", "--strip-all", str(stripped)], check=True)
                s_res = audit_mitigations(stripped)
                self.assertTrue(s_res["mitigations"]["stripped"])
                self.assertTrue(s_res["mitigations"]["pie"])
                self.assertEqual(s_res["mitigations"]["relro"], "full")

    @unittest.skipUnless(
        shutil.which("clang") and shutil.which("clang++") and shutil.which("z3") and shutil.which("cppcheck"),
        "clang, clang++, z3, and cppcheck are required for full 5-case benchmark suite",
    )
    def test_builtin_five_case_rediscovery_benchmark_suite_achieves_full_pass_scorecard(self) -> None:
        self.assertTrue(DEFAULT_SUITE_DIR.is_dir())
        with tempfile.TemporaryDirectory() as tmp:
            scorecard_path = Path(tmp) / "scorecard.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(BENCHMARK_RUNNER),
                    "--output",
                    str(scorecard_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertTrue(scorecard_path.is_file())
            scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
            summary = scorecard["summary"]
            self.assertEqual(summary["casesTotal"], 5, scorecard)
            self.assertEqual(summary["casesFailed"], 0, scorecard)
            self.assertEqual(summary["casesPassed"], 5, scorecard)
            self.assertEqual(summary["passRate"], 1.0)
            self.assertEqual(summary["harnessCompileRate"], 1.0)
            self.assertEqual(summary["smtSolveRate"], 1.0)
            self.assertEqual(summary["variantRecall"], 1.0)
            self.assertEqual(summary["patchVerificationRate"], 1.0)
            self.assertEqual(summary["hardeningAuditAccuracy"], 1.0)


if __name__ == "__main__":
    unittest.main()
