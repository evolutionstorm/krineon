"""Phase 4 neutral unit tests for budgeted compiler-native hunt and blind multi-file benchmark."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.benchmarks import run_blind_benchmark
from krineon.discovery import run_budgeted_hunt
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore


class Phase4BlindBenchmarkAndBudgetedHuntTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang"), "clang is required for compiler-native hunt test")
    def test_budgeted_hunt_persists_corpus_in_cas_rotates_on_plateau_and_verifies_via_kernel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            safe_repo = base / "safe_repo"
            safe_repo.mkdir()
            (safe_repo / "safe.c").write_text(
                "#include <stdio.h>\n"
                "int main(void) {\n"
                "    char buf[32];\n"
                "    (void)fread(buf, 1, sizeof(buf), stdin);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            buggy_repo = base / "buggy_repo"
            buggy_repo.mkdir()
            (buggy_repo / "codec.c").write_text(
                "#include <stdint.h>\n"
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                "int main(void) {\n"
                "    uint8_t buf[128];\n"
                "    size_t n = fread(buf, 1, sizeof(buf), stdin);\n"
                "    if (n >= 5 && memcmp(buf, \"TAG!\", 4) == 0) {\n"
                "        uint8_t sz = buf[4];\n"
                "        uint8_t dst[4];\n"
                "        if (sz > 4 && n >= (size_t)(5 + sz)) {\n"
                "            memcpy(dst, buf + 5, sz);\n"
                "            return dst[0];\n"
                "        }\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            kernel = ProofKernel(base / "verifier-state")
            kernel.registry.register(
                TargetSpec(
                    spec_id="safe-target",
                    kind=TargetKind.GIT_BUILD,
                    source_uri=str(safe_repo),
                    revision="a" * 40,
                    ingress=IngressSpec(kind="stdin"),
                    build_command=("clang", "-O0", "-g", "-fsanitize=address", "{src}/safe.c", "-o", "{out}/target"),
                    benign_baseline=b"hello\n",
                )
            )
            kernel.registry.register(
                TargetSpec(
                    spec_id="buggy-target",
                    kind=TargetKind.GIT_BUILD,
                    source_uri=str(buggy_repo),
                    revision="b" * 40,
                    ingress=IngressSpec(kind="stdin"),
                    build_command=("clang", "-O0", "-g", "-fsanitize=address", "{src}/codec.c", "-o", "{out}/target"),
                    benign_baseline=b"hello\n",
                )
            )

            with CampaignStore(base / "campaign") as store:
                report = run_budgeted_hunt(
                    store,
                    kernel,
                    ["safe-target", "buggy-target"],
                    oracle_id=OracleId.ASAN_FAULT,
                    budget_minutes=0.15,
                    max_rounds=2,
                    require_sandbox=False,
                )
                self.assertEqual(report["roundsCompleted"], 2, report)
                self.assertGreaterEqual(report["corpusBlobsStored"], 1, report)
                self.assertGreaterEqual(len(report["confirmedVerdicts"]), 1, report)
                self.assertTrue(
                    all(v["specId"] == "buggy-target" for v in report["confirmedVerdicts"]),
                    report,
                )
                self.assertTrue(
                    all(v["proofTier"] == "stock-ingress" for v in report["confirmedVerdicts"]),
                    report,
                )
                # Corpus & receipt blobs live under single CAS root
                cas_blobs = list((base / "campaign" / "store" / "blobs" / "sha256").rglob("*"))
                self.assertTrue(any(p.is_file() for p in cas_blobs))

    @unittest.skipUnless(shutil.which("clang"), "clang is required for blind multi-file benchmark")
    def test_blind_multifile_benchmark_confirms_all_three_domains_with_zero_false_promotions(self) -> None:
        scorecard = run_blind_benchmark(budget_seconds=6.0)
        summary = scorecard["summary"]
        self.assertEqual(summary["casesTotal"], 3, scorecard)
        self.assertEqual(summary["casesFailed"], 0, scorecard)
        self.assertEqual(summary["casesPassed"], 3, scorecard)
        self.assertEqual(summary["confirmedStockIngress"], 3, scorecard)
        self.assertEqual(summary["falsePromotions"], 0, scorecard)
        self.assertEqual(summary["falsePromotionRate"], 0.0, scorecard)


if __name__ == "__main__":
    unittest.main()
