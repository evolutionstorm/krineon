"""N-of-M verdicts: a bug that fires on every third run must be provable, without lowering the bar."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.export.markdown import export_markdown
from krineon.kernel import IngressSpec, KernelError, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore

# A run counter outside the sandbox stands in for a race: deterministic for the test, invisible to the Kernel.
APP = """#include <stdio.h>
#include <string.h>
volatile int out;
int main(void) {
    char in[64] = {0}, small[4];
    int runs = 0, every = 3;
    size_t n = fread(in, 1, 63, stdin);
    FILE *f = fopen(COUNTER, "r+");
    if (fscanf(f, "%d", &runs) != 1) return 2;
    rewind(f);
    fprintf(f, "%d ", ++runs);
    fclose(f);
    if (memcmp(in, "RACE", 4) == 0 && runs % every == 0) memcpy(small, in, n);
    out = small[n & 3];
    return 0;
}
"""


@unittest.skipUnless(shutil.which("clang"), "clang is required")
class IntermittentVerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.counter = self.root / "counter"
        self.counter.write_text("0", encoding="utf-8")
        (self.root / "src").mkdir()
        (self.root / "src" / "app.c").write_text(APP, encoding="utf-8")
        self.kernel = ProofKernel(self.root / "kernel")
        build = ("clang", "-g", "-fsanitize=address", f'-DCOUNTER="{self.counter}"', "{src}/app.c", "-o", "{out}/target")
        self.kernel.registry.register(
            TargetSpec(
                spec_id="t",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(self.root / "src"),
                revision="r1",
                ingress=IngressSpec(kind="stdin"),
                build_command=build,
                test_command=("true",),
                benign_baseline=b"ok",
            )
        )

    def verify(self, witness: bytes = b"RACE" + b"A" * 40, **kwargs: Any) -> dict[str, Any]:
        return self.kernel.verify("t", OracleId.ASAN_FAULT, witness, **kwargs).to_dict()

    def test_every_run_mode_still_refutes(self) -> None:
        self.counter.write_text("1", encoding="utf-8")  # baseline is run 2, the witness fires on run 3, not 4
        receipt = self.verify()
        self.assertEqual(receipt["status"], "refuted")
        self.assertIn("retry with min_violations", receipt["reason"])

    def test_n_of_m_confirms_and_reports_the_rate(self) -> None:
        receipt = self.verify(repetitions=12, min_violations=3)
        self.assertEqual(receipt["status"], "confirmed", receipt["reason"])
        self.assertIn("4 of 12 runs", receipt["reason"])
        self.assertTrue(receipt["differentialMatrix"]["reproduction"]["intermittent"])
        self.assertEqual(receipt["differentialMatrix"]["baseline"]["runs"], 12)
        with CampaignStore(self.root / "campaign") as store:
            store.record_receipt(receipt)
            self.assertIn("triggered in 4 of 12 runs", export_markdown(store))

    def test_too_few_hits_are_refuted(self) -> None:
        receipt = self.verify(repetitions=12, min_violations=5)
        self.assertEqual((receipt["status"], receipt["reason"][:34]), ("refuted", "witness triggered oracle in 4 of 1"))
        self.assertEqual(self.verify(b"calm", repetitions=6, min_violations=2)["status"], "refuted")

    def test_a_baseline_that_crashes_sometimes_blocks_the_verdict(self) -> None:
        spec = self.kernel.registry.get("t")
        noisy = TargetSpec.from_dict({**spec.to_dict(), "specId": "noisy", "benignBaselineHex": b"RACE____".hex()})
        self.kernel.registry.register(noisy)
        receipt = self.kernel.verify("noisy", OracleId.ASAN_FAULT, b"RACE" * 9, repetitions=6, min_violations=2).to_dict()
        self.assertEqual(receipt["status"], "refuted")
        self.assertIn("benign baseline already violated", receipt["reason"])

    def test_patch_check_outlasts_the_trigger_rate(self) -> None:
        def patch(new: str) -> bytes:
            old = "    if (memcmp(in, \"RACE\", 4) == 0 && runs % every == 0) memcpy(small, in, n);"
            lineno = APP.split("\n").index(old) + 1
            return f"--- a/app.c\n+++ b/app.c\n@@ -{lineno},1 +{lineno},1 @@\n-{old}\n+{new}\n".encode()

        fixed = self.verify(repetitions=6, min_violations=2, patch_diff=patch("    memset(small, 0, 4);"))
        self.assertEqual(fixed["status"], "confirmed", fixed["reason"])
        self.assertEqual(fixed["differentialMatrix"]["patch"]["witnessRunsAfterPatch"], 12)  # (2/3)^12 < 1%
        rarer = patch("    if (memcmp(in, \"RACE\", 4) == 0 && runs % 11 == 0) memcpy(small, in, n);")
        self.assertEqual(self.verify(repetitions=6, min_violations=2, patch_diff=rarer)["status"], "refuted")

    def test_limits(self) -> None:
        for kwargs in ({"repetitions": 21}, {"repetitions": 5, "min_violations": 1}, {"repetitions": 5, "min_violations": 6}):
            with self.subTest(kwargs), self.assertRaises(KernelError):
                self.verify(**kwargs)


if __name__ == "__main__":
    unittest.main()
