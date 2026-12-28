"""Regression tests for the budgeted hunt loop on realistic target shapes.

Every native case plants the same class of bug behind the same gate and changes one
property of the target, so a miss points at the hunt loop rather than at the bug.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import extract_seed_tokens, run_budgeted_hunt
from krineon.discovery.corpus import load_corpus
from krineon.discovery.fuzz_build import classify_crash
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore

CLANG = ("clang", "-O0", "-g", "-fsanitize=address", "{src}/app.c", "-o", "{out}/target")
OVERFLOW = "char s[8]; memcpy(s, b, n); out = s[n & 7];"


def c_target(*, bad_header: str = "return 0;", gate: str = "n > 40", sink: str = OVERFLOW) -> str:
    return (
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <assert.h>\n"
        "volatile int out;\n"
        "static int decode(const unsigned char *b, size_t n) {\n"
        f"    if (n > 6 && b[4] == 0x7e && b[5] == 0x21 && {gate}) {{ {sink} }}\n"
        "    return 0;\n}\n"
        "int main(void) {\n"
        "    static unsigned char b[8192];\n"
        "    size_t n = fread(b, 1, sizeof b, stdin);\n"
        f'    if (n < 4 || memcmp(b, "HDR1", 4) != 0) {{ {bad_header} }}\n'
        "    return decode(b, n);\n}\n"
    )


@unittest.skipUnless(
    shutil.which("clang") and sys.platform.startswith("linux"), "clang on Linux is required for hunt loop tests"
)
class HuntLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.kernel = ProofKernel(self.root / "kernel")

    def hunt(
        self,
        files: dict[str, str],
        *,
        build: tuple[str, ...] = CLANG,
        ingress: IngressSpec | None = None,
        oracle: OracleId = OracleId.ASAN_FAULT,
        minutes: float = 0.15,
        rounds: int = 1,
        engine: str = "libfuzzer",  # AFL++ would hide a problem in it (tests/test_hunt_engines.py)
        **kwargs: Any,
    ) -> dict[str, Any]:
        src = self.root / "src"
        for rel, text in files.items():
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            (src / rel).write_text(text, encoding="utf-8")
        self.kernel.registry.register(
            TargetSpec(
                spec_id="t",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="1" * 40,
                ingress=ingress or IngressSpec(kind="stdin"),
                build_command=build,
                benign_baseline=b"HDR1ok\n",
            )
        )
        with CampaignStore(self.root / "campaign") as store:
            return run_budgeted_hunt(
                store,
                self.kernel,
                ["t"],
                engine=engine,
                oracle_id=oracle,
                budget_minutes=minutes,
                max_rounds=rounds,
                require_sandbox=False,
                **kwargs,
            )

    def assertFound(self, report: dict[str, Any], *, strategy: str = "target-build") -> None:
        self.assertGreaterEqual(len(report["confirmedVerdicts"]), 1, report)
        self.assertEqual(report["rounds"][0]["driverMode"], "libfuzzer", report)
        self.assertEqual(report["rounds"][0]["buildStrategy"], strategy, report)
        self.assertFalse(report["degraded"], report)

    def test_target_that_exits_on_bad_input(self) -> None:
        self.assertFound(self.hunt({"app.c": c_target(bad_header="exit(1);")}))

    def test_target_that_asserts_on_bad_input(self) -> None:
        self.assertFound(self.hunt({"app.c": c_target(bad_header='assert(!"bad header");')}))

    def test_repository_with_a_second_main(self) -> None:
        self.assertFound(self.hunt({"app.c": c_target(), "tools/gen.c": "int main(void) { return 0; }\n"}))

    def test_bug_that_needs_more_than_256_bytes(self) -> None:
        self.assertFound(self.hunt({"app.c": c_target(gate="n > 400")}))

    def test_ubsan_fault_is_captured(self) -> None:
        sink = "int k; memcpy(&k, b + 6, 4); out = k + 1000000000;"
        report = self.hunt(
            {"app.c": c_target(gate="n > 10", sink=sink)},
            build=("clang", "-O0", "-g", "-fsanitize=undefined", "{src}/app.c", "-o", "{out}/target"),
            oracle=OracleId.UBSAN_FAULT,
        )
        self.assertFound(report)

    def test_make_build_that_runs_its_own_generator(self) -> None:
        makefile = (
            "CC = gcc\nCFLAGS = -g -fsanitize=address\n"
            "$(OUT)/target: app.o\n\t$(CC) $(CFLAGS) app.o -o $@\n"
            "app.o: app.c gate.h\n\t$(CC) $(CFLAGS) -c app.c -o app.o\n"
            "gate.h: gen.c\n\t$(CC) $(CFLAGS) gen.c -o gen && ./gen > gate.h\n"
        )
        app = '#include "gate.h"\n' + c_target(gate="n > LIMIT", bad_header="exit(2);")
        gen = '#include <stdio.h>\nint main(void) { puts("#define LIMIT 40"); return 0; }\n'
        self.assertFound(
            self.hunt(
                {"Makefile": makefile, "app.c": app, "gen.c": gen},
                build=("make", "-C", "{src}", "OUT={out}"),
            )
        )

    def test_cpp_target_reading_cin_and_throwing(self) -> None:
        app = (
            "#include <cstring>\n#include <iostream>\n#include <stdexcept>\n#include <string>\n"
            "volatile int out;\n"
            "int main() {\n    std::string s;\n    std::getline(std::cin, s);\n"
            '    if (s.rfind("HDR1", 0) != 0) throw std::runtime_error("bad header");\n'
            "    if (s.size() > 20 && s[4] == 0x7e) { char d[8]; std::memcpy(d, s.data(), s.size()); out = d[1]; }\n"
            "    return 0;\n}\n"
        )
        build = ("clang++", "-O0", "-g", "-fsanitize=address", "{src}/app.cpp", "-o", "{out}/target")
        self.assertFound(self.hunt({"app.cpp": app}, build=build))

    def test_file_ingress_target_that_leaks_descriptors_and_exits(self) -> None:
        app = c_target(bad_header="exit(1);").replace("int main(void) {", "int main(int argc, char **argv) {")
        app = app.replace("sizeof b, stdin)", 'sizeof b, fopen(argv[argc - 1], "rb"))')
        self.assertFound(self.hunt({"app.c": app}, ingress=IngressSpec(kind="file", argv=("--in",))))

    def test_existing_libfuzzer_harness_is_used_directly(self) -> None:
        harness = (
            "#include <stdint.h>\n#include <string.h>\nvolatile int out;\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *b, size_t n) {\n"
            f'    if (n > 40 && memcmp(b, "HDR1", 4) == 0) {{ {OVERFLOW} }}\n    return 0;\n}}\n'
        )
        report = self.hunt(
            {"app.c": harness},
            build=("clang", "-g", "-fsanitize=fuzzer,address", "{src}/app.c", "-o", "{out}/target"),
            ingress=IngressSpec(kind="file", custom_harness=True),
        )
        self.assertFound(report)
        self.assertEqual(report["confirmedVerdicts"][0]["proofTier"], "harness-only", report)

    def test_shallow_bug_does_not_hide_a_second_bug_and_duplicates_are_merged(self) -> None:
        app = c_target().replace(
            "    return decode(b, n);",
            "    if (n > 12 && b[4] == '!') { char *p = malloc(4); free(p); out = p[n & 3]; }\n    return decode(b, n);",
        )
        report = self.hunt({"app.c": app}, minutes=0.3)
        signatures = [v["crashSignature"] for v in report["confirmedVerdicts"]]
        self.assertEqual(len(signatures), len(set(signatures)), report)
        self.assertTrue(any("use-after-free" in s for s in signatures), report)
        self.assertTrue(any("overflow" in s for s in signatures), report)

    def test_corpus_survives_rounds_and_later_hunts(self) -> None:
        first = self.hunt({"app.c": c_target(gate="0")}, minutes=0.1, rounds=2)
        seeds = [r["seedCorpusFiles"] for r in first["rounds"]]
        self.assertEqual(seeds[0], 1, first)
        self.assertGreater(seeds[1], 1, first)
        with CampaignStore(self.root / "campaign") as store:
            self.assertGreater(len(load_corpus(store, "t")), 1)
            second = run_budgeted_hunt(store, self.kernel, ["t"], budget_minutes=0.05, max_rounds=1, engine="libfuzzer")
        self.assertGreaterEqual(second["rounds"][0]["seedCorpusFiles"], seeds[1], second)

    def test_hangs_do_not_end_the_round(self) -> None:
        app = c_target(bad_header="if (n > 1 && b[0] == 'Z') for (;;) {} return 0;")
        report = self.hunt({"app.c": app}, minutes=0.25)
        # Several distinct timeouts prove that fuzzing resumed after the first one.
        self.assertGreaterEqual(report["rounds"][0]["otherArtifacts"].get("timeout", 0), 2, report)

    def test_a_slow_input_becomes_a_lead(self) -> None:
        app = c_target(bad_header="if (b[0] == 'Z') spin(b); return 0;")
        app = app.replace("int main(", "static void spin(const unsigned char *b) {\n    for (;;) out += b[1];\n}\nint main(")
        report = self.hunt({"app.c": app}, minutes=0.2)
        self.assertEqual([lead["filePath"] for lead in report["leads"]], ["app.c"], report)
        self.assertIn("takes over 5 seconds in spin", report["leads"][0]["summary"])

    def test_a_memory_heavy_input_becomes_a_lead(self) -> None:
        hungry = "if (b[0] == 77 && n > 3) { char *volatile p = malloc((size_t) 3 << 30); if (p) { p[n] = 1; out = p[n]; free(p); } } return 0;"
        report = self.hunt({"app.c": c_target(bad_header=hungry)}, minutes=0.2)
        self.assertEqual([lead["filePath"] for lead in report["leads"]], ["app.c"], report)
        self.assertIn("takes 3072 MB of memory at once in main", report["leads"][0]["summary"])

    def test_a_target_that_is_always_slow_gives_no_lead(self) -> None:
        app = c_target().replace("static unsigned char b[8192];", "static unsigned char b[8192]; for (;;) {}")
        self.assertEqual(self.hunt({"app.c": app}, minutes=0.1)["leads"], [])

    def test_slow_inputs_that_only_aflpp_found(self) -> None:
        if not shutil.which("afl-fuzz"):
            self.skipTest("AFL++ is not installed")
        app = c_target(bad_header="if (n > 1 && b[0] == 'Z') for (;;) {} return 0;")
        report = self.hunt({"app.c": app}, minutes=0.3, engine="afl")
        self.assertTrue([lead for lead in report["leads"] if "takes over 5 seconds" in lead["summary"]], report)

    def test_uninstrumentable_build_falls_back_loudly(self) -> None:
        compiler = shutil.which("clang")
        script = f"{compiler} -g -fsanitize=address $0/app.c -o $1/target"
        build = ("sh", "-c", script, "{src}", "{out}")
        # A hard-coded compiler path bypasses the shims: the source build takes over and says why.
        report = self.hunt({"app.c": c_target()}, build=build)
        self.assertFound(report, strategy="source-glob")
        self.assertIn("no coverage instrumentation", " ".join(report["rounds"][0]["buildNotes"]))

    def test_mutation_fallback_reports_why_and_marks_the_run_degraded(self) -> None:
        compiler = shutil.which("clang")
        build = ("sh", "-c", f"{compiler} -g -fsanitize=address $0/app.c -o $1/target", "{src}", "{out}")
        report = self.hunt({"app.c": c_target(), "tools/gen.c": "int main(void) { return 0; }\n"}, build=build)
        self.assertTrue(report["degraded"], report)
        self.assertEqual(report["rounds"][0]["driverMode"], "targetspec-mutation", report)
        self.assertEqual(len(report["rounds"][0]["fallbackReasons"]), 2, report)
        self.assertIn("no coverage-guided fuzzer", report["warnings"][0])

    def test_unverifiable_crash_is_reported(self) -> None:
        # The instrumented build succeeds, the pinned one does not (gcc rejects the file).
        app = c_target() + "#ifndef __clang__\n#error pinned compiler rejects this file\n#endif\n"
        build = ("gcc", "-g", "-fsanitize=address", "{src}/app.c", "-o", "{out}/target")
        report = self.hunt({"app.c": app}, build=build)
        self.assertEqual(report["confirmedVerdicts"], [], report)
        self.assertTrue(report["degraded"], report)
        self.assertIn("could not be verified", report["warnings"][0])

    def test_broken_build_is_reported(self) -> None:
        report = self.hunt({"app.c": "int main(void) { return missing; }\n"})
        self.assertTrue(report["degraded"], report)
        self.assertIn("could not be built", report["rounds"][0]["error"], report)

    def test_cli_source_hunt_fuzzes_registered_targets_and_uses_leads(self) -> None:
        src = self.root / "repo"
        src.mkdir()
        (src / "app.c").write_text(c_target(bad_header="exit(1);"), encoding="utf-8")
        campaign = self.root / "cli-campaign"

        def krineon(*args: str) -> dict[str, Any]:
            proc = subprocess.run(
                [sys.executable, str(PROJECT / "scripts/krineon"), "--compact", "--campaign", str(campaign), *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=90,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return json.loads(proc.stdout)

        krineon("init", "--target", "t", "--confirm-local-lab")
        idle = krineon("hunt", "--source", str(src))
        self.assertFalse(idle["fuzzed"])
        self.assertIn("nothing was fuzzed", idle["warnings"][0])

        spec = {
            "specId": "cli",
            "kind": "git-build",
            "sourceUri": str(src),
            "revision": "1" * 40,
            "ingress": {"kind": "stdin"},
            "buildCommand": list(CLANG),
            "benignBaselineHex": b"HDR1ok\n".hex(),
        }
        (self.root / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
        krineon("register-target", "--spec-json", str(self.root / "spec.json"))
        report = krineon("hunt", "--source", str(src), "--budget-minutes", "0.15", "--max-rounds", "1", "--workers", "2")
        self.assertFound(report)
        self.assertEqual(report["leadFilesUsed"], {"cli": ["app.c"]})
        self.assertGreaterEqual(report["prepass"]["leadsWritten"], 1)


class HuntLoopUnitTests(unittest.TestCase):
    def test_lead_files_are_harvested_before_the_token_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "aaa.c").write_text("".join(f'const char *a{i} = "noise{i:03d}";\n' for i in range(60)))
            (root / "zzz.c").write_text('const char *m = "MAGIC";\n')
            self.assertNotIn(b"MAGIC", extract_seed_tokens(root))
            self.assertEqual(extract_seed_tokens(root, priority_files=["zzz.c"])[0], b"MAGIC")

    def test_crash_signatures(self) -> None:
        asan = (
            "==7==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f00 at pc 0x1\n"
            "WRITE of size 9 at 0x7f00 thread T0\n"
            "    #0 0x1a in __asan_memcpy (/t+0x1)\n    #1 0x2b in decode app.c:7\n    #2 0x3c in main app.c:13\n"
            "    #3 0x4d in kr_one_input(unsigned char const*, unsigned long) d.cc:1\n\n"
            "    #0 0x9 in unrelated\n"
        )
        self.assertEqual(classify_crash(asan).key, "stack-buffer-overflow|decode|main")
        ubsan = "app.c:7:9: runtime error: signed integer overflow: {} + 1 cannot be represented in type 'int'"
        first, second = classify_crash(ubsan.format(2147483647)), classify_crash(ubsan.format(2147483640))
        self.assertEqual((first.kind, first), ("ubsan-fault", second))
        self.assertEqual(classify_crash("ERROR: libFuzzer: fuzz target exited").kind, "other")


if __name__ == "__main__":
    unittest.main()
