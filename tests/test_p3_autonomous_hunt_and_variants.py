from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from autonomous_hunt import run_autonomous_hunt
from crash_triage import extract_root_cause, first_fault, parse_frames
from fuzzer_orchestrator import (
    ENGINE_INSTRUMENTATION,
    ENGINES,
    add_to_corpus,
    corpus_dir,
    generate_dictionary_file,
    minimize_canonical_corpus,
    synthesize_barrier_seeds,
)
from runtime_feedback import llvm_cov_branch_barriers
from source_ast import extract_guard_at_line
from variant_hunter import hunt_variants, verify_patch_fix

HARNESS = PROJECT / "scripts" / "research_harness.py"
FUZZER = PROJECT / "scripts" / "fuzzer_orchestrator.py"
KRINEON_CLI = PROJECT / "scripts" / "krineon_sdk.py"


class P3AutonomousHuntAndVariantsTests(unittest.TestCase):
    def _init_authorized_campaign(self, root: Path, name: str = "p3-fixture") -> Path:
        campaign = root / "campaign"
        subprocess.run(
            [
                sys.executable,
                str(HARNESS),
                "init",
                str(campaign),
                "--target",
                name,
                "--repo",
                "https://example.invalid/p3",
                "--commit",
                "f" * 40,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        cpath = campaign / "campaign.json"
        cdata = json.loads(cpath.read_text(encoding="utf-8"))
        cdata["mode"] = "local-lab"
        cdata["authorization"]["confirmed"] = True
        cdata["authorization"]["allowedEnvironment"] = "local-owned-test-lab"
        cdata["authorization"]["basis"] = "owned P3 test fixture"
        cpath.write_text(json.dumps(cdata, indent=2) + "\n", encoding="utf-8")
        return campaign

    def test_source_ast_fallbacks_extract_real_c_and_python_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpp_file = root / "codec.cc"
            cpp_file.write_text(
                "#include <cstdint>\n"
                "int parse_len(uint32_t hdr_len, uint32_t tag) {\n"
                "    if (hdr_len > 16 && tag == 4242) {\n"
                "        return 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            c_guard = extract_guard_at_line(cpp_file, 3)
            self.assertIsNotNone(c_guard)
            assert c_guard is not None
            self.assertIn("hdr_len > 16", str(c_guard["expression"]))
            self.assertEqual(c_guard["enclosingFunction"], "parse_len")
            self.assertIn(c_guard["provider"], {"tree-sitter-language-pack", "clang-ast-json", "source-line-guard"})

            py_file = root / "router.py"
            py_file.write_text(
                "def authorize(role, owner_id, actor_id):\n"
                "    if role == 'admin' or actor_id == owner_id:\n"
                "        return True\n"
                "    return False\n",
                encoding="utf-8",
            )
            py_guard = extract_guard_at_line(py_file, 2)
            self.assertIsNotNone(py_guard)
            assert py_guard is not None
            self.assertIn("actor_id == owner_id", str(py_guard["expression"]))
            self.assertEqual(py_guard["enclosingFunction"], "authorize")

            # Verify runtime_feedback.llvm_cov_branch_barriers populates expression & provider
            export = {
                "data": [
                    {
                        "files": [
                            {
                                "filename": str(cpp_file),
                                "branches": [[3, 9, 3, 36, 0, 12]],
                            }
                        ]
                    }
                ]
            }
            barriers = llvm_cov_branch_barriers(export, root)
            self.assertEqual(len(barriers), 1)
            self.assertIn("hdr_len > 16", str(barriers[0]["expression"]))
            self.assertEqual(barriers[0]["enclosingFunction"], "parse_len")
            self.assertIsNotNone(barriers[0]["guardProvider"])

    def test_crash_triage_symbolizes_with_llvm_symbolizer_and_parses_kasan_rust_go_python(self) -> None:
        # 1. KASAN kernel slab-use-after-free oops
        kasan_log = (
            "[   12.345678] BUG: KASAN: slab-use-after-free in nf_tables_delrule+0x120/0x240\n"
            "[   12.345680] WRITE of size 8 at ffff888005412010 by task syz-executor/1234\n"
            "[   12.345690] Call Trace:\n"
            "[   12.345692]  <TASK>\n"
            "[   12.345695]  dump_stack_lvl+0x48/0x70\n"
            "[   12.345700]  kasan_report+0xb0/0xf0\n"
            "[   12.345705]  nf_tables_delrule+0x120/0x240\n"
            "[   12.345710]  nfnetlink_rcv_batch+0x810/0xa20\n"
        )
        k_fault = first_fault(kasan_log, None, None)
        k_frames = parse_frames(kasan_log, symbolize=False)
        k_rca = extract_root_cause(kasan_log, k_fault, k_frames)
        self.assertEqual(k_fault["class"], "kernel-slab-use-after-free")
        self.assertEqual(k_fault["family"], "lifetime")
        self.assertEqual(k_fault["access"], "write")
        self.assertEqual(k_rca["function"], "nf_tables_delrule")
        self.assertEqual(k_rca["bugPattern"], "uaf-lifetime")

        # 2. Rust panic + Go data race + Python traceback
        rust_log = "thread 'fuzz_worker' panicked at src/decoder.rs:88:17:\nindex out of bounds: the len is 4 but the index is 9\n"
        r_fault = first_fault(rust_log, None, 101)
        r_frames = parse_frames(rust_log, symbolize=False)
        self.assertEqual(r_fault["class"], "out-of-bounds")
        self.assertEqual(r_frames[0]["file"], "src/decoder.rs")
        self.assertEqual(r_frames[0]["line"], 88)

        go_log = "WARNING: DATA RACE\nWrite at 0x00c00001a080 by goroutine 7:\n  pkg/cache.go:54 +0x44\n"
        self.assertEqual(first_fault(go_log, None, 66)["class"], "data-race")
        self.assertEqual(parse_frames(go_log, symbolize=False)[0]["file"], "pkg/cache.go")

        py_log = 'Traceback (most recent call last):\n  File "app/api.py", line 33, in handle\nValueError: bad\n'
        self.assertEqual(first_fault(py_log, None, 1)["class"], "python-exception")
        self.assertEqual(parse_frames(py_log, symbolize=False)[0]["function"], "handle")

        # 3. Real llvm-symbolizer resolution on a compiled ELF binary
        if shutil.which("clang") and shutil.which("llvm-symbolizer") and shutil.which("nm"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                src = root / "sym_target.c"
                bin_path = root / "sym_target"
                src.write_text(
                    "int crash_here(int x) {\n    return x * 2;\n}\nint main(void) { return crash_here(3); }\n",
                    encoding="utf-8",
                )
                subprocess.run(["clang", "-g", "-O0", str(src), "-o", str(bin_path)], check=True)
                nm_out = subprocess.run(["nm", str(bin_path)], capture_output=True, text=True, check=True).stdout
                addr_match = re.search(r"^([0-9a-fA-F]+)\s+T\s+crash_here$", nm_out, re.MULTILINE)
                self.assertIsNotNone(addr_match)
                assert addr_match is not None
                offset_hex = addr_match.group(1).lstrip("0") or "0"
                raw_trace = f"    #0 0x555555555123 ({bin_path}+0x{offset_hex})\n"
                sym_frames = parse_frames(raw_trace, symbolize=True)
                self.assertEqual(sym_frames[0]["function"], "crash_here")
                self.assertIn("sym_target.c", str(sym_frames[0]["file"]))

    @unittest.skipUnless(
        shutil.which("clang++") and shutil.which("llvm-profdata") and shutil.which("llvm-cov") and shutil.which("z3"),
        "clang++, llvm-profdata, llvm-cov, and z3 are required",
    )
    def test_fuzzer_auto_dictionary_corpus_merge_smt_seeds_and_multi_engines(self) -> None:
        self.assertTrue({"aflpp", "libfuzzer", "fuzzilli", "cargo-fuzz", "go-fuzz", "atheris", "jazzer"}.issubset(set(ENGINES)))
        self.assertIn("aflpp-qemu", ENGINE_INSTRUMENTATION["aflpp"])
        self.assertIn("cargo-fuzz-libfuzzer", ENGINE_INSTRUMENTATION["cargo-fuzz"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = self._init_authorized_campaign(root, "fuzz-p3")
            src_dir = root / "src"
            src_dir.mkdir()
            fuzzer_src = src_dir / "target.cc"
            fuzzer_src.write_text(
                "#include <cstddef>\n#include <cstdint>\n#include <cstring>\n"
                "int check_tag(uint32_t tag, uint32_t len) {\n"
                "    if (tag == 4242 && len > 8) {\n"
                "        return 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n"
                'extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n'
                '    if (size >= 8 && std::memcmp(data, "KRIN", 4) == 0) {\n'
                "        uint32_t magic = 0x1337beef;\n"
                "        uint32_t tag = 0;\n"
                "        std::memcpy(&tag, data + 4, 4);\n"
                "        if (tag == magic) return 0;\n"
                "        check_tag(tag, static_cast<uint32_t>(size));\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            fuzzer_bin = root / "target_fuzz"
            subprocess.run(
                [
                    "clang++", "-O1", "-g",
                    "-fsanitize=fuzzer,address",
                    "-fprofile-instr-generate", "-fcoverage-mapping",
                    str(fuzzer_src), "-o", str(fuzzer_bin),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            ev = root / "ev.txt"
            ev.write_text("libfuzzer-clang\n", encoding="utf-8")
            subprocess.run(
                [
                    sys.executable, str(FUZZER), "register", str(campaign), "demo",
                    "--engine", "libfuzzer", "--target", str(fuzzer_bin), "--revision", "rev1",
                    "--preinstrumented-kind", "libfuzzer-clang", "--instrumentation-evidence", str(ev),
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            # 1. Auto dictionary extraction
            dict_rec = generate_dictionary_file(campaign, "demo", source_paths=[fuzzer_src], include_binary=True)
            dict_text = Path(dict_rec["dictionary"]["path"]).read_text(encoding="utf-8")
            self.assertIn('"KRIN"', dict_text)
            self.assertIn('\\xef\\xbe7\\x13', dict_text)

            # 2. Seed redundant inputs and run coverage-preserving corpus minimization (-merge=1)
            for idx, payload in enumerate((b"aaaa", b"bbbb", b"cccc", b"KRIN\x00\x00\x00\x00")):
                sp = root / f"s{idx}.bin"
                sp.write_bytes(payload)
                add_to_corpus(campaign, "demo", sp, max_input_bytes=4096, provenance={"kind": "test"})
            min_rec = minimize_canonical_corpus(campaign, "demo", timeout_seconds=30)
            self.assertEqual(min_rec["status"], "completed")
            self.assertLess(min_rec["afterInputs"], min_rec["beforeInputs"])

            # 3. Synthesize Z3 SMT seeds from llvm-cov branch barrier on check_tag(tag == 4242 && len > 8)
            cov_json = root / "cov.json"
            cov_json.write_text(
                json.dumps(
                    {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": str(fuzzer_src),
                                        "branches": [[5, 9, 5, 34, 0, 5]],
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            smt_rec = synthesize_barrier_seeds(
                campaign,
                "demo",
                coverage_export=cov_json,
                source_root=src_dir,
            )
            self.assertGreaterEqual(smt_rec["newCorpusInputs"], 1)
            solved_models = [r["solvedModel"] for r in smt_rec["results"] if r.get("solvedModel")]
            self.assertTrue(solved_models, smt_rec)
            self.assertEqual(solved_models[0]["tag"], 4242)
            self.assertGreater(solved_models[0]["len"], 8)

    @unittest.skipUnless(shutil.which("clang"), "clang is required for patch verification")
    def test_variant_hunter_and_patch_as_proof_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "decoder_a.c").write_text(
                "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
                "int decode_a(const uint8_t *in, uint32_t count) {\n"
                "    uint16_t sz = (uint16_t)(count * 8);\n"
                "    uint8_t *buf = (uint8_t *)malloc(sz);\n"
                "    if (!buf) return -1;\n"
                "    memcpy(buf, in, count);\n"
                "    int res = buf[0];\n"
                "    free(buf);\n"
                "    return res;\n"
                "}\n"
                "int main(int argc, char **argv) {\n"
                "    uint8_t data[16] = {1,2,3,4};\n"
                "    if (argc > 1 && strcmp(argv[1], \"repro\") == 0) {\n"
                "        return decode_a(data, 8192);\n"
                "    }\n"
                "    return decode_a(data, 4) == 1 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "decoder_b.c").write_text(
                "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
                "void *decode_b(const uint8_t *in, uint32_t items) {\n"
                "    uint16_t alloc_sz = (uint16_t)(items * 16);\n"
                "    void *dst = malloc(alloc_sz);\n"
                "    if (dst) memcpy(dst, in, items);\n"
                "    return dst;\n"
                "}\n",
                encoding="utf-8",
            )

            # 1. Variant hunting from decoder_a.c:6 discovers sibling in decoder_b.c!
            vrep = hunt_variants(
                repo,
                bug_pattern="integer-truncation",
                seed_file="decoder_a.c",
                seed_line=6,
                seed_code="uint8_t *buf = (uint8_t *)malloc(sz);",
            )
            locations = [v["location"] for v in vrep["variants"]]
            self.assertIn("decoder_b.c:6", locations, vrep)
            self.assertNotIn("decoder_a.c:6", locations)
            self.assertIn("cpg.call", vrep["joernVariantQuery"])

            # 2. Patch-as-proof verification on decoder_a.c
            patch_path = root / "fix.patch"
            patch_path.write_text(
                "--- a/decoder_a.c\n"
                "+++ b/decoder_a.c\n"
                "@@ -2,7 +2,8 @@\n"
                " #include <string.h>\n"
                " int decode_a(const uint8_t *in, uint32_t count) {\n"
                "-    uint16_t sz = (uint16_t)(count * 8);\n"
                "+    if (count > 16) return 0;\n"
                "+    size_t sz = (size_t)count * 8;\n"
                "     uint8_t *buf = (uint8_t *)malloc(sz);\n"
                "     if (!buf) return -1;\n"
                "     memcpy(buf, in, count);\n",
                encoding="utf-8",
            )
            ver = verify_patch_fix(
                repo,
                patch_file=patch_path,
                build_command=["clang", "-O0", "-g", "-fsanitize=address", "decoder_a.c", "-o", "{work}/dec"],
                repro_command=["{work}/dec", "repro"],
                test_command=["{work}/dec", "unit"],
            )
            self.assertTrue(ver["baselineReproduced"], ver)
            self.assertTrue(ver["patchedBuildPassed"], ver)
            self.assertTrue(ver["reproducerEliminated"], ver)
            self.assertTrue(ver["regressionTestsPassed"], ver)
            self.assertTrue(ver["rootCauseConfirmedByPatch"], ver)

    @unittest.skipUnless(
        shutil.which("clang++") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"),
        "clang++, llvm-profdata, and llvm-cov are required for closed-loop autonomous hunt",
    )
    def test_closed_loop_autonomous_hunt_discovers_real_crash_rca_and_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = self._init_authorized_campaign(root, "auto-hunt")
            src = root / "target_src"
            src.mkdir()
            (src / "frame_parser.h").write_text(
                "#pragma once\n#include <cstddef>\n#include <cstdint>\n"
                "int parse_frame(const uint8_t* data, size_t size);\n",
                encoding="utf-8",
            )
            (src / "frame_parser.cc").write_text(
                '#include "frame_parser.h"\n'
                "#include <cstring>\n"
                "int parse_frame(const uint8_t* data, size_t size) {\n"
                "    if (size < 6) return 0;\n"
                '    if (std::memcmp(data, "KRIN", 4) != 0) return 0;\n'
                "    uint8_t len = data[4];\n"
                "    char stack_buf[8];\n"
                "    if (len > 8 && size >= static_cast<size_t>(5 + len)) {\n"
                "        std::memcpy(stack_buf, data + 5, len);\n"
                "        return stack_buf[0];\n"
                "    }\n"
                "    return 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "aux_parser.cc").write_text(
                "#include <cstddef>\n#include <cstdint>\n#include <cstring>\n"
                "void copy_aux(char* out, const uint8_t* in, size_t n) {\n"
                "    std::memcpy(out, in, n);\n"
                "}\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(KRINEON_CLI),
                    "--campaign",
                    str(campaign),
                    "hunt",
                    "--source",
                    str(src),
                    "--source-file",
                    "frame_parser.cc",
                    "--function",
                    "parse_frame",
                    "--fuzz-seconds",
                    "6",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertEqual(report["targetsAnalyzed"], 1)
            self.assertTrue(report["targets"][0]["harnessRepair"]["compiled"], report)
            self.assertGreaterEqual(report["confirmedUniqueCrashes"], 1, report)
            crash_entry = report["targets"][0]["crashes"][0]
            self.assertIn("overflow", str(crash_entry["faultClass"]))
            self.assertEqual(crash_entry["rootCause"]["function"], "parse_frame")
            self.assertTrue((campaign / crash_entry["primitiveRecipeDraft"]).is_file())
            self.assertGreaterEqual(crash_entry["variantCount"], 1, crash_entry)
            variant_locs = [v["location"] for v in report["targets"][0]["variants"]]
            self.assertTrue(any("aux_parser.cc" in loc for loc in variant_locs), variant_locs)

    def test_variant_hunter_detects_orm_query_filter_shadowing_oracles_and_object_coercion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "webapp"
            repo.mkdir()
            # 1. Go/Beego __ delimiter shadowing + =~ fuzzy filter
            (repo / "list_handler.go").write_text(
                'package api\n'
                'import "strings"\n'
                'func ListItems(qs QuerySeter, q string) QuerySeter {\n'
                '    kv := strings.SplitN(q, "=~", 2)\n'
                '    field := kv[0]\n'
                '    base := strings.Split(field, "__")[0]\n'
                '    if !allowed[base] { return qs }\n'
                '    return qs.Filter(field, kv[1])\n'
                '}\n',
                encoding="utf-8",
            )
            # 2. Python/Django dynamic filter(**...) + comparison operator
            (repo / "views.py").write_text(
                'def search_records(request):\n'
                '    field = request.GET.get("filter")\n'
                '    val = request.GET.get("value")\n'
                '    return Record.objects.filter(**{f"{field}__gt": val})\n',
                encoding="utf-8",
            )
            # 3. TypeScript/Prisma unvalidated scalar-to-operator object coercion vs guarded version
            (repo / "reset.ts").write_text(
                'export async function verifyReset(req, prisma) {\n'
                '  const user = await prisma.user.findFirst({\n'
                '    where: {\n'
                '      resetToken: req.body.resetToken,\n'
                '    },\n'
                '  });\n'
                '  return user;\n'
                '}\n'
                'export async function safeReset(req, prisma) {\n'
                '  if (typeof req.body.resetToken !== "string") return null;\n'
                '  return prisma.user.findFirst({\n'
                '    where: {\n'
                '      resetToken: req.body.resetToken,\n'
                '    },\n'
                '  });\n'
                '}\n',
                encoding="utf-8",
            )

            rep = hunt_variants(repo, bug_pattern="orm-query-filter")
            kinds_by_file = {(v["file"], v["kind"]) for v in rep["variants"]}
            self.assertIn(("list_handler.go", "orm-relation-delimiter-shadowing"), kinds_by_file, rep)
            self.assertIn(("views.py", "orm-dynamic-filter-exposure"), kinds_by_file, rep)
            self.assertIn(("reset.ts", "orm-object-operator-coercion"), kinds_by_file, rep)
            # Verify guarded safeReset (line 13) did NOT trigger object-coercion false positive
            coercion_lines = [
                v["line"] for v in rep["variants"]
                if v["file"] == "reset.ts" and v["kind"] == "orm-object-operator-coercion"
            ]
            self.assertEqual(coercion_lines, [4], rep)
            self.assertIn("findFirst", rep["joernVariantQuery"])
            self.assertTrue((PROJECT / "queries" / "joern" / "orm_filter_exposure.sc").is_file())


if __name__ == "__main__":
    unittest.main()
