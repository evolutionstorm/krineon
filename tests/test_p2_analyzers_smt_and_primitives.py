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
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from cpg_query_service import build_index, graph_query, integer_narrowing_flows
from cpg_to_smt import build_query, extract_witness_from_c_source, run_z3
from language_analysis_adapter import (
    infer_lead_candidates,
    normalize_output,
    parse_phasar_facts,
    parse_svf_facts,
    pysa_lead_candidates,
    static_lead_candidates,
)
from reality_evidence import evaluate_assertion, parse_asan_observation, validate_attestation
from static_analysis_pipeline import (
    JOERN_QUERIES_DIR,
    parse_cppcheck_xml_leads,
    parse_joern_query_leads,
    parse_sarif_leads,
)

HARNESS = PROJECT / "scripts" / "research_harness.py"
DYNAMIC = PROJECT / "scripts" / "dynamic_harness.py"
PIPELINE = PROJECT / "scripts" / "static_analysis_pipeline.py"
REALITY = PROJECT / "scripts" / "reality_runner.py"
PRIMITIVE = PROJECT / "scripts" / "primitive_verifier.py"
CPG_TO_SMT = PROJECT / "scripts" / "cpg_to_smt.py"


UNMODIFIED_UAF_CPP = """\
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct PacketSlot {
    uint64_t magic;
    uint64_t tag;
    char payload[48];
};

static uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    return 0;
}

__attribute__((noinline)) PacketSlot* alloc_slot() {
    return new PacketSlot{0x1122334455667788ULL, 1, {0}};
}

__attribute__((noinline)) void release_slot(PacketSlot* s) {
    delete s;
}

__attribute__((noinline)) void write_slot(PacketSlot* s, const uint8_t* data) {
    uint64_t val = 0;
    std::memcpy(&val, data, sizeof(val));
    s->magic = val;
}

int main(int argc, char** argv) {
    char mode[32] = {0};
    char hex[128] = {0};
    if (argc >= 3) {
        std::snprintf(mode, sizeof(mode), "%s", argv[1]);
        std::snprintf(hex, sizeof(hex), "%s", argv[2]);
    } else if (std::scanf("%31s %127s", mode, hex) != 2) {
        return 0;
    }
    uint8_t decoded[8] = {0};
    if (std::strlen(hex) >= 16) {
        for (int i = 0; i < 8; ++i) {
            decoded[i] = static_cast<uint8_t>((hex_nibble(hex[2 * i]) << 4) | hex_nibble(hex[2 * i + 1]));
        }
    }
    PacketSlot* slot = alloc_slot();
    if (std::strcmp(mode, "baseline") == 0) {
        release_slot(slot);
        return 0;
    }
    if (std::strcmp(mode, "negative") == 0) {
        write_slot(slot, decoded);
        release_slot(slot);
        return 0;
    }
    if (std::strcmp(mode, "positive") == 0) {
        release_slot(slot);
        write_slot(slot, decoded);
        return 0;
    }
    release_slot(slot);
    return 0;
}
"""


UNMODIFIED_OOB_READ_CPP = """\
#include <cstdint>
#include <cstdio>
#include <cstring>

struct FrameWindow {
    char public_msg[8];
    char secret_canary[16];
};

static uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    return 0;
}

__attribute__((noinline)) void leak_window(const char* base, const char* canary_ptr, size_t requested_len) {
    (void)canary_ptr;
    std::fwrite(base, 1, requested_len, stdout);
    std::fflush(stdout);
}

int main() {
    char mode[32] = {0};
    char hex[128] = {0};
    if (std::scanf("%31s %127s", mode, hex) != 2) return 0;
    FrameWindow win{};
    std::memcpy(win.public_msg, "HELLO!!", 7);
    size_t canary_bytes = std::strlen(hex) / 2;
    if (canary_bytes > sizeof(win.secret_canary)) {
        canary_bytes = sizeof(win.secret_canary);
    }
    for (size_t i = 0; i < canary_bytes; ++i) {
        win.secret_canary[i] = static_cast<char>((hex_nibble(hex[2 * i]) << 4) | hex_nibble(hex[2 * i + 1]));
    }
    size_t requested_len = 8;
    if (std::strcmp(mode, "positive") == 0) {
        requested_len = 8 + canary_bytes;  // Over-reads adjacent secret_canary without crashing
    }
    leak_window(&win.public_msg[0], &win.secret_canary[0], requested_len);
    return 0;
}
"""


class P2AnalyzersSmtAndPrimitivesTests(unittest.TestCase):
    def test_joern_query_pack_exists_and_pipeline_executes_queries(self) -> None:
        expected_scripts = {
            "integer_truncation_to_alloc.sc",
            "uaf_and_double_free.sc",
            "missing_guard_to_sink.sc",
            "interprocedural_taint_sinks.sc",
        }
        present = {p.name for p in JOERN_QUERIES_DIR.glob("*.sc")}
        self.assertTrue(expected_scripts.issubset(present), f"missing Joern scripts: {expected_scripts - present}")
        for script_name in expected_scripts:
            content = (JOERN_QUERIES_DIR / script_name).read_text(encoding="utf-8")
            self.assertIn("@main def exec(cpgFile: String, outFile: String)", content)
            self.assertIn("importCpg(cpgFile)", content)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = root / "campaign"
            source = campaign / "source"
            source.mkdir(parents=True)
            (source / "parser.c").write_text(
                "#include <stdlib.h>\n#include <stdint.h>\n"
                "void* alloc_items(uint32_t n) { uint16_t sz = (uint16_t)(n * 8); return malloc(sz); }\n",
                encoding="utf-8",
            )
            (campaign / "campaign.json").write_text(
                json.dumps({"schemaVersion": 1, "commit": "c" * 40}) + "\n", encoding="utf-8"
            )
            bins = root / "bin"
            bins.mkdir()
            joern_parse = bins / "joern-parse"
            joern_parse.write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib, sys\n"
                "if '--list-languages' in sys.argv or '--help' in sys.argv:\n"
                "    print('c'); raise SystemExit(0)\n"
                "pathlib.Path(sys.argv[sys.argv.index('--output') + 1]).write_bytes(b'CPG1')\n",
                encoding="utf-8",
            )
            joern_parse.chmod(0o700)

            joern_cli = bins / "joern"
            joern_cli.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "params = dict(arg.split('=', 1) for i, arg in enumerate(sys.argv) if i > 0 and sys.argv[i-1] == '--param')\n"
                "script = sys.argv[sys.argv.index('--script') + 1]\n"
                "out = pathlib.Path(params['outFile'])\n"
                "if 'integer_truncation_to_alloc' in script:\n"
                "    out.write_text(json.dumps([{\n"
                "        'tool': 'joern',\n"
                "        'query': 'integer_truncation_to_alloc',\n"
                "        'kind': 'integer-truncation-to-alloc',\n"
                "        'title': 'Narrowing uint16_t cast reaches malloc',\n"
                "        'location': 'parser.c:3',\n"
                "        'approachFamily': 'representation-parser',\n"
                "        'priorityScore': 89,\n"
                "    }]))\n"
                "else:\n"
                "    out.write_text('[]')\n",
                encoding="utf-8",
            )
            joern_cli.chmod(0o700)

            env = dict(os.environ)
            env["PATH"] = str(bins) + os.pathsep + "/usr/bin:/bin"
            completed = subprocess.run(
                [sys.executable, str(PIPELINE), "run", str(campaign), "--source", str(source), "--timeout", "15"],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            run_record = json.loads(Path(completed.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            joern_leads = [lead for lead in run_record["leads"] if lead["tool"] == "joern"]
            self.assertEqual(len(joern_leads), 1)
            self.assertEqual(joern_leads[0]["kind"], "integer-truncation-to-alloc")
            self.assertEqual(joern_leads[0]["location"], "parser.c:3")

    @unittest.skipUnless(shutil.which("cppcheck"), "cppcheck is not installed")
    def test_real_cppcheck_xml_and_codeql_sarif_ingest_into_leads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = root / "campaign"
            source = campaign / "source"
            source.mkdir(parents=True)
            (source / "buggy.c").write_text(
                "#include <stdlib.h>\n"
                "int read_after_free(void) {\n"
                "    int *p = (int *)malloc(sizeof(int) * 4);\n"
                "    if (!p) return 0;\n"
                "    p[0] = 42;\n"
                "    free(p);\n"
                "    return p[0];\n"
                "}\n",
                encoding="utf-8",
            )
            (campaign / "campaign.json").write_text(
                json.dumps({"schemaVersion": 1, "commit": "d" * 40}) + "\n", encoding="utf-8"
            )
            sarif_file = root / "codeql.sarif"
            sarif_file.write_text(
                json.dumps(
                    {
                        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "name": "CodeQL",
                                        "rules": [
                                            {
                                                "id": "cpp/unbounded-write",
                                                "properties": {"tags": ["security", "external/cwe/cwe-787"]},
                                            }
                                        ],
                                    }
                                },
                                "results": [
                                    {
                                        "ruleId": "cpp/unbounded-write",
                                        "level": "error",
                                        "message": {"text": "Tainted length flows to memcpy without upper bound."},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "src/net.c"},
                                                    "region": {"startLine": 88},
                                                }
                                            }
                                        ],
                                        "codeFlows": [
                                            {
                                                "threadFlows": [
                                                    {
                                                        "locations": [
                                                            {
                                                                "location": {
                                                                    "physicalLocation": {
                                                                        "artifactLocation": {"uri": "src/net.c"},
                                                                        "region": {"startLine": 41},
                                                                    },
                                                                    "message": {"text": "recv length"},
                                                                }
                                                            },
                                                            {
                                                                "location": {
                                                                    "physicalLocation": {
                                                                        "artifactLocation": {"uri": "src/net.c"},
                                                                        "region": {"startLine": 88},
                                                                    },
                                                                    "message": {"text": "memcpy size"},
                                                                }
                                                            },
                                                        ]
                                                    }
                                                ]
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    str(PIPELINE),
                    "run",
                    str(campaign),
                    "--source",
                    str(source),
                    "--sarif-report",
                    str(sarif_file),
                    "--timeout",
                    "30",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            run_record = json.loads(Path(completed.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            by_tool = {lead["tool"]: lead for lead in run_record["leads"]}
            self.assertIn("cppcheck", by_tool)
            self.assertEqual(by_tool["cppcheck"]["kind"], "use-after-free")
            self.assertIn("buggy.c:7", by_tool["cppcheck"]["location"])
            self.assertIn("codeql", by_tool)
            self.assertEqual(by_tool["codeql"]["kind"], "buffer-out-of-bounds")
            self.assertEqual(by_tool["codeql"]["location"], "src/net.c:88")
            self.assertEqual(by_tool["codeql"]["cwes"], ["787"])
            self.assertEqual(len(by_tool["codeql"]["trace"]), 2)

    def test_infer_pysa_svf_and_phasar_emit_leads_without_english_keyword_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            # 1. Infer Pulse UAF with concrete line + bug_trace
            infer_dir = out_dir / "infer" / "infer-out"
            infer_dir.mkdir(parents=True)
            (infer_dir / "report.json").write_text(
                json.dumps(
                    [
                        {
                            "bug_type": "USE_AFTER_LIFETIME",
                            "qualifier": "Pulse found use of `session` after lifetime ended.",
                            "severity": "ERROR",
                            "file": "src/session.cc",
                            "line": 104,
                            "procedure": "Session::dispatch",
                            "hash": "abc123",
                            "bug_trace": [
                                {"filename": "src/session.cc", "line_number": 99, "description": "freed here", "level": 0},
                                {"filename": "src/session.cc", "line_number": 104, "description": "used here", "level": 0},
                            ],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            infer_sem = normalize_output(tool="infer", stdout="", stderr="", output_dir=out_dir / "infer", details={})
            self.assertEqual(len(infer_sem["staticLeadCandidates"]), 1)
            self.assertEqual(infer_sem["staticLeadCandidates"][0]["kind"], "use-after-lifetime")
            self.assertEqual(infer_sem["staticLeadCandidates"][0]["location"], "src/session.cc:104")
            self.assertTrue(infer_sem["promotion"]["createsQueueLead"])

            # 2. Pysa taint report (SAPP envelope format)
            pysa_dir = out_dir / "pysa" / "pysa-results"
            pysa_dir.mkdir(parents=True)
            (pysa_dir / "taint-output.json").write_text(
                json.dumps(
                    {
                        "kind": "issue",
                        "data": {
                            "callable": "api.handlers.run_diagnostics",
                            "code": 5001,
                            "name": "Possible shell command injection",
                            "filename": "api/handlers.py",
                            "line": 52,
                            "message": "User-controlled query reaches subprocess sink",
                            "traces": [{"name": "forward", "roots": [{"location": {"line": 44}}]}],
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            pysa_sem = normalize_output(tool="pysa", stdout="", stderr="", output_dir=out_dir / "pysa", details={})
            self.assertEqual(len(pysa_sem["staticLeadCandidates"]), 1)
            self.assertEqual(pysa_sem["staticLeadCandidates"][0]["location"], "api/handlers.py:52")
            self.assertEqual(pysa_sem["staticLeadCandidates"][0]["approachFamily"], "execution-sink-backtrace")

            # 3. PhASAR SARIF flow with ordinary C++ filenames (NO "guest"/"host"/"kernel" words!)
            phasar_dir = out_dir / "phasar"
            phasar_dir.mkdir(parents=True)
            (phasar_dir / "xtaint.sarif").write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    {
                                        "ruleId": "ide-xtaint",
                                        "message": {"text": "Tainted length reaches allocator"},
                                        "codeFlows": [
                                            {
                                                "threadFlows": [
                                                    {
                                                        "locations": [
                                                            {
                                                                "location": {
                                                                    "physicalLocation": {
                                                                        "artifactLocation": {"uri": "codec/reader.cpp"},
                                                                        "region": {"startLine": 19},
                                                                    }
                                                                }
                                                            },
                                                            {
                                                                "location": {
                                                                    "physicalLocation": {
                                                                        "artifactLocation": {"uri": "codec/buffer.cpp"},
                                                                        "region": {"startLine": 77},
                                                                    }
                                                                }
                                                            },
                                                        ]
                                                    }
                                                ]
                                            }
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            aliases, flows = parse_phasar_facts(phasar_dir)
            self.assertFalse(flows[0]["crossBoundary"])
            leads = static_lead_candidates("phasar", aliases, flows)
            self.assertEqual(len(leads), 1)
            self.assertEqual(leads[0]["kind"], "interprocedural-value-flow")
            self.assertEqual(leads[0]["location"], "codec/buffer.cpp:77")

    def test_cpg_query_service_uses_exact_neighbour_ids_and_excludes_ast_sibling_noise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw_cpg = root / "cpg.json"
            db = root / "cpg.sqlite"
            raw_cpg.write_text(
                json.dumps(
                    {
                        "nodes": [
                            {"id": "1", "symbol": "read_len", "code": "uint64_t n = read_u64();", "labels": ["CALL"]},
                            {"id": "2", "symbol": "narrow_cast", "code": "(uint16_t)n", "labels": ["CAST"]},
                            {"id": "3", "symbol": "sink_memcpy", "code": "memcpy(dst, src, sz)", "labels": ["CALL"]},
                            # Decoy node whose code contains substring "1" and "2" and is only connected via AST
                            {"id": "99", "symbol": "unrelated_log", "code": "char buf[120]; log_level = 1;", "labels": ["LOCAL"]},
                            {"id": "5", "symbol": "guard_if", "code": "if (n > 0)", "labels": ["CONTROL_STRUCTURE"]},
                        ],
                        "edges": [
                            {"source": "1", "target": "2", "type": "REACHING_DEF"},
                            {"source": "2", "target": "3", "type": "REACHING_DEF"},
                            {"source": "5", "target": "3", "type": "CDG"},
                            {"source": "99", "target": "3", "type": "AST"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            build_index(raw_cpg, db)
            sliced = graph_query(db, "slice", "sink_memcpy", depth=5)
            sliced_ids = {node["id"] for node in sliced["nodes"]}
            self.assertEqual(sliced_ids, {"1", "2", "3", "5"})
            self.assertNotIn("99", sliced_ids)

            narrow = integer_narrowing_flows(db, "sink_memcpy")
            self.assertEqual([n["id"] for n in narrow["flows"]], ["2"])

    @unittest.skipUnless(shutil.which("z3"), "z3 CLI is not installed")
    def test_cpg_to_smt_lifts_real_c_division_compound_casts_structs_pointers_and_ssa(self) -> None:
        witness = {
            "structs": {
                "PacketHeader": {
                    "byteSize": 16,
                    "fields": {
                        "item_count": "uint32_t",
                        "flags": "uint16_t",
                    },
                }
            },
            "variables": [
                {"name": "hdr", "cType": "const struct PacketHeader *"},
                {"name": "hdr->item_count", "cType": "uint32_t"},
                {"name": "hdr->flags", "cType": "uint16_t"},
                {"name": "extra_bytes", "cType": "uint16_t"},
            ],
            "statements": [
                "size_t raw_bytes = (size_t)(hdr->item_count) * sizeof(PacketHeader);",
                "uint16_t alloc_sz = static_cast<uint16_t>(raw_bytes + extra_bytes);",
                "uint32_t chunk_avg = hdr->item_count / 4;",
            ],
            "branchConditions": [
                "hdr != nullptr && (hdr->flags & 0x1) != 0",
                "chunk_avg >= 1024 && extra_bytes <= 64",
            ],
            "targetCondition": "alloc_sz < 128",
            "safetyInvariant": "(size_t)alloc_sz >= raw_bytes",
            "sourcePath": ["parse_packet", "alloc_table"],
        }
        reach_smt = build_query(witness, invariant_break=False)
        break_smt = build_query(witness, invariant_break=True)
        z3_bin = shutil.which("z3")
        assert z3_bin is not None
        reach_res = run_z3(reach_smt, z3_bin, 15, ["hdr__arrow__item_count", "alloc_sz", "raw_bytes"])
        break_res = run_z3(break_smt, z3_bin, 15, ["hdr__arrow__item_count", "alloc_sz", "raw_bytes"])
        self.assertEqual(reach_res["verdict"], "sat")
        self.assertEqual(break_res["verdict"], "sat")
        model = break_res["model"]
        self.assertGreaterEqual(model["hdr__arrow__item_count"], 4096)
        self.assertLess(model["alloc_sz"], 128)
        self.assertGreater(model["raw_bytes"], model["alloc_sz"])

    @unittest.skipUnless(shutil.which("clang") and shutil.which("z3"), "clang and z3 are required")
    def test_cpg_to_smt_extracts_types_and_guards_from_clang_ast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c_file = root / "alloc.c"
            c_file.write_text(
                "#include <stdint.h>\n#include <stddef.h>\n"
                "size_t compute_alloc(uint32_t count, uint16_t hdr_size) {\n"
                "    if (count > 0 && hdr_size <= 64) {\n"
                "        uint16_t truncated = (uint16_t)(count * 8 + hdr_size);\n"
                "        return truncated;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            extracted = extract_witness_from_c_source(c_file, "compute_alloc")
            var_names = {v["name"] for v in extracted["variables"]}
            self.assertTrue({"count", "hdr_size", "truncated"}.issubset(var_names))
            # Flat AST extraction cannot determine which mutually exclusive
            # branch was taken.  Preserve guards as candidates for a later
            # path-sensitive CPG pass instead of conjoining all of them into
            # an unsound path condition.
            self.assertEqual(extracted["branchConditions"], [])
            self.assertTrue(
                any("count > 0" in g for g in extracted["candidateBranchConditions"])
            )

            witness_path = root / "witness.json"
            output_path = root / "smt_out.json"
            witness_path.write_text(
                json.dumps(
                    {
                        "sourceBinding": {"file": str(c_file), "function": "compute_alloc"},
                        "statements": ["truncated = (uint16_t)(count * 8 + hdr_size);"],
                        "safetyInvariant": "(uint64_t)truncated >= (uint64_t)count * 8",
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [sys.executable, str(CPG_TO_SMT), str(witness_path), "--output", str(output_path)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            out = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(out["queries"]["invariantBreak"]["verdict"], "sat")

    @unittest.skipUnless(
        shutil.which("clang++") and shutil.which("gdb"),
        "clang++ and gdb are required for unmodified native ASan+GDB verification",
    )
    def test_unmodified_cpp_uaf_and_oob_read_binaries_verify_without_stdout_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaign = root / "campaign"
            init = subprocess.run(
                [
                    sys.executable,
                    str(HARNESS),
                    "init",
                    str(campaign),
                    "--target",
                    "native-uaf-fixture",
                    "--repo",
                    "https://example.invalid/native",
                    "--commit",
                    "e" * 40,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(init.returncode, 0)
            cjson = campaign / "campaign.json"
            crec = json.loads(cjson.read_text(encoding="utf-8"))
            crec["authorization"]["confirmed"] = True
            crec["authorization"]["basis"] = "owned local native test binary"
            cjson.write_text(json.dumps(crec, indent=2) + "\n", encoding="utf-8")

            bin_dir = campaign / "evidence" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)

            # 1. Compile unmodified C++ UAF target with real clang++ -fsanitize=address -g
            uaf_src = root / "uaf_target.cc"
            uaf_src.write_text(UNMODIFIED_UAF_CPP, encoding="utf-8")
            uaf_bin = bin_dir / "uaf_target"
            subprocess.run(
                ["clang++", "-O0", "-g", "-fsanitize=address", "-fno-omit-frame-pointer", str(uaf_src), "-o", str(uaf_bin)],
                check=True,
                capture_output=True,
                text=True,
            )

            # Record real ASan crash in dynamic_harness so we get a real crash_id
            crash_input = root / "trigger.bin"
            crash_input.write_bytes(b"trigger")
            dyn = subprocess.run(
                [
                    sys.executable,
                    str(DYNAMIC),
                    "run",
                    str(campaign),
                    "--input-file",
                    str(crash_input),
                    "--name",
                    "uaf-native",
                    "--cwd",
                    str(campaign),
                    "--target-artifact",
                    str(uaf_bin),
                    "--timeout-ms",
                    "5000",
                    "--",
                    str(uaf_bin),
                    "positive",
                    "4142434445464748",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            crashes = list((campaign / "dynamic" / "crashes").iterdir())
            self.assertEqual(len(crashes), 1, dyn.stdout)
            crash_id = crashes[0].name
            asan_parsed = parse_asan_observation((crashes[0] / "stderr.bin").read_bytes())
            self.assertIsNotNone(asan_parsed)
            assert asan_parsed is not None
            self.assertEqual(asan_parsed["bugClass"], "heap-use-after-free")
            self.assertEqual(asan_parsed["accessMode"], "WRITE")
            self.assertEqual(asan_parsed["shadowByte"], "fd")

            # Run reality_runner with GDB observer inspecting `write_slot` frame on `__asan_on_error`
            recipe_path = campaign / "evidence" / "recipes" / "uaf_native.json"
            recipe_path.parent.mkdir(parents=True, exist_ok=True)
            recipe_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "findingId": "FNATIVEUAF",
                        "targetArtifacts": ["evidence/bin/uaf_target"],
                        "subjectArtifact": "evidence/bin/uaf_target",
                        "subjectArgvIndex": 0,
                        "cases": [
                            {
                                "name": "baseline",
                                "command": ["evidence/bin/uaf_target"],
                                "stdinTemplate": "baseline {challengeHex}\n",
                                "assertions": [{"id": "base-clean", "kind": "no-memory-write"}],
                            },
                            {
                                "name": "negative",
                                "command": ["evidence/bin/uaf_target"],
                                "stdinTemplate": "negative {challengeHex}\n",
                                "assertions": [{"id": "neg-clean", "kind": "no-memory-write"}],
                            },
                            {
                                "name": "positive",
                                "command": ["evidence/bin/uaf_target"],
                                "stdinTemplate": "positive {challengeHex}\n",
                                "observer": {
                                    "kind": "debugger",
                                    "tool": "gdb",
                                    "commands": [
                                        "set pagination off",
                                        "break __asan_on_error",
                                        "run",
                                        "info inferiors",
                                        "frame function write_slot",
                                        "x/8bx data",
                                        "continue",
                                    ],
                                },
                                "assertions": [
                                    {"id": "native-uaf-write", "kind": "controlled-write", "claim": "uaf-write"}
                                ],
                            },
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            reality_res = subprocess.run(
                [
                    sys.executable,
                    str(REALITY),
                    str(campaign),
                    "FNATIVEUAF",
                    "--recipe",
                    "evidence/recipes/uaf_native.json",
                    "--worker-id",
                    "native-reviewer",
                    "--role",
                    "reviewer",
                    "--repetitions",
                    "2",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            att = json.loads(reality_res.stdout) if reality_res.stdout.strip() else {}
            att_detail = ""
            if att.get("attestation"):
                att_record = json.loads((campaign / att["attestation"]).read_text(encoding="utf-8"))
                pos_runs = att_record.get("cases", {}).get("positive", [])
                if pos_runs and all(r.get("pid") == -1 for r in pos_runs):
                    raw_dbg = (campaign / pos_runs[0]["observer"]["rawPath"]).read_text(encoding="utf-8", errors="replace")
                    if any(tok in raw_dbg.lower() for tok in ("operation not permitted", "ptrace", "disable-randomization")):
                        self.skipTest("this sandbox forbids ptrace debugger attach")
                if pos_runs:
                    raw_dbg = (campaign / pos_runs[0]["observer"]["rawPath"]).read_text(encoding="utf-8", errors="replace")
                    raw_err = (campaign / pos_runs[0]["raw"]["stderrPath"]).read_text(encoding="utf-8", errors="replace")
                    att_detail = f"\npositive assertions: {pos_runs[0].get('assertions')}\nstderr:\n{raw_err[:600]}\ngdb:\n{raw_dbg[:800]}"
            # ASan traps before the write executes.  The debugger transcript
            # above proves the challenge exists in the source argument, but
            # it does not snapshot the challenge at ASan's fault address.
            # Treating that unrelated copy as a chosen-byte write was the
            # original false-positive condition; the hardened oracle must
            # reject it.
            self.assertEqual(
                reality_res.returncode,
                1,
                f"strict ASan write oracle unexpectedly accepted source-only bytes:{att_detail}",
            )
            val = validate_attestation(campaign, campaign / att["attestation"], expected_finding_id="FNATIVEUAF")
            self.assertFalse(val["passed"])
            rejected = att_record["cases"]["positive"][0]["assertions"][0]["observed"]
            self.assertFalse(rejected["chosenBytesMatched"])
            self.assertTrue(rejected["allocationIdentityMatched"])

            # 2. Compile unmodified C++ OOB-read binary (raw binary stdout leak, zero JSON!) and verify controlled-read
            oob_src = root / "oob_read.cc"
            oob_src.write_text(UNMODIFIED_OOB_READ_CPP, encoding="utf-8")
            oob_bin = bin_dir / "oob_read"
            subprocess.run(
                ["clang++", "-O0", "-g", str(oob_src), "-o", str(oob_bin)],
                check=True,
                capture_output=True,
                text=True,
            )
            read_recipe = campaign / "evidence" / "recipes" / "oob_read.json"
            read_recipe.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "findingId": "FNATIVEREAD",
                        "targetArtifacts": ["evidence/bin/oob_read"],
                        "subjectArtifact": "evidence/bin/oob_read",
                        "subjectArgvIndex": 0,
                        "cases": [
                            {
                                "name": "baseline",
                                "command": ["evidence/bin/oob_read"],
                                "stdinTemplate": "baseline {challengeHex}\n",
                                "assertions": [{"id": "base-no-read", "kind": "no-memory-read"}],
                            },
                            {
                                "name": "negative",
                                "command": ["evidence/bin/oob_read"],
                                "stdinTemplate": "negative {challengeHex}\n",
                                "assertions": [{"id": "neg-no-read", "kind": "no-memory-read"}],
                            },
                            {
                                "name": "positive",
                                "command": ["evidence/bin/oob_read"],
                                "stdinTemplate": "positive {challengeHex}\n",
                                "observer": {
                                    "kind": "debugger",
                                    "tool": "gdb",
                                    "commands": [
                                        "set pagination off",
                                        "break leak_window",
                                        "run",
                                        "info inferiors",
                                        "x/16bx canary_ptr",
                                        "continue",
                                    ],
                                },
                                "assertions": [{"id": "pos-read", "kind": "controlled-read"}],
                            },
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            read_exec = subprocess.run(
                [
                    sys.executable,
                    str(REALITY),
                    str(campaign),
                    "FNATIVEREAD",
                    "--recipe",
                    "evidence/recipes/oob_read.json",
                    "--worker-id",
                    "native-reviewer",
                    "--role",
                    "reviewer",
                    "--repetitions",
                    "2",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(read_exec.returncode, 0, f"{read_exec.stdout}\n{read_exec.stderr}")
            read_att = json.loads(read_exec.stdout)
            read_prim = subprocess.run(
                [
                    sys.executable,
                    str(PRIMITIVE),
                    str(campaign),
                    "oob-read-primitive",
                    "--attestation",
                    read_att["attestation"],
                    "--claim",
                    "controlled-read",
                    "--minimum-successes",
                    "2",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(read_prim.returncode, 0, read_prim.stderr)
            read_manifest = json.loads(read_prim.stdout)
            self.assertTrue(read_manifest["claims"]["controlledRead"])


if __name__ == "__main__":
    unittest.main()
