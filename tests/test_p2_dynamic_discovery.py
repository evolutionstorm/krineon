from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from scripts.binary_layout_analysis import calculate_layouts
from scripts.harness_synthesizer import HarnessSynthesisError, synthesize
from scripts.research_harness import campaign_lanes
from scripts.runtime_feedback import decide, enrich_coverage_with_barriers


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class HarnessSynthesizerTests(unittest.TestCase):
    def test_state_sequence_is_source_bound_and_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "parser.cc"
            source.write_text("int parse(const char*, int);\n", encoding="utf-8")
            candidate = {
                "schemaVersion": 1,
                "id": "parser-state-machine",
                "source": {"path": "parser.cc", "sha256": sha256(source), "line": 1},
            }
            spec = {
                "schemaVersion": 1,
                "kind": "state-sequence",
                "adapter": {
                    "headers": ["parser.h"],
                    "setup": ["Parser parser;"],
                    "transitions": [
                        {"name": "feed", "code": "parser.Feed(data + i, 1);"},
                        {"name": "reset", "code": "parser.Reset();"},
                    ],
                    "maxSteps": 32,
                },
            }
            rendered, manifest = synthesize(candidate, spec, root)
            self.assertIn("data[i] % 2", rendered)
            self.assertIn("const size_t steps = size < 32", rendered)
            self.assertEqual(manifest["source"]["sha256"], sha256(source))
            self.assertFalse(manifest["abiInferred"])

            source.write_text("changed\n", encoding="utf-8")
            with self.assertRaisesRegex(HarnessSynthesisError, "source hash changed"):
                synthesize(candidate, spec, root)

    def test_custom_mutator_injects_reviewed_barrier_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "frame.cc"
            source.write_text("void consume();\n", encoding="utf-8")
            candidate = {"schemaVersion": 1, "id": "magic", "source": {"path": "frame.cc", "sha256": sha256(source), "line": 1}}
            spec = {
                "schemaVersion": 1,
                "kind": "libfuzzer-custom-mutator",
                "adapter": {
                    "headers": [],
                    "call": "Consume({data}, {size});",
                    "dictionaryTokensHex": ["1234", "cafebabe"],
                },
            }
            rendered, _ = synthesize(candidate, spec, root)
            self.assertIn("LLVMFuzzerCustomMutator", rendered)
            self.assertIn("0xca, 0xfe, 0xba, 0xbe", rendered)


class CoverageBarrierTests(unittest.TestCase):
    def test_llvm_cov_branch_is_lifted_to_exact_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "parser.c"
            source.write_text(
                "int parse(int size) {\n  if (size == 0x1234) return 1;\n  return 0;\n}\n",
                encoding="utf-8",
            )
            coverage = {
                "data": [
                    {
                        "files": [
                            {
                                "filename": "parser.c",
                                "branches": [[2, 3, 2, 20, 91, 0]],
                            }
                        ]
                    }
                ],
                "coverage": {"plateauReached": True, "newEdges": 0},
            }
            enriched = enrich_coverage_with_barriers(coverage, root)
            assert enriched is not None
            barrier = enriched["coverageBarriers"][0]
            self.assertEqual(barrier["file"], "parser.c")
            self.assertEqual(barrier["missingArm"], "false")
            self.assertEqual(barrier["sourceSha256"], sha256(source))
            self.assertIn("harnessRefinement", enriched)
            decision = decide({"securityPaths": []}, coverage=enriched)
            self.assertEqual(decision["action"]["kind"], "refine-mutator-for-branch-barrier")
            self.assertEqual(decision["action"]["target"], "parser.c:2")


class KernelAndBinaryHelpersTests(unittest.TestCase):
    def test_kernel_profile_has_complete_approach_mapping(self) -> None:
        lanes = campaign_lanes("kernel-sandbox")
        self.assertEqual(lanes[0]["id"], "kernel-fixture-provenance")
        self.assertIn("zero-day-variant", {lane["id"] for lane in lanes})

    def test_struct_and_slab_layout_is_calculated_not_guessed(self) -> None:
        layouts = calculate_layouts(
            {
                "structs": [
                    {
                        "name": "OwnedObject",
                        "alignment": 8,
                        "provenance": "clang-record-layout",
                        "fields": [
                            {"name": "tag", "size": 1, "alignment": 1},
                            {"name": "pointer", "size": 8, "alignment": 8},
                        ],
                    }
                ]
            }
        )
        self.assertEqual(layouts[0]["fields"][1]["offset"], 8)
        self.assertEqual(layouts[0]["size"], 16)
        self.assertEqual(layouts[0]["commonSlabClass"], 16)


if __name__ == "__main__":
    unittest.main()
