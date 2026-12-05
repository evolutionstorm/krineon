from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from scripts.binary_layout_analysis import calculate_layouts
from scripts.debugger_introspection import parse_v8_traces, prepare_debugger, render_gdb
from scripts.experiment_control import verify_signed_record
from scripts.harness_synthesizer import HarnessSynthesisError, synthesize
from scripts.kernel_sandbox import KernelSandboxError, normalize_recipe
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


class DebuggerAndV8Tests(unittest.TestCase):
    def test_gdb_recipe_is_generated_from_typed_observations(self) -> None:
        commands = render_gdb(
            ["Parser::Consume", "parser.cc:42"],
            [{"name": "generation", "kind": "generation", "expression": "owner->generation"}],
            "mutated.bin",
        )
        self.assertIn("break Parser::Consume", commands)
        self.assertIn("print owner->generation", commands)
        self.assertIn("run < /workspace/mutated.bin", commands)

    def test_debugger_recipe_is_signed_and_hash_binds_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "campaign.json").write_text("{}\n", encoding="utf-8")
            workspace = root / "worktrees" / "debug-r1"
            workspace.mkdir(parents=True)
            target = workspace / "target"
            target.write_text("owned target\n", encoding="utf-8")
            target.chmod(0o700)
            spec = {
                "schemaVersion": 1,
                "debugger": "gdb",
                "image": "example/debugger@sha256:" + "a" * 64,
                "workspace": "worktrees/debug-r1",
                "target": "worktrees/debug-r1/target",
                "breakpoints": ["main"],
                "observations": [{"name": "generation", "kind": "generation", "expression": "owner->generation"}],
                "cases": [{"name": "baseline", "argv": []}, {"name": "mutated", "argv": ["mutated"]}],
            }
            output = workspace / "debugger-evidence"
            prepared = prepare_debugger(root, spec, output)
            passed, errors, record = verify_signed_record(
                root,
                Path(prepared["recipe"]),
                Path(prepared["signature"]),
                producer="krineon-debugger-introspection",
            )
            self.assertTrue(passed, errors)
            self.assertEqual(record["target"]["sha256"], sha256(target))
            runtime_recipe = json.loads((root / record["runtimeRecipes"][0]).read_text())
            self.assertEqual(runtime_recipe["sandbox"]["observerProfile"], "debugger")

    def test_v8_range_discrepancy_requires_explicit_node_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "turbo.json").write_text(
                json.dumps({"nodes": [{"id": "17", "label": "Type: Range(0, 10)"}]}),
                encoding="utf-8",
            )
            runtime = root / "runtime.log"
            runtime.write_text(
                "KRINEON_RUNTIME_VALUE node=17 value=11\n"
                "KRINEON_RUNTIME_VALUE node=unmapped value=999\n"
                "KRINEON_OBJECT_BEGIN id=receiver-before\n"
                "DebugPrint: 0x1234: [JS_OBJECT_TYPE]\n"
                " - map: 0x5678 <Map>\n"
                "KRINEON_OBJECT_END\n",
                encoding="utf-8",
            )
            result = parse_v8_traces(root, runtime)
            self.assertEqual(result["rangeDiscrepancies"][0]["node"], "17")
            self.assertEqual(result["rangeDiscrepancies"][0]["outside"], [11.0])
            self.assertEqual(result["nodeMapping"], "explicit-runtime-marker-only")
            self.assertEqual(result["objectLayouts"][0]["id"], "receiver-before")


class KernelAndBinaryHelpersTests(unittest.TestCase):
    def test_kernel_profile_has_complete_approach_mapping(self) -> None:
        lanes = campaign_lanes("kernel-sandbox")
        self.assertEqual(lanes[0]["id"], "kernel-fixture-provenance")
        self.assertIn("zero-day-variant", {lane["id"] for lane in lanes})

    def test_kernel_recipe_rejects_networked_syzkaller_and_binds_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "campaign.json").write_text("{}\n", encoding="utf-8")
            base = root / "base.img"
            base.write_bytes(b"owned disposable image")
            qemu = root / "qemu-system-x86_64"
            qemu_img = root / "qemu-img"
            for path in (qemu, qemu_img):
                path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                path.chmod(0o700)
            manager = root / "syz-manager"
            manager.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            manager.chmod(0o700)
            config = root / "syz.json"
            config.write_text(json.dumps({"target": "linux/amd64", "hub_client": "forbidden"}), encoding="utf-8")
            recipe = {
                "schemaVersion": 1,
                "producer": "krineon-kernel-sandbox",
                "recipeId": "kernel-r1",
                "baseImage": "base.img",
                "baseImageSha256": sha256(base),
                "baseFormat": "raw",
                "qemu": str(qemu),
                "qemuSha256": sha256(qemu),
                "qemuImg": str(qemu_img),
                "qemuImgSha256": sha256(qemu_img),
                "resources": {"memoryMb": 1024, "cpus": 2, "timeoutSeconds": 120},
                "serial": {"readyRegex": "READY", "steps": []},
                "hostObservers": [],
                "syzkaller": {
                    "binary": "syz-manager",
                    "binarySha256": sha256(manager),
                    "config": "syz.json",
                    "configSha256": sha256(config),
                    "durationSeconds": 60,
                    "procs": 2,
                },
                "expected": {"serialContains": []},
            }
            with self.assertRaisesRegex(KernelSandboxError, "networked syzkaller"):
                normalize_recipe(root, recipe)

            recipe["syzkaller"] = None
            normalized = normalize_recipe(root, recipe)
            self.assertEqual(normalized["network"], {"mode": "none"})
            self.assertEqual(normalized["baseImageSha256"], sha256(base))
            self.assertEqual(normalize_recipe(root, normalized), normalized)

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
