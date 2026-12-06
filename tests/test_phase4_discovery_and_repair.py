"""Phase 4 neutral unit tests for stateless discovery, Stage-0 prepass, and repair bundle."""

from __future__ import annotations

import ast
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

from krineon.discovery import (
    build_source_call_graph,
    decode_ws_frame,
    discover_c_functions,
    encode_ws_frame,
    extract_semantic_flags,
    find_compile_entry,
    find_sibling_patterns,
    function_distances,
    probe_compiler_backends,
    read_frame,
    run_prepass,
    run_repair_bundle,
)
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore, list_nodes


class _ChunkSocket:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    def recv(self, _size: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""


class Phase4DiscoveryAndRepairTests(unittest.TestCase):
    def test_stage0_prepass_under_5s_on_polyglot_fixture_and_respects_suppressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "polyglot_repo"
            (repo / "src").mkdir(parents=True)
            (repo / "package-lock.json").write_text(
                json.dumps({"packages": {"": {}, "node_modules/demo": {"version": "1.0.0"}}}),
                encoding="utf-8",
            )
            (repo / "requirements.txt").write_text("requests==2.32.0\npyyaml==6.0.1\n", encoding="utf-8")
            (repo / "Cargo.lock").write_text('[[package]]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            c_file = repo / "src" / "codec.c"
            c_file.write_text(
                "#include <string.h>\n"
                "void copy_field(char *dst, const char *src) {\n"
                "    strcpy(dst, src);\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "src" / "worker.py").write_text(
                "import pickle\ndef load_item(raw):\n    return pickle.loads(raw)\n",
                encoding="utf-8",
            )
            (repo / "src" / "view.js").write_text(
                "export function render(el, txt) { el.innerHTML = txt; }\n",
                encoding="utf-8",
            )

            with CampaignStore(base / "campaign") as store:
                res1 = run_prepass(store, repo, enable_external_scanners=False)
                self.assertLess(res1["elapsedSeconds"], 5.0, res1)
                self.assertEqual(res1["manifestsFound"], 3)
                self.assertEqual(res1["sourceFilesIndexed"], 3)
                self.assertGreaterEqual(res1["leadsWritten"], 6)
                self.assertEqual(res1["skippedSuppressed"], 0)

                # Suppress the C structural lead -> subsequent prepass skips it
                store.suppress(
                    oracle_id="asan-fault",
                    file_path="src/codec.c",
                    justification="reviewed bounded caller",
                    source_root=repo,
                )
                res2 = run_prepass(store, repo, enable_external_scanners=False)
                self.assertGreaterEqual(res2["skippedSuppressed"], 1)

                # Editing src/codec.c invalidates the suppression -> prepass resurfaces lead
                c_file.write_text(
                    "#include <string.h>\n"
                    "void copy_field(char *dst, const char *src) {\n"
                    "    strcpy(dst, src); /* updated */\n"
                    "}\n",
                    encoding="utf-8",
                )
                res3 = run_prepass(store, repo, enable_external_scanners=False)
                self.assertEqual(res3["skippedSuppressed"], 0)

    def test_compile_context_code_intel_and_websocket_framing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include").mkdir()
            (root / "include" / "ops.h").write_text("int handle_item(int x);\n", encoding="utf-8")
            src = root / "ops.c"
            src.write_text(
                '#include "ops.h"\n'
                "int helper_leaf(int a) { return a + 1; }\n"
                "int handle_item(int x) { return helper_leaf(x); }\n",
                encoding="utf-8",
            )
            db = root / "compile_commands.json"
            db.write_text(
                json.dumps(
                    [
                        {
                            "directory": str(root),
                            "file": "ops.c",
                            "arguments": ["clang", "-Iinclude", "-DDEMO=1", "-c", "ops.c", "-o", "ops.o"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            entry = find_compile_entry(db, src)
            self.assertIsNotNone(entry)
            assert entry is not None
            flags = extract_semantic_flags(entry, src)
            self.assertIn("-DDEMO=1", flags)
            if shutil.which("clang"):
                fns = discover_c_functions(root, src, compile_commands=db)
                self.assertTrue({"helper_leaf", "handle_item"}.issubset({f["name"] for f in fns}))

            graph = build_source_call_graph(root)
            dists = function_distances(graph, ["helper_leaf"])
            self.assertEqual(dists["helper_leaf"], 0)
            self.assertEqual(dists["handle_item"], 1)

            wire = encode_ws_frame(b"ping-payload", mask=b"1234")
            sock = _ChunkSocket([wire[:3], wire[3:6], wire[6:]])
            parsed = decode_ws_frame(read_frame(sock, 1024))  # type: ignore[arg-type]
            self.assertEqual(parsed["payload"], b"ping-payload")

            backends = probe_compiler_backends()
            self.assertIn("libfuzzer", backends)
            self.assertIn("aflpp", backends)

    @unittest.skipUnless(shutil.which("clang"), "clang is required for repair bundle test")
    def test_one_command_repair_bundle_verifies_patch_sweeps_siblings_and_exports_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repair_repo"
            (repo / "tests").mkdir(parents=True)
            (repo / "parser.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int process_buf(const char *s) {\n"
                "    char *slot = (char *)malloc(16);\n"
                "    if (!slot) return -1;\n"
                "    if (strncmp(s, \"TRIGGER\", 7) == 0) {\n"
                "        free(slot);\n"
                "        slot[0] = 'X';\n"
                "        return 1;\n"
                "    }\n"
                "    int ok = strncmp(s, \"NORMAL\", 6) == 0 ? 7 : 0;\n"
                "    free(slot);\n"
                "    return ok;\n"
                "}\n"
                "#ifndef UNIT_MODE\n"
                "int main(void) {\n"
                "    char buf[64] = {0};\n"
                "    size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);\n"
                "    buf[n] = '\\0';\n"
                "    return process_buf(buf) >= 0 ? 0 : 1;\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (repo / "sibling.c").write_text(
                "#include <string.h>\n"
                "void sibling_copy(char *dst, const char *src, size_t n) { memcpy(dst, src, n); }\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_parser.c").write_text(
                "#include <assert.h>\n"
                "int process_buf(const char *s);\n"
                "int main(void) { assert(process_buf(\"NORMAL\") == 7); return 0; }\n",
                encoding="utf-8",
            )

            campaign = base / "campaign"
            state_dir = campaign / "store" / "verifier"
            kernel = ProofKernel(state_dir)
            kernel.registry.register(
                TargetSpec(
                    spec_id="repair-demo",
                    kind=TargetKind.GIT_BUILD,
                    source_uri=str(repo),
                    revision="4" * 40,
                    ingress=IngressSpec(kind="stdin"),
                    build_command=("clang", "-O0", "-g", "-fsanitize=address", "{src}/parser.c", "-o", "{out}/target"),
                    test_command=(
                        "sh",
                        "-c",
                        "clang -O0 -g -DUNIT_MODE {src}/parser.c {src}/tests/test_parser.c -o {out}/unit && {out}/unit",
                    ),
                    benign_baseline=b"NORMAL\n",
                    pinned_test_paths=("tests/test_parser.c",),
                )
            )
            fix_patch = (
                b"--- a/parser.c\n+++ b/parser.c\n"
                b"@@ -7,5 +7,5 @@\n"
                b"     if (strncmp(s, \"TRIGGER\", 7) == 0) {\n"
                b"+        slot[0] = 'X';\n"
                b"         free(slot);\n"
                b"-        slot[0] = 'X';\n"
                b"         return 1;\n"
                b"     }\n"
            )
            witness_file = base / "witness.bin"
            witness_file.write_bytes(b"TRIGGER\n")
            patch_file = base / "fix.patch"
            patch_file.write_bytes(fix_patch)

            proc = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "repair",
                    "--spec-id",
                    "repair-demo",
                    "--oracle",
                    "asan-fault",
                    "--witness",
                    str(witness_file),
                    "--patch",
                    str(patch_file),
                    "--source",
                    str(repo),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
            bundle = json.loads(proc.stdout)
            self.assertTrue(bundle["patchVerified"], bundle)
            self.assertEqual(bundle["status"], "confirmed")
            self.assertGreaterEqual(bundle["siblingCount"], 1)
            self.assertTrue(Path(bundle["sarifPath"]).is_file())
            self.assertTrue(Path(bundle["markdownPath"]).is_file())
            sarif = json.loads(Path(bundle["sarifPath"]).read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(sarif["runs"][0]["results"][0]["properties"]["patchVerified"])

    def test_phase4_retired_modules_and_zero_scripts_back_imports(self) -> None:
        self.assertFalse((PROJECT / "scripts" / "cpg_to_smt.py").exists())
        self.assertFalse((PROJECT / "scripts" / "benchmark_runner.py").exists())

        violations: list[str] = []
        for subpkg in ("kernel", "store", "export", "discovery", "benchmarks"):
            base = PROJECT / "krineon" / subpkg
            if not base.is_dir():
                continue
            for py_file in sorted(base.rglob("*.py")):
                tree = ast.parse(py_file.read_text(encoding="utf-8"), str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name == "scripts" or alias.name.startswith("scripts."):
                                violations.append(f"{py_file}:{node.lineno}")
                    elif isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        if mod == "scripts" or mod.startswith("scripts."):
                            violations.append(f"{py_file}:{node.lineno}")
        self.assertEqual(violations, [], f"Back-imports into scripts/: {violations}")


if __name__ == "__main__":
    unittest.main()
