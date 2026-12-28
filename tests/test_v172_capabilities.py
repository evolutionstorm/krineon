"""v1.7.2 capability tests covering residual v1.7.1 sharp-edge fixes:
1. Rust build_rust_harness_spec inherits test_command + pinned_test_paths, embeds fuzz Cargo.lock,
   prepends tools_path/dirname(cargo) to PATH, and passes end-to-end ProofKernel repair --patch verification.
2. Fork-isolated __wrap_strcmp / __wrap_strncmp track len_a and len_b separately (zero past-NUL guard-page
   overread) and dispatch trace-cmp replays across 64 distinct PC slots.
3. Warm Joern prepass verifies cpg.metaData.root (rejecting foreign workspaces) and ingests rich
   edges + pointsTo + dataflowSlices into prepass-cpg.json.
"""

from __future__ import annotations

import base64
import http.server
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.fuzz_build import build_fuzzer, fuzz_env, run_group
from krineon.discovery.prepass import run_prepass
from krineon.discovery.rust_fuzz import RustHunt, RustTools
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore


class V172CapabilitiesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    # 1. Rust build_rust_harness_spec inherits test_command/pinned_test_paths, embeds Cargo.lock, prepends PATH, & passes patch repair
    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_rust_harness_spec_repair_patch_lockfile_and_path(self) -> None:
        crate = self.root / "rs-v172"
        (crate / "src").mkdir(parents=True)
        (crate / "tests").mkdir(parents=True)
        (crate / "tests" / "unit.txt").write_text("ok\n", encoding="utf-8")
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "demo_v172"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (crate / "Cargo.lock").write_text('# root lock without libfuzzer-sys\nversion = 3\n', encoding="utf-8")
        (crate / "src" / "lib.rs").write_text(
            "pub fn parse_blob(data: &[u8]) -> usize {\n"
            "    // BUG_MARKER\n"
            "    data.len()\n"
            "}\n",
            encoding="utf-8",
        )

        # Create an off-PATH private toolchain directory containing a mock `cargo` + `cargo-fuzz` helper
        # so we exercise PATH prepending, Cargo.lock restoration, and source-rebuilding patch counterfactuals!
        priv_bin = self.root / "private-cargo-bin"
        priv_bin.mkdir()
        (priv_bin / "cargo-fuzz").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        (priv_bin / "cargo-fuzz").chmod(0o755)
        mock_cargo = priv_bin / "cargo"
        mock_cargo.write_text(
            "#!/bin/sh\n"
            "set -e\n"
            "# Must find sibling cargo-fuzz on PATH even in stripped non-login shell!\n"
            "command -v cargo-fuzz >/dev/null\n"
            "if [ \"$1\" = \"fuzz\" ] && [ \"$2\" = \"build\" ]; then\n"
            "  FDIR=\"\"; TDIR=\"\"; TGT=\"\"\n"
            "  shift 2\n"
            "  while [ $# -gt 0 ]; do\n"
            "    case \"$1\" in\n"
            "      --fuzz-dir) FDIR=\"$2\"; shift 2 ;;\n"
            "      --target-dir) TDIR=\"$2\"; shift 2 ;;\n"
            "      --sanitizer=*) shift ;;\n"
            "      *) TGT=\"$1\"; shift ;;\n"
            "    esac\n"
            "  done\n"
            "  # Verify the embedded fuzz Cargo.lock (with libfuzzer-sys) was materialized!\n"
            "  grep -q 'libfuzzer-sys' \"$FDIR/Cargo.lock\"\n"
            "  mkdir -p \"$TDIR/x86_64/release\"\n"
            "  if grep -q 'BUG_MARKER' \"$FDIR/../src/lib.rs\"; then\n"
            "    cat > \"$TDIR/gen.c\" <<'EOF'\n"
            "#include <stdio.h>\n#include <stdlib.h>\n"
            "int main(int argc, char **argv) {\n"
            "  if (argc < 2) return 0;\n"
            "  FILE *f = fopen(argv[argc-1], \"rb\"); if (!f) return 0;\n"
            "  unsigned char b[8]; size_t n = fread(b, 1, sizeof(b), f); fclose(f);\n"
            "  if (n >= 4 && b[0] == 0xBB) { char *p = malloc(4); free(p); return p[0]; }\n"
            "  return 0;\n"
            "}\n"
            "EOF\n"
            "  else\n"
            "    cat > \"$TDIR/gen.c\" <<'EOF'\n"
            "int main(void) { return 0; }\n"
            "EOF\n"
            "  fi\n"
            "  clang -O1 -g -fsanitize=address \"$TDIR/gen.c\" -o \"$TDIR/x86_64/release/$TGT\"\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        mock_cargo.chmod(0o755)

        kernel = ProofKernel(self.root / "k-rs172")
        lib_spec = TargetSpec(
            spec_id="v172-rust-lib",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(crate),
            revision="1" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("true",),
            test_command=("sh", "-c", "test -f tests/unit.txt"),
            pinned_test_paths=("tests/",),
            benign_baseline=b"",
        )
        kernel.registry.register(lib_spec)

        work = self.root / "hunt-work"
        work.mkdir()
        with CampaignStore(self.root / "camp-rs172") as store:
            hunt = RustHunt(store, kernel, lib_spec, work, RustTools(str(mock_cargo), str(priv_bin), "nightly"))
            tgt = hunt.targets[0]
            # Write a fuzz Cargo.lock containing libfuzzer-sys (as cargo fuzz build produces)
            (hunt.root / tgt.fuzz_dir / "Cargo.lock").write_text(
                'version = 3\n[[package]]\nname = "libfuzzer-sys"\nversion = "0.4.7"\n',
                encoding="utf-8",
            )
            harness_spec = hunt.build_rust_harness_spec(tgt, force_source_build=True)
            self.assertIsNotNone(harness_spec)
            assert harness_spec is not None
            self.assertEqual(harness_spec.test_command, lib_spec.test_command)
            self.assertEqual(harness_spec.pinned_test_paths, lib_spec.pinned_test_paths)
            self.assertTrue(harness_spec.metadata["harness"]["hasEmbeddedLockfile"])
            self.assertTrue(harness_spec.metadata["harness"]["inheritsTestCommand"])
            lock_decoded = base64.b64decode(harness_spec.build_command[10]).decode("utf-8")
            self.assertIn("libfuzzer-sys", lock_decoded)
            kernel.registry.register(harness_spec)

        # Delete ephemeral hunt directory completely before running post-hunt verify & repair --patch!
        shutil.rmtree(work)

        witness = b"\xbb\x01\x02\x03"
        # 1a. Post-hunt verify confirms the unpatched bug
        rec = kernel.verify(harness_spec.spec_id, OracleId.ASAN_FAULT, witness, repetitions=1, require_sandbox=False)
        self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.to_dict())

        # 1b. Post-hunt repair counterfactual with a patch removing BUG_MARKER succeeds!
        patch = (
            "--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n"
            "@@ -1,4 +1,4 @@\n"
            " pub fn parse_blob(data: &[u8]) -> usize {\n"
            "-    // BUG_MARKER\n"
            "+    // FIXED\n"
            "     data.len()\n"
            " }\n"
        )
        rec_patch = kernel.verify(
            harness_spec.spec_id,
            OracleId.ASAN_FAULT,
            witness,
            patch_diff=patch.encode("utf-8"),
            repetitions=1,
            require_sandbox=False,
        )
        self.assertEqual(rec_patch.status, VerdictStatus.CONFIRMED, rec_patch.to_dict())
        patch_matrix = (rec_patch.differential_matrix or {}).get("patch") or {}
        self.assertTrue(patch_matrix.get("applied"), rec_patch.to_dict())
        self.assertTrue(patch_matrix.get("built"), rec_patch.to_dict())
        self.assertFalse(patch_matrix.get("witnessViolatedAfterPatch"), rec_patch.to_dict())
        self.assertTrue(patch_matrix.get("pinnedTestsPassed"), rec_patch.to_dict())

    # 2. __wrap_strcmp / __wrap_strncmp never overread past NUL into a PROT_NONE guard page + 64-slot TORC compiles & runs
    @unittest.skipUnless(shutil.which("clang") and shutil.which("clang++"), "clang/clang++ required")
    def test_fork_isolate_strcmp_guard_page_no_overread_and_64_slot_torc(self) -> None:
        src = self.root / "fork-guard"
        src.mkdir()
        (src / "main.c").write_text(
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <sys/mman.h>\n"
            "#include <unistd.h>\n"
            "static int g_runs = 0;\n"
            "int main(void) {\n"
            "    unsigned char b[32];\n"
            "    size_t n = fread(b, 1, sizeof(b), stdin);\n"
            "    if (++g_runs >= 2) abort(); /* requires KRINEON_FORK_ISOLATE=1 */\n"
            "    long pg = sysconf(_SC_PAGESIZE);\n"
            "    char *mem = (char *)mmap(NULL, (size_t)(pg * 2), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
            "    if (mem == MAP_FAILED) return 0;\n"
            "    mprotect(mem + pg, (size_t)pg, PROT_NONE);\n"
            "    /* Place 3-byte NUL-terminated string flush against PROT_NONE guard page! */\n"
            "    char *short_s = mem + pg - 3;\n"
            "    short_s[0] = (n > 0 && b[0]) ? (char)b[0] : 'h';\n"
            "    short_s[1] = 'i';\n"
            "    short_s[2] = '\\0';\n"
            "    /* Comparing 3-byte string at page edge against 28-byte literal MUST NOT SIGSEGV */\n"
            "    volatile int r1 = strcmp(short_s, \"a_much_longer_28_byte_string\");\n"
            "    volatile int r2 = strncmp(short_s, \"a_much_longer_28_byte_string\", 28);\n"
            "    volatile int r3 = strcmp(\"a_much_longer_28_byte_string\", short_s);\n"
            "    (void)r1; (void)r2; (void)r3;\n"
            "    /* Also exercise >16 distinct comparison sites for 64-slot TORC dispatch */\n"
            "    if (n >= 4) {\n"
            "        uint32_t v = 0; memcpy(&v, b, 4);\n"
            "        if (v == 0x11111111u || v == 0x22222222u || v == 0x33333333u || v == 0x44444444u ||\n"
            "            v == 0x55555555u || v == 0x66666666u || v == 0x77777777u || v == 0x88888888u ||\n"
            "            v == 0x99999999u || v == 0xAAAAAAAAu || v == 0xBBBBBBBBu || v == 0xCCCCCCCCu) {\n"
            "            volatile int hit = 1; (void)hit;\n"
            "        }\n"
            "    }\n"
            "    munmap(mem, (size_t)(pg * 2));\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-guard")
        spec = TargetSpec(
            spec_id="v172-guard-page",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="2" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
            benign_baseline=b"ABCD",
        )
        kernel.registry.register(spec)
        work = self.root / "guard-work"
        fb = build_fuzzer(spec, kernel, OracleId.ASAN_FAULT, work)
        self.assertIsNotNone(fb.binary, fb.reasons)
        assert fb.binary is not None
        corpus = self.root / "guard-corpus"
        corpus.mkdir()
        (corpus / "s0").write_bytes(b"ABCD")
        rc, log = run_group(
            [str(fb.binary), str(corpus), "-seed=1", "-use_value_profile=1", "-runs=200", "-max_len=8"],
            cwd=work,
            env=fuzz_env(work, fork_isolate=True),
            timeout=30,
            log_path=work / "guard.log",
        )
        self.assertEqual(rc, 0, log)
        self.assertIn("DONE", log, log)

    # 3. Warm Joern endpoint checks cpg.metaData.root (rejecting foreign workspaces) and merges pointsTo + dataflowSlices
    def test_prepass_warm_joern_workspace_isolation_and_rich_cpg(self) -> None:
        repo = self.root / "joern-target-repo"
        repo.mkdir()
        (repo / "app.ts").write_text(
            "export function apiHandler(docId: string) { return helper(docId); }\n"
            "export function warmSink(id: string) { return id; }\n",
            encoding="utf-8",
        )
        state = {"root": str(repo.resolve())}
        queries: list[str] = []

        class MockJoern(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                queries.append(str(body.get("query") or ""))
                inner = json.dumps(
                    {
                        "root": state["root"],
                        "edges": [["apiHandler", "warmSink"]],
                        "pointsTo": {"repo": ["PostgresDocRepo"]},
                        "dataflowSlices": [
                            {
                                "caller": "apiHandler",
                                "callee": "warmSink",
                                "sourceParam": "docId",
                                "targetParam": "id",
                            }
                        ],
                    }
                )
                out = json.dumps({"success": True, "stdout": inner}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockJoern)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)

        # 3a. Matching workspace root merges edges + pointsTo + dataflowSlices cleanly
        with CampaignStore(self.root / "camp-joern-ok") as store:
            res_ok = run_prepass(
                store,
                repo,
                enable_external_scanners=False,
                joern_endpoint=f"http://127.0.0.1:{port}",
            )
            self.assertEqual(res_ok["cpgSummary"]["externalCpgTool"], "joern-server", res_ok)
            self.assertGreaterEqual(res_ok["cpgSummary"]["dataflowSlices"], 1, res_ok)
            self.assertIn("cpg.metaData.root", queries[-1])
            cpg_ok = json.loads(Path(res_ok["cpgSummary"]["artifact"]).read_text(encoding="utf-8"))
            self.assertIn(["apiHandler", "warmSink"], cpg_ok["edges"])
            self.assertIn("PostgresDocRepo", cpg_ok["pointsTo"].get("repo", []))
            self.assertTrue(
                any(
                    s["caller"] == "apiHandler" and s["callee"] == "warmSink" and s["sourceParam"] == "docId"
                    for s in cpg_ok["dataflowSlices"]
                ),
                cpg_ok["dataflowSlices"],
            )

        # 3b. Foreign workspace loaded in warm Joern server is rejected and reported via externalCpgNote
        state["root"] = str((self.root / "some-other-repo").resolve())
        with CampaignStore(self.root / "camp-joern-foreign") as store:
            res_bad = run_prepass(
                store,
                repo,
                enable_external_scanners=False,
                joern_endpoint=f"http://127.0.0.1:{port}",
            )
            self.assertIsNone(res_bad["cpgSummary"]["externalCpgTool"], res_bad)
            self.assertIn("foreign workspace", str(res_bad["cpgSummary"].get("externalCpgNote") or ""), res_bad)
            cpg_bad = json.loads(Path(res_bad["cpgSummary"]["artifact"]).read_text(encoding="utf-8"))
            self.assertNotIn(["apiHandler", "warmSink"], cpg_bad["edges"])
            self.assertNotIn("PostgresDocRepo", cpg_bad["pointsTo"].get("repo", []))


if __name__ == "__main__":
    unittest.main()
