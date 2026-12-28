"""v1.7.1 capability tests covering residual sharp-edge fixes:
1. Durable source-rebuilding Rust cargo-fuzz harness TargetSpec (and durable binary fallback) surviving /tmp cleanup.
2. Shared-memory TORC (trace-cmp* + weak-hook memcmp/strncmp/strcmp) bridging across fork() under KRINEON_FORK_ISOLATE=1.
3. Warm Joern HTTP endpoint (--joern-endpoint / KRINEON_JOERN_ENDPOINT) and non-silent cold-timeout diagnostics in prepass.
4. Direct C posix_memalign, aligned_alloc, and valloc fault injection under --fault-inject without double-counting C++17 new.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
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
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.prepass import run_prepass
from krineon.discovery.rust_fuzz import RustHunt, RustTarget, RustTools
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore


class V171CapabilitiesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    # 1. Durable source-rebuilding Rust harness-only TargetSpec + post-cleanup re-verify
    def test_rust_harness_spec_rebuilds_from_source_and_survives_tmp_cleanup(self) -> None:
        crate = self.root / "rs-v171"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "demo_v171"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (crate / "src" / "lib.rs").write_text(
            "pub fn parse_blob(data: &[u8]) -> usize { data.len() }\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-rs171")
        lib_spec = TargetSpec(
            spec_id="v171-rust-lib",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(crate),
            revision="1" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("true",),
            benign_baseline=b"",
        )
        kernel.registry.register(lib_spec)

        ephemeral_work = self.root / "ephemeral-hunt-tmp"
        ephemeral_work.mkdir()
        with CampaignStore(self.root / "camp-rs171") as store:
            hunt = RustHunt(store, kernel, lib_spec, ephemeral_work, RustTools("cargo", "/usr/bin", "nightly"))
            self.assertTrue(hunt.targets)
            tgt = hunt.targets[0]

            # 1a. Source-rebuilding spec embeds fuzz_targets/<name>.rs + Cargo.toml and invokes cargo fuzz build on {src}
            src_spec = hunt.build_rust_harness_spec(tgt, force_source_build=True)
            self.assertIsNotNone(src_spec)
            assert src_spec is not None
            self.assertTrue(src_spec.metadata["harness"]["rebuildsFromSource"])
            joined = " ".join(src_spec.build_command)
            self.assertIn("cargo", joined)
            self.assertIn("fuzz build", joined)
            self.assertNotIn(str(ephemeral_work), joined)
            # Positional args: [..., "{src}", "{out}", fuzz_dir, target_name, rs_b64, toml_b64, ...]
            rs_decoded = base64.b64decode(src_spec.build_command[8]).decode("utf-8")
            toml_decoded = base64.b64decode(src_spec.build_command[9]).decode("utf-8")
            self.assertIn("fuzz_target!", rs_decoded)
            self.assertIn("libfuzzer-sys", toml_decoded)

            # 1b. Prebuilt binary fallback persists binary inside kernel.state_dir/harnesses and survives work_dir deletion
            if shutil.which("clang"):
                h_src = ephemeral_work / "h.c"
                h_src.write_text(
                    "#include <stdio.h>\n#include <stdlib.h>\n"
                    "int main(int argc, char **argv) {\n"
                    "    if (argc < 2) return 0;\n"
                    "    FILE *f = fopen(argv[argc - 1], \"rb\"); if (!f) return 0;\n"
                    "    unsigned char b[8]; size_t n = fread(b, 1, sizeof(b), f); fclose(f);\n"
                    "    if (n >= 4 && b[0] == 0xAA) { char *p = malloc(4); free(p); return p[0]; }\n"
                    "    return 0;\n"
                    "}\n",
                    encoding="utf-8",
                )
                ephemeral_bin = ephemeral_work / "ephemeral_fuzz_bin"
                subprocess.run(["clang", "-O1", "-g", "-fsanitize=address", str(h_src), "-o", str(ephemeral_bin)], check=True)
                hunt_fb = RustHunt(store, kernel, lib_spec, ephemeral_work / "fb", RustTools("cargo", "", "nightly"))
                verdict = hunt_fb._promote_memory_fault(
                    RustTarget("krineon-fuzz", "parse_blob"),
                    "AddressSanitizer: heap-use-after-free",
                    b"\xaa\x01\x02\x03",
                    harness_binary=ephemeral_bin,
                )
                self.assertIsNotNone(verdict)
                assert verdict is not None
                spec_id = verdict["specId"]
                # Delete the entire ephemeral hunt directory and re-verify post-hunt!
                shutil.rmtree(ephemeral_work)
                self.assertFalse(ephemeral_bin.exists())
                post_hunt = kernel.verify(spec_id, OracleId.ASAN_FAULT, b"\xaa\x01\x02\x03", repetitions=1, require_sandbox=False)
                self.assertEqual(post_hunt.status, VerdictStatus.CONFIRMED, post_hunt.to_dict())

    # 2. KRINEON_FORK_ISOLATE=1 bridges BOTH trace-cmp4 (TORC4) and memcmp (TORCW) across fork()
    @unittest.skipUnless(shutil.which("clang") and shutil.which("clang++"), "clang/clang++ required")
    def test_fork_isolate_bridges_torc_cmp_and_memcmp_across_fork(self) -> None:
        # 2a. 32-bit integer compare (trace_const_cmp4 -> TORC4 across fork)
        src_i = self.root / "fork-torc-int"
        src_i.mkdir()
        (src_i / "main.c").write_text(
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "static int g_runs = 0;\n"
            "int main(void) {\n"
            "    unsigned char b[32];\n"
            "    size_t n = fread(b, 1, sizeof(b), stdin);\n"
            "    if (++g_runs >= 2) abort(); /* requires KRINEON_FORK_ISOLATE=1 */\n"
            "    if (n < 4) return 0;\n"
            "    uint32_t magic = 0;\n"
            "    memcpy(&magic, b, 4);\n"
            "    if (magic == 0x4B52494Eu) {\n"
            "        char *p = (char *)malloc(4); free(p); return p[0];\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        # 2b. 10-byte memcmp (80 bits, __wrap_memcmp -> __sanitizer_weak_hook_memcmp TORCW across fork)
        src_m = self.root / "fork-torc-mem"
        src_m.mkdir()
        (src_m / "main.c").write_text(
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "static int g_runs = 0;\n"
            "int main(void) {\n"
            "    unsigned char b[32];\n"
            "    size_t n = fread(b, 1, sizeof(b), stdin);\n"
            "    if (++g_runs >= 2) abort(); /* requires KRINEON_FORK_ISOLATE=1 */\n"
            "    if (n < 10) return 0;\n"
            "    if (memcmp(b, \"FORK_TORC!\", 10) == 0) {\n"
            "        char *p = (char *)malloc(4); free(p); return p[0];\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-torc")
        for tag, sdir, seed_bytes, needle, vp, max_runs in (
            ("int", src_i, b"AAAA", b"NIRK", 0, 5000),
            ("mem", src_m, b"AAAAAAAAAA", b"FORK_TORC!", 1, 2500),
        ):
            spec = TargetSpec(
                spec_id=f"v171-fork-torc-{tag}",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(sdir),
                revision="2" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
                benign_baseline=seed_bytes,
            )
            kernel.registry.register(spec)
            work = self.root / f"torc-work-{tag}"
            fb = build_fuzzer(spec, kernel, OracleId.ASAN_FAULT, work)
            self.assertIsNotNone(fb.binary, fb.reasons)
            assert fb.binary is not None
            corpus = self.root / f"torc-corpus-{tag}"
            corpus.mkdir()
            (corpus / "s0").write_bytes(seed_bytes)
            crashes = self.root / f"torc-crashes-{tag}"
            crashes.mkdir()
            rc, log = run_group(
                [
                    str(fb.binary),
                    str(corpus),
                    f"-artifact_prefix={crashes}/",
                    "-seed=1",
                    f"-use_value_profile={vp}",
                    "-max_len=16",
                    f"-runs={max_runs}",
                ],
                cwd=work,
                env=fuzz_env(work, fork_isolate=True),
                timeout=30,
                log_path=work / "torc.log",
            )
            self.assertNotEqual(rc, 0, f"{tag}: {log}")
            crash_files = list(crashes.glob("crash-*"))
            self.assertTrue(crash_files, f"{tag}: {log}")
            self.assertIn(needle, crash_files[0].read_bytes(), f"{tag}: {crash_files[0].read_bytes()!r}")

    # 3. Warm Joern endpoint (--joern-endpoint) enriches prepass CPG fast + cold timeout emits diagnostic note
    def test_prepass_warm_joern_endpoint_and_cold_timeout_note(self) -> None:
        received: list[dict[str, str]] = []

        class MockJoern(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                received.append(body)
                out = json.dumps(
                    {"success": True, "stdout": '{"edges":[["apiHandler","warmJoernSink"]]}'}
                ).encode("utf-8")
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

        repo = self.root / "joern-repo"
        repo.mkdir()
        (repo / "app.ts").write_text(
            "export function apiHandler(id: string) { return helper(id); }\n"
            "export function warmJoernSink(id: string) { return id; }\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "camp-joern") as store:
            res = run_prepass(
                store,
                repo,
                enable_external_scanners=False,
                joern_endpoint=f"http://127.0.0.1:{port}",
            )
            self.assertEqual(res["cpgSummary"]["externalCpgTool"], "joern-server", res)
            self.assertTrue(received)
            cpg_doc = json.loads(Path(res["cpgSummary"]["artifact"]).read_text(encoding="utf-8"))
            self.assertIn(["apiHandler", "warmJoernSink"], cpg_doc["edges"])

        # 3b. Cold joern timeout surfaces a diagnostic externalCpgNote instead of silent swallowing
        fake_bin = self.root / "fake-joern-bin"
        fake_bin.mkdir()
        for name in ("joern-parse", "joern"):
            p = fake_bin / name
            p.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{fake_bin}:{old_path}"
        try:
            with CampaignStore(self.root / "camp-joern-cold") as store:
                res_cold = run_prepass(
                    store,
                    repo,
                    enable_external_scanners=True,
                    external_cpg_timeout=1.0,
                )
            note = str(res_cold["cpgSummary"].get("externalCpgNote") or "")
            self.assertIn("KRINEON_JOERN_ENDPOINT", note, res_cold["cpgSummary"])
        finally:
            os.environ["PATH"] = old_path

    # 4. Direct C posix_memalign, aligned_alloc, and valloc fault injection under --fault-inject
    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_fault_inject_wraps_posix_memalign_aligned_alloc_and_valloc(self) -> None:
        lib = self.root / "aligned-c-lib"
        lib.mkdir()
        (lib / "aligned_api.h").write_text(
            "#pragma once\n"
            "typedef struct AlignedCtx AlignedCtx;\n"
            "AlignedCtx *aligned_ctx_new(void);\n"
            "void aligned_ctx_free(AlignedCtx *ctx);\n"
            "int aligned_use_pm(AlignedCtx *ctx);\n"
            "int aligned_use_aa(AlignedCtx *ctx);\n"
            "int aligned_use_va(AlignedCtx *ctx);\n",
            encoding="utf-8",
        )
        (lib / "aligned_api.c").write_text(
            "#define _POSIX_C_SOURCE 200809L\n"
            "#define _DEFAULT_SOURCE\n"
            '#include "aligned_api.h"\n'
            "#include <stdlib.h>\n"
            "struct AlignedCtx { int *buf; };\n"
            "AlignedCtx *aligned_ctx_new(void) {\n"
            "    AlignedCtx *c = (AlignedCtx *)calloc(1, sizeof(*c));\n"
            "    if (!c) return NULL;\n"
            "    c->buf = (int *)malloc(sizeof(int) * 4);\n"
            "    if (!c->buf) { free(c); return NULL; }\n"
            "    c->buf[0] = 7;\n"
            "    return c;\n"
            "}\n"
            "void aligned_ctx_free(AlignedCtx *ctx) { if (!ctx) return; free(ctx->buf); free(ctx); }\n"
            "int aligned_use_pm(AlignedCtx *ctx) {\n"
            "    if (!ctx) return 0;\n"
            "    void *p = NULL;\n"
            "    (void)posix_memalign(&p, 64, 128);\n"
            "    /* Bug: ignores ENOMEM and dereferences p! */\n"
            "    int v = ((int *)p)[0];\n"
            "    free(p);\n"
            "    return v;\n"
            "}\n"
            "int aligned_use_aa(AlignedCtx *ctx) {\n"
            "    if (!ctx) return 0;\n"
            "    int *p = (int *)aligned_alloc(64, 128);\n"
            "    /* Bug: ignores NULL and dereferences p! */\n"
            "    int v = p[0];\n"
            "    free(p);\n"
            "    return v;\n"
            "}\n"
            "int aligned_use_va(AlignedCtx *ctx) {\n"
            "    if (!ctx) return 0;\n"
            "    int *p = (int *)valloc(128);\n"
            "    /* Bug: ignores NULL and dereferences p! */\n"
            "    int v = p[0];\n"
            "    free(p);\n"
            "    return v;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-aligned-c")
        gen = generate_library_targets(kernel, lib, revision="3" * 40, header="aligned_api.h", fault_inject=True)
        fault_sid = next((t["specId"] for t in gen["registered"] if t["function"].endswith("-fault")), None)
        self.assertIsNotNone(fault_sid, gen)
        assert fault_sid is not None
        spec = kernel.registry.get(fault_sid)
        joined_cmd = " ".join(spec.build_command)
        self.assertIn("-Wl,--wrap=posix_memalign", joined_cmd)
        self.assertIn("-Wl,--wrap=aligned_alloc", joined_cmd)
        self.assertIn("-Wl,--wrap=valloc", joined_cmd)

        # Sequence harness creates slot 0 (alloc #1=calloc, #2=malloc), then runs 1 op on slot 0.
        # Failing alloc #3 must trigger UBSAN_FAULT (null pointer dereference under ASan+UBSan) in ALL 3 aligned allocators!
        b64_src = spec.build_command[4]
        harness_c = base64.b64decode(b64_src).decode("utf-8")
        for fn_name in ("aligned_use_pm", "aligned_use_aa", "aligned_use_va"):
            idx = None
            for line in harness_c.splitlines():
                if f"{fn_name}(" in line and "case " in line:
                    idx = int(line.split("case ", 1)[1].split(":", 1)[0].strip())
                    break
            self.assertIsNotNone(idx, f"{fn_name} missing in fault harness:\n{harness_c}")
            assert idx is not None
            # byte 0 = 3 (fail alloc #3), byte 1 = op index, byte 2 = slot 0
            witness = bytes([3, idx, 0])
            rec = kernel.verify(fault_sid, OracleId.UBSAN_FAULT, witness, repetitions=1, require_sandbox=False)
            self.assertEqual(rec.status, VerdictStatus.CONFIRMED, f"{fn_name}: {rec.to_dict()}")


if __name__ == "__main__":
    unittest.main()
