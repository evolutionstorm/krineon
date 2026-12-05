from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.build_repair_loop import run_harness_repair_loop
from scripts.component_freeze import build_and_freeze
from scripts.harness_synthesizer import synthesize, write_supporting_files
from scripts.kernel_sandbox import normalize_recipe
from scripts.runtime_plane import ExecutionRuntime, docker_offline_runner
from scripts.static_analysis_pipeline import discover_compile_commands, discover_llvm_module


PROJECT = Path(__file__).resolve().parents[1]
KRINEON = PROJECT / "scripts" / "krineon"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class P1BuildAndRepairLoopTests(unittest.TestCase):
    @unittest.skipUnless(
        shutil.which("cmake")
        and shutil.which("clang++")
        and shutil.which("llvm-link")
        and shutil.which("llvm-nm"),
        "cmake, clang++, llvm-link, and llvm-nm are required",
    )
    def test_cmake_multifile_build_exports_compile_commands_libs_and_bitcode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            proj = base / "proto-lib"
            (proj / "include" / "proto").mkdir(parents=True)
            (proj / "src").mkdir(parents=True)
            (proj / "include" / "proto" / "decoder.h").write_text(
                "#pragma once\n#include <cstddef>\n#include <cstdint>\n"
                "int decode_packet(const uint8_t* data, size_t len);\n",
                encoding="utf-8",
            )
            (proj / "src" / "decoder.cc").write_text(
                '#include "proto/decoder.h"\n'
                "int decode_packet(const uint8_t* data, size_t len) {\n"
                "  if (len < 4) return -1;\n"
                "  return data[0] + data[3];\n"
                "}\n",
                encoding="utf-8",
            )
            (proj / "src" / "cli.cc").write_text(
                '#include "proto/decoder.h"\n'
                "int main() {\n"
                "  uint8_t sample[4] = {1, 2, 3, 4};\n"
                "  return decode_packet(sample, 4) == 5 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            (proj / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.16)\n"
                "project(proto CXX)\n"
                "add_library(protodec STATIC src/decoder.cc)\n"
                "target_include_directories(protodec PUBLIC include)\n"
                "add_executable(proto-cli src/cli.cc)\n"
                "target_link_libraries(proto-cli PRIVATE protodec)\n",
                encoding="utf-8",
            )

            campaign = base / "campaign"
            subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(campaign),
                    "quickstart",
                    "--repo",
                    "https://example.invalid/proto",
                    "--commit",
                    "c" * 40,
                    "--confirm-local-lab",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            built = subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(campaign),
                    "build",
                    "--source",
                    str(proj),
                    "--name",
                    "proto-cli",
                    "--target",
                    "proto-cli",
                    "--extract-bitcode",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(built.returncode, 0, built.stderr)
            payload = json.loads(built.stdout)
            manifest = payload["manifest"]
            self.assertEqual(manifest["buildSystem"], "cmake")
            self.assertEqual(manifest["sanitizers"], {"address": True, "undefined": True})
            self.assertTrue(manifest["libraries"])
            self.assertEqual(manifest["bitcode"]["status"], "completed")
            self.assertGreaterEqual(manifest["bitcode"]["unitCount"], 1)
            self.assertTrue(manifest["bitcode"]["excludedEntryUnits"])

            bc_mod, reason = discover_llvm_module(proj, None, campaign_root=campaign)
            self.assertIsNone(reason)
            self.assertIsNotNone(bc_mod)
            self.assertTrue(bc_mod.name.endswith("module.bc"))
            cc_db = discover_compile_commands(proj, campaign_root=campaign)
            self.assertIsNotNone(cc_db)
            self.assertGreaterEqual(len(json.loads(cc_db.read_text())), 2)

    @unittest.skipUnless(
        shutil.which("make")
        and shutil.which("clang")
        and shutil.which("llvm-link")
        and shutil.which("llvm-nm"),
        "make, clang, llvm-link, and llvm-nm are required",
    )
    def test_makefile_build_intercepts_compile_commands_without_bear(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            proj = base / "c-make-proj"
            proj.mkdir()
            (proj / "util.h").write_text("int compute_crc(const char* s, int n);\n", encoding="utf-8")
            (proj / "util.c").write_text(
                '#include "util.h"\nint compute_crc(const char* s, int n) { return n > 0 ? s[0] : 0; }\n',
                encoding="utf-8",
            )
            (proj / "main.c").write_text(
                '#include "util.h"\nint main(void) { return compute_crc("ok", 2) == 0; }\n',
                encoding="utf-8",
            )
            (proj / "Makefile").write_text(
                "CC ?= cc\n"
                "all: tool\n"
                "util.o: util.c util.h\n\t$(CC) -c util.c -o util.o\n"
                "main.o: main.c util.h\n\t$(CC) -c main.c -o main.o\n"
                "tool: util.o main.o\n\t$(CC) $(KRINEON_INJECT_FLAGS) util.o main.o -o tool\n",
                encoding="utf-8",
            )
            out = base / "frozen-make"
            manifest = build_and_freeze(
                {"name": "tool", "buildSystem": "make"},
                proj,
                out,
                extract_bitcode=True,
            )
            self.assertEqual(manifest["buildSystem"], "make")
            cc_entries = json.loads((out / "compile_commands.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cc_entries), 2)
            self.assertEqual(manifest["bitcode"]["status"], "completed")

    @unittest.skipUnless(
        shutil.which("clang++") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"),
        "clang++, llvm-profdata, and llvm-cov are required",
    )
    def test_iterative_harness_repair_fixes_headers_namespaces_signatures_linking_and_magic_barrier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "target-repo"
            (repo / "include" / "deep").mkdir(parents=True)
            (repo / "src").mkdir(parents=True)

            hdr = repo / "include" / "deep" / "packet_parser.h"
            hdr.write_text(
                "#pragma once\n"
                "#include <cstddef>\n"
                "#include <cstdint>\n"
                "namespace krn {\n"
                "namespace net {\n"
                "uint32_t compute_tag(const char* buf, size_t len);\n"
                "int parse_frame(const char* buf, size_t len, uint32_t flags);\n"
                "}  // namespace net\n"
                "}  // namespace krn\n",
                encoding="utf-8",
            )
            impl_helper = repo / "src" / "crc_helper.cc"
            impl_helper.write_text(
                '#include "packet_parser.h"\n'
                "namespace krn { namespace net {\n"
                "uint32_t compute_tag(const char* buf, size_t len) {\n"
                "  uint32_t h = 2166136261u;\n"
                "  for (size_t i = 0; i < len; ++i) h = (h ^ static_cast<uint8_t>(buf[i])) * 16777619u;\n"
                "  return h;\n"
                "}\n"
                "}}  // namespace krn::net\n",
                encoding="utf-8",
            )
            impl_parser = repo / "src" / "packet_parser.cc"
            impl_parser.write_text(
                '#include "packet_parser.h"\n'
                "#include <cstring>\n"
                "namespace krn { namespace net {\n"
                "int parse_frame(const char* buf, size_t len, uint32_t flags) {\n"
                '  if (len < 8 || std::memcmp(buf, "KRN1", 4) != 0) {\n'
                "    return -1;\n"
                "  }\n"
                "  uint32_t tag = compute_tag(buf + 4, len - 4);\n"
                "  if ((flags & 1u) != 0 && buf[4] == 'X') {\n"
                "    return static_cast<int>(tag & 0xff);\n"
                "  }\n"
                "  return 1;\n"
                "}\n"
                "}}  // namespace krn::net\n",
                encoding="utf-8",
            )

            out_dir = base / "harness-out"
            out_dir.mkdir(parents=True)
            broken_harness = out_dir / "harness.cc"
            # Intentionally broken on 4 axes:
            # 1. 'packet_parser.h' not on include path
            # 2. unqualified `parse_frame` instead of `krn::net::parse_frame`
            # 3. wrong signature `parse_frame(data)` (1 arg instead of 3 typed args)
            # 4. unlinked implementation files (`packet_parser.cc` + `crc_helper.cc`)
            broken_harness.write_text(
                '#include <cstddef>\n#include <cstdint>\n#include "packet_parser.h"\n\n'
                'extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {\n'
                "  (void)size;\n"
                "  parse_frame(data);\n"
                "  return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            candidate = {
                "schemaVersion": 1,
                "id": "broken-frame-parser",
                "source": {"path": "src/packet_parser.cc", "sha256": sha256(impl_parser), "line": 4},
            }
            spec = {"schemaVersion": 1, "kind": "libfuzzer-fdp"}
            ledger = run_harness_repair_loop(
                harness_path=broken_harness,
                source_root=repo,
                output_dir=out_dir,
                candidate=candidate,
                spec=spec,
                max_iterations=6,
            )
            self.assertTrue(ledger["compileVerified"], json.dumps(ledger, indent=2))
            self.assertGreater(ledger["iterationsUsed"], 1)
            self.assertIsNotNone(ledger["finalBinary"])
            self.assertTrue(ledger["plateauRepairs"])
            self.assertIsNotNone(ledger["coverageBefore"])
            self.assertIsNotNone(ledger["coverageAfter"])
            self.assertGreater(
                ledger["coverageAfter"]["coveredBranches"],
                ledger["coverageBefore"]["coveredBranches"],
            )

    @unittest.skipUnless(shutil.which("clang++"), "clang++ is required")
    def test_auto_abi_discovery_across_fdp_class_cargo_fuzzilli_and_syzkaller(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)

            # 1. Stateful C++ class auto-discovery + real clang++ compile
            cpp_root = base / "cpp-stateful"
            cpp_root.mkdir()
            stateful_hdr = cpp_root / "session_machine.h"
            stateful_hdr.write_text(
                "#pragma once\n#include <cstddef>\n#include <cstdint>\n#include <string>\n"
                "namespace auth {\n"
                "class SessionMachine {\n"
                " public:\n"
                "  void Begin(const std::string& user, uint32_t epoch) { state_ = epoch + user.size(); }\n"
                "  int Feed(const uint8_t* bytes, size_t n, bool flush) { return flush ? static_cast<int>(state_ + n) : 0; }\n"
                "  void Reset() { state_ = 0; }\n"
                " private:\n"
                "  size_t state_ = 0;\n"
                "};\n"
                "}\n",
                encoding="utf-8",
            )
            cand_cpp = {
                "schemaVersion": 1,
                "id": "stateful-session",
                "source": {"path": "session_machine.h", "sha256": sha256(stateful_hdr), "line": 1},
            }
            rendered_cpp, manifest_cpp = synthesize(
                cand_cpp,
                {"schemaVersion": 1, "kind": "libfuzzer-fdp", "class": "SessionMachine"},
                cpp_root,
            )
            self.assertTrue(manifest_cpp["abiInferred"])
            self.assertIn("auth::SessionMachine instance", rendered_cpp)
            self.assertIn("instance.Begin(", rendered_cpp)
            self.assertIn("instance.Feed(", rendered_cpp)
            cpp_harness = cpp_root / "harness.cc"
            cpp_harness.write_text(rendered_cpp, encoding="utf-8")
            compiled = subprocess.run(
                ["clang++", "-std=c++17", "-fsanitize=fuzzer,address", str(cpp_harness), "-o", str(cpp_root / "fuzz")],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)

            # 2. Rust cargo-fuzz auto-discovery
            rs_root = base / "rust-crate"
            (rs_root / "src").mkdir(parents=True)
            (rs_root / "Cargo.toml").write_text(
                '[package]\nname = "wire-frame"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            rs_lib = rs_root / "src" / "lib.rs"
            rs_lib.write_text(
                "pub fn parse_wire(payload: &[u8], flags: u16) -> usize { payload.len() + (flags as usize) }\n",
                encoding="utf-8",
            )
            rendered_rs, manifest_rs = synthesize(
                {"schemaVersion": 1, "id": "rs-wire", "source": {"path": "src/lib.rs", "sha256": sha256(rs_lib), "line": 1}},
                {"schemaVersion": 1, "kind": "cargo-fuzz", "function": "parse_wire"},
                rs_root,
            )
            self.assertTrue(manifest_rs["abiInferred"])
            self.assertIn("arbitrary::Unstructured", rendered_rs)
            self.assertIn("wire_frame::parse_wire", rendered_rs)
            rs_out = rs_root / "fuzz"
            rs_out.mkdir()
            write_supporting_files("cargo-fuzz", manifest_rs["adapter"], rs_out)
            self.assertTrue((rs_out / "Cargo.toml").is_file())

            # 3. Fuzzilli profile auto-discovery
            js_root = base / "js-engine"
            js_root.mkdir()
            js_src = js_root / "bindings.js"
            js_src.write_text(
                "class StreamPipe { transformChunk(x) { return x; } detachBuffer(y) { return y; } }\n",
                encoding="utf-8",
            )
            rendered_fz, manifest_fz = synthesize(
                {"schemaVersion": 1, "id": "fz", "source": {"path": "bindings.js", "sha256": sha256(js_src), "line": 1}},
                {"schemaVersion": 1, "kind": "fuzzilli-profile", "name": "StreamPipeFuzzer"},
                js_root,
            )
            self.assertTrue(manifest_fz["abiInferred"])
            self.assertIn("CodeGenerator(\"StreamPipeFuzzerGenerator\"", rendered_fz)
            self.assertIn("StreamPipe", rendered_fz)

            # 4. Syzkaller syzlang + kernel_sandbox sharedArtifacts
            k_root = base / "kernel-drv"
            k_root.mkdir()
            k_src = k_root / "krn_Reset_dev.c"
            k_src.write_text(
                '#include <linux/ioctl.h>\n'
                "struct krn_req { uint32_t cmd; uint64_t user_ptr; uint8_t tag[16]; };\n"
                "#define KRN_IOC_RESET _IO('K', 1)\n"
                "#define KRN_IOC_SUBMIT _IOWR('K', 2, struct krn_req)\n"
                'static const char* dev_path = "/dev/krn_reset";\n',
                encoding="utf-8",
            )
            rendered_syz, manifest_syz = synthesize(
                {"schemaVersion": 1, "id": "ksyz", "source": {"path": "krn_Reset_dev.c", "sha256": sha256(k_src), "line": 1}},
                {"schemaVersion": 1, "kind": "syzkaller-syzlang"},
                k_root,
            )
            self.assertTrue(manifest_syz["abiInferred"])
            self.assertIn('openat$krn_reset', rendered_syz)
            self.assertIn("ioctl$KRN_IOC_SUBMIT", rendered_syz)
            self.assertIn("krn_req {", rendered_syz)
            syz_out = k_root / "syz-out"
            syz_out.mkdir()
            write_supporting_files("syzkaller-syzlang", manifest_syz["adapter"], syz_out)
            self.assertTrue((syz_out / "kernel_repro.c").is_file())

    def test_runtime_plane_supports_docker_build_volumes_local_build_and_kernel_shared_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "campaign"
            ws = root / "worktrees" / "b1"
            ws.mkdir(parents=True)
            (root / "campaign.json").write_text(
                json.dumps({"schemaVersion": 1, "mode": "local-lab", "authorization": {"confirmed": True}}) + "\n",
                encoding="utf-8",
            )
            script = ws / "build_step.py"
            script.write_text(
                "#!/usr/bin/env python3\nimport os, pathlib\n"
                "b = pathlib.Path(os.environ['KRINEON_BUILD_DIR']) / 'cached.txt'\n"
                "b.write_text('cached-object')\n"
                "e = pathlib.Path(os.environ['KRINEON_EVIDENCE_DIR']) / 'built.txt'\n"
                "e.write_text(b.read_text())\n"
                "print('LOCAL_BUILD_OK')\n",
                encoding="utf-8",
            )
            script.chmod(0o755)

            runtime = ExecutionRuntime(root)
            try:
                runtime.store.create_session(
                    session_id="sb1",
                    task_id="tb1",
                    worker_id="wb1",
                    agent_identity="ab1",
                    provider="codex",
                    model="m1",
                )
                res = runtime.run(
                    {
                        "schemaVersion": 1,
                        "tier": "explore",
                        "recipeId": "local-build-r1",
                        "taskId": "tb1",
                        "workerId": "wb1",
                        "sessionId": "sb1",
                        "workspace": "worktrees/b1",
                        "command": [sys.executable, "/workspace/build_step.py"],
                        "environment": {},
                        "sandbox": {
                            "mode": "local-build",
                            "buildVolume": "vol-1",
                            "cacheMounts": [{"name": "ccache"}, {"name": "cargo"}],
                            "timeoutSeconds": 30,
                            "memoryMb": 512,
                            "cpus": 1,
                            "pids": 64,
                        },
                        "network": {"mode": "none"},
                        "targetHashes": {"build_step.py": sha256(script)},
                        "assertions": {"exitCode": 0, "stdoutContains": ["LOCAL_BUILD_OK"]},
                        "alternateObserver": None,
                    }
                )
                self.assertEqual(res["state"], "passed")
                self.assertEqual(res["outputArtifacts"][0]["path"], "built.txt")
                self.assertTrue((root / "evidence" / "runtime" / "build-volumes" / "vol-1" / "cached.txt").is_file())
            finally:
                runtime.close()

            # Verify docker-build mounts /build and /cache/ccache
            captured_cmd: list[list[str]] = []

            def fake_run(cmd, **_kwargs):
                captured_cmd.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, b"ok", b"")

            with mock.patch("scripts.runtime_plane.shutil.which", return_value="/usr/bin/docker"), mock.patch(
                "scripts.runtime_plane.subprocess.run", side_effect=fake_run
            ):
                docker_offline_runner(
                    {
                        "command": ["cmake", "-B", "/build"],
                        "environment": {},
                        "sandbox": {
                            "mode": "docker-build",
                            "image": "builder@sha256:" + "e" * 64,
                            "buildVolume": "cmake-vol",
                            "cacheMounts": [{"name": "ccache", "source": "evidence/runtime/caches/ccache", "readOnly": False}],
                            "timeoutSeconds": 60,
                            "memoryMb": 1024,
                            "cpus": 2,
                            "pids": 128,
                        },
                    },
                    ws,
                    root / "evidence" / "out",
                )
            joined = " ".join(captured_cmd[0])
            self.assertIn("dst=/build", joined)
            self.assertIn("dst=/cache/ccache", joined)

            # Verify kernel_sandbox normalize_recipe accepts sharedArtifacts + standalone syzkaller
            base_img = root / "base.img"
            base_img.write_bytes(b"img")
            repro_bin = root / "repro"
            repro_bin.write_bytes(b"\x7fELF")
            qemu_mock = root / "qemu-bin"
            qimg_mock = root / "qimg-bin"
            syz_mock = root / "syz-bin"
            for p in (qemu_mock, qimg_mock, syz_mock):
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o700)
            syz_cfg = root / "syz.cfg"
            syz_cfg.write_text(json.dumps({"target": "linux/amd64"}) + "\n", encoding="utf-8")
            norm_k = normalize_recipe(
                root,
                {
                    "schemaVersion": 1,
                    "recipeId": "k-p1",
                    "baseImage": "base.img",
                    "baseImageSha256": sha256(base_img),
                    "baseFormat": "raw",
                    "qemu": str(qemu_mock),
                    "qemuSha256": sha256(qemu_mock),
                    "qemuImg": str(qimg_mock),
                    "qemuImgSha256": sha256(qimg_mock),
                    "resources": {"memoryMb": 1024, "cpus": 2, "timeoutSeconds": 120},
                    "serial": {"readyRegex": "READY", "steps": []},
                    "sharedArtifacts": [{"path": "repro", "sha256": sha256(repro_bin)}],
                    "syzkaller": {
                        "binary": "syz-bin",
                        "binarySha256": sha256(syz_mock),
                        "config": "syz.cfg",
                        "configSha256": sha256(syz_cfg),
                        "durationSeconds": 60,
                        "procs": 2,
                    },
                },
            )
            self.assertEqual(norm_k["syzkaller"]["mode"], "standalone")
            self.assertEqual(norm_k["sharedArtifacts"][0]["path"], "repro")

    @unittest.skipUnless(shutil.which("clang++"), "clang++ is required")
    def test_krineon_cli_synthesize_harness_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repo = base / "cli-target"
            repo.mkdir()
            (repo / "codec.h").write_text(
                "#pragma once\n#include <cstddef>\n#include <cstdint>\n"
                "int decode_chunk(const uint8_t* ptr, size_t n, bool validate);\n",
                encoding="utf-8",
            )
            (repo / "codec.cc").write_text(
                '#include "codec.h"\n'
                "int decode_chunk(const uint8_t* ptr, size_t n, bool validate) {\n"
                "  if (!validate || n < 2) return 0;\n"
                "  return ptr[0] ^ ptr[1];\n"
                "}\n",
                encoding="utf-8",
            )
            campaign = base / "campaign"
            subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(campaign),
                    "quickstart",
                    "--repo",
                    "https://example.invalid/codec",
                    "--commit",
                    "f" * 40,
                    "--confirm-local-lab",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            synth = subprocess.run(
                [
                    sys.executable,
                    str(KRINEON),
                    "--campaign",
                    str(campaign),
                    "synthesize-harness",
                    "--source-root",
                    str(repo),
                    "--source-file",
                    "codec.cc",
                    "--function",
                    "decode_chunk",
                    "--kind",
                    "libfuzzer-fdp",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(synth.returncode, 0, synth.stderr)
            out = json.loads(synth.stdout)
            self.assertTrue(out["manifest"]["abiInferred"])
            self.assertTrue(out["repair"]["compileVerified"])
            self.assertIsNotNone(out["repair"]["finalBinary"])


if __name__ == "__main__":
    unittest.main()
