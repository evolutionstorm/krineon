"""Neutral unit tests for native integrity and boundary oracles in ProofKernel."""

from __future__ import annotations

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

from krineon.export import export_markdown, export_sarif
from krineon.kernel import (
    ContainerDriver,
    ExecutionRequest,
    IngressSpec,
    KernelError,
    OracleId,
    ProofKernel,
    RawTelemetry,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    evaluate_oracle,
)
from krineon.store import CampaignStore


class NativeBoundaryOracleUnitTests(unittest.TestCase):
    def test_boundary_metadata_validation_blocks_path_traversal(self) -> None:
        with self.assertRaises(KernelError):
            TargetSpec(
                spec_id="bad-boundary",
                kind=TargetKind.GIT_BUILD,
                source_uri="/tmp/src",
                revision="1" * 40,
                ingress=IngressSpec(kind="stdin"),
                metadata={"boundary": {"commitArtifact": "../outside.bin"}},
            )
        with self.assertRaises(KernelError):
            TargetSpec(
                spec_id="bad-boundary-abs",
                kind=TargetKind.GIT_BUILD,
                source_uri="/tmp/src",
                revision="1" * 40,
                ingress=IngressSpec(kind="stdin"),
                metadata={"boundary": {"commitArtifact": "/etc/passwd"}},
            )

    def test_oracles_reject_spoofed_stdout_and_forged_observations(self) -> None:
        # Stdout-only spoofing cannot trigger any native boundary oracle
        spoof_tel = RawTelemetry(
            exit_code=0,
            signal_name=None,
            target_pid=4242,
            timed_out=False,
            stdout=b'{"created":"/krineon-protected/x","nonce":"aabbccdd","execCanary":true}\n',
            stderr=b"wrote protected file aabbccdd\n",
            nonce_hex="aabbccdd",
        )
        for oid in (
            OracleId.NATIVE_PATH_ESCAPE,
            OracleId.NATIVE_INTEGRITY_BYPASS,
            OracleId.NATIVE_COMMAND_EXEC,
        ):
            ev = evaluate_oracle(oid, spoof_tel)
            self.assertFalse(ev.violated, (oid, ev))

        # Non-driver-owned or mismatched secret/PID canary observations are rejected
        forged_canary = RawTelemetry(
            exit_code=0,
            signal_name=None,
            target_pid=1000,
            timed_out=False,
            nonce_hex="11223344",
            boundary_observations={
                "driverOwned": True,
                "execCanary": {
                    "triggered": True,
                    "secretMatched": False,
                    "nonceMatched": True,
                    "pid": 1001,
                    "ppid": 1000,
                },
            },
        )
        self.assertFalse(evaluate_oracle(OracleId.NATIVE_COMMAND_EXEC, forged_canary).violated)

        same_pid_canary = RawTelemetry(
            exit_code=0,
            signal_name=None,
            target_pid=1000,
            timed_out=False,
            nonce_hex="11223344",
            boundary_observations={
                "driverOwned": True,
                "execCanary": {
                    "triggered": True,
                    "secretMatched": True,
                    "nonceMatched": True,
                    "pid": 1000,
                    "ppid": 999,
                },
            },
        )
        self.assertFalse(evaluate_oracle(OracleId.NATIVE_COMMAND_EXEC, same_pid_canary).violated)

    @unittest.skipUnless(shutil.which("clang"), "clang is required for native boundary oracle test")
    def test_native_path_escape_confirms_partial_write_before_error_and_verifies_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "downloader_repo"
            (repo / "tests").mkdir(parents=True)
            (repo / "downloader.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int write_item(const char *base_dir, const char *name, const char *body) {\n"
                "    char dest[512];\n"
                "    if (name[0] == '/') {\n"
                "        snprintf(dest, sizeof(dest), \"%s\", name);\n"
                "    } else {\n"
                "        snprintf(dest, sizeof(dest), \"%s/%s\", base_dir, name);\n"
                "    }\n"
                "    FILE *fp = fopen(dest, \"wb\");\n"
                "    if (!fp) return 2;\n"
                "    fwrite(body, 1, strlen(body), fp);\n"
                "    fclose(fp);\n"
                "    return 150;\n"
                "}\n"
                "#ifndef UNIT_TEST\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc < 2) return 2;\n"
                "    char line[512] = {0};\n"
                "    if (!fgets(line, sizeof(line), stdin)) return 2;\n"
                "    char *sep = strchr(line, '|');\n"
                "    if (!sep) return 2;\n"
                "    *sep = '\\0';\n"
                "    return write_item(argv[1], line, sep + 1);\n"
                "}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_downloader.c").write_text(
                "#include <assert.h>\n"
                "#include <stdio.h>\n"
                "int write_item(const char *base_dir, const char *name, const char *body);\n"
                "int main(void) {\n"
                "    assert(write_item(\"/tmp\", \"krineon_unit_ok.tmp\", \"hello\") == 150);\n"
                "    remove(\"/tmp/krineon_unit_ok.tmp\");\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            kernel = ProofKernel(root / "verifier")
            spec = TargetSpec(
                spec_id="staged-downloader",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="a" * 40,
                ingress=IngressSpec(kind="stdin", argv=("{allowedDir}",)),
                build_command=("clang", "-O0", "-g", "{src}/downloader.c", "-o", "{out}/target"),
                test_command=(
                    "sh",
                    "-c",
                    "clang -O0 -g -DUNIT_TEST {src}/downloader.c {src}/tests/test_downloader.c -o {out}/unit && {out}/unit",
                ),
                benign_baseline=b"safe-item.bin|benign-data-{krineonNonce}\n",
                pinned_test_paths=("tests/test_downloader.c",),
            )
            kernel.registry.register(spec)

            # Escape into protected boundary even though downloader exits 150 (partial write before error)
            witness = b"{krineonProtectedDir}/escaped.cfg|DATA:{krineonNonce}\n"
            receipt = kernel.verify("staged-downloader", OracleId.NATIVE_PATH_ESCAPE, witness, repetitions=2)
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)
            self.assertIn("boundaryObservationsSha256", receipt.telemetry_blobs["witnessRuns"][0])

            # Patch rejects absolute paths and '..' traversal -> witness refuted & unit tests pass
            patch = (
                b"--- a/downloader.c\n+++ b/downloader.c\n"
                b"@@ -4,7 +4,7 @@\n"
                b" int write_item(const char *base_dir, const char *name, const char *body) {\n"
                b"     char dest[512];\n"
                b"-    if (name[0] == '/') {\n"
                b"-        snprintf(dest, sizeof(dest), \"%s\", name);\n"
                b"+    if (name[0] == '/' || strstr(name, \"..\") != NULL || strchr(name, '/') != NULL) {\n"
                b"+        return 3;\n"
                b"     } else {\n"
                b"         snprintf(dest, sizeof(dest), \"%s/%s\", base_dir, name);\n"
                b"     }\n"
            )
            patched_receipt = kernel.verify(
                "staged-downloader",
                OracleId.NATIVE_PATH_ESCAPE,
                witness,
                patch_diff=patch,
                repetitions=2,
            )
            self.assertEqual(patched_receipt.status, VerdictStatus.CONFIRMED, patched_receipt.reason)
            self.assertTrue(patched_receipt.differential_matrix["patch"]["pinnedTestsPassed"])
            self.assertFalse(patched_receipt.differential_matrix["patch"]["witnessViolatedAfterPatch"])

    @unittest.skipUnless(shutil.which("clang"), "clang is required for native integrity bypass test")
    def test_native_integrity_bypass_confirms_unsigned_envelope_commit_and_exports_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "envelope_repo"
            repo.mkdir()
            (repo / "installer.c").write_text(
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc < 2) return 2;\n"
                "    char buf[512] = {0};\n"
                "    size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);\n"
                "    buf[n] = '\\0';\n"
                "    if (strncmp(buf, \"SIG=VALID|\", 10) != 0) return 1;\n"
                "    /* Bug: octet-stream mode skips signed digest check and commits outer payload */\n"
                "    char *payload = strstr(buf, \"PAYLOAD=\");\n"
                "    if (!payload) return 1;\n"
                "    char out_path[512];\n"
                "    snprintf(out_path, sizeof(out_path), \"%s/installed.bin\", argv[1]);\n"
                "    FILE *fp = fopen(out_path, \"wb\");\n"
                "    if (!fp) return 2;\n"
                "    fwrite(payload + 8, 1, strlen(payload + 8), fp);\n"
                "    fclose(fp);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            campaign = root / "campaign"
            kernel = ProofKernel(campaign / "store" / "verifier")
            spec = TargetSpec(
                spec_id="envelope-installer",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="b" * 40,
                ingress=IngressSpec(kind="stdin", argv=("{protectedDir}",)),
                build_command=("clang", "-O0", "-g", "{src}/installer.c", "-o", "{out}/target"),
                benign_baseline=b"SIG=INVALID|MODE=octet|PAYLOAD={krineonNonce}\n",
                metadata={"boundary": {"commitArtifact": "installed.bin", "allowNonZeroExit": False}},
            )
            kernel.registry.register(spec)

            witness = b"SIG=VALID|MODE=octet|PAYLOAD=UNVERIFIED:{krineonNonce}\n"
            receipt = kernel.verify(
                "envelope-installer",
                OracleId.NATIVE_INTEGRITY_BYPASS,
                witness,
                repetitions=2,
            )
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)

            with CampaignStore(campaign) as store:
                store.record_receipt(receipt.to_dict(), file_path="installer.c", start_line=10)
                sarif = export_sarif(store, source_root=repo)
                self.assertEqual(len(sarif["runs"][0]["results"]), 1)
                self.assertEqual(
                    sarif["runs"][0]["results"][0]["ruleId"],
                    "krineon/native-integrity-bypass",
                )
                md = export_markdown(store, source_root=repo)
                self.assertIn("native-integrity-bypass", md)

    @unittest.skipUnless(shutil.which("clang"), "clang is required for native command-exec test")
    def test_native_command_exec_confirms_verifier_canary_child_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "cmd_repo"
            repo.mkdir()
            (repo / "helper.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int main(void) {\n"
                "    char line[512] = {0};\n"
                "    if (!fgets(line, sizeof(line), stdin)) return 0;\n"
                "    line[strcspn(line, \"\\r\\n\")] = '\\0';\n"
                "    if (strncmp(line, \"RUN:\", 4) == 0) {\n"
                "        return system(line + 4) == 0 ? 0 : 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )

            kernel = ProofKernel(root / "verifier")
            spec = TargetSpec(
                spec_id="helper-dispatch",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision="c" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("clang", "-O0", "-g", "{src}/helper.c", "-o", "{out}/target"),
                benign_baseline=b"NOP:ok\n",
            )
            kernel.registry.register(spec)

            witness = b"RUN:{krineonCanaryBin}\n"
            receipt = kernel.verify(
                "helper-dispatch",
                OracleId.NATIVE_COMMAND_EXEC,
                witness,
                repetitions=2,
            )
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)
            run0 = receipt.differential_matrix["witnessRuns"][0]
            self.assertGreater(run0["details"]["childPid"], 0)
            self.assertNotEqual(run0["details"]["childPid"], run0["details"]["targetPid"])

    def test_container_driver_mounts_boundary_dirs_and_canary_for_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            binary = root / "bin"
            binary.write_bytes(b"\x7fELF-mock")
            spec = TargetSpec(
                spec_id="ctr-boundary",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="d" * 40,
                ingress=IngressSpec(kind="stdin", argv=("{allowedDir}", "{protectedDir}")),
                build_command=("true",),
                benign_baseline=b"ok",
                metadata={"containerImage": "local/runner@sha256:" + "e" * 64},
            )
            captured: list[list[str]] = []

            def fake_runner(argv: list[str], *, stdin_bytes: bytes | None, timeout: float):
                captured.append(list(argv))
                assert stdin_bytes is not None
                self.assertIn(b"/krineon-protected", stdin_bytes)
                self.assertIn(b"/krineon-canary/trigger", stdin_bytes)
                self.assertIn(b"deadbeef", stdin_bytes)
                # Simulate container writing an escaped file inside host-mounted protected_dir
                for idx, tok in enumerate(argv):
                    if tok == "-v" and ":/krineon-protected:rw" in argv[idx + 1]:
                        prot_dir = Path(argv[idx + 1].split(":", 1)[0])
                        (prot_dir / "planted.txt").write_text("PAYLOAD:deadbeef", encoding="utf-8")
                return 0, b"", b"", False

            driver = ContainerDriver(
                backend="docker",
                which_fn=lambda n: "/usr/bin/docker" if n == "docker" else None,
                runner_fn=fake_runner,
            )
            tel = driver.execute(
                ExecutionRequest(
                    target_spec=spec,
                    work_dir=root,
                    binary_path=binary,
                    witness_bytes=b"{krineonProtectedDir}|{krineonCanaryBin}|{krineonNonce}",
                    nonce_hex="deadbeef",
                    observe_boundary=True,
                    observe_command_exec=True,
                )
            )
            argv = captured[0]
            self.assertTrue(any(":/krineon-allowed:rw" in tok for tok in argv), argv)
            self.assertTrue(any(":/krineon-protected:rw" in tok for tok in argv), argv)
            self.assertTrue(any(":/krineon-canary:ro" in tok for tok in argv), argv)
            self.assertIn("/krineon-allowed", argv)
            self.assertIn("/krineon-protected", argv)
            ev = evaluate_oracle(OracleId.NATIVE_PATH_ESCAPE, tel)
            self.assertTrue(ev.violated, ev)
            self.assertEqual(ev.details["nonceMatchedFiles"], ["planted.txt"])


if __name__ == "__main__":
    unittest.main()
