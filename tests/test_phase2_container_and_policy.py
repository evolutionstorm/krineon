"""Phase 2 unit tests for ContainerDriver, PolicySignOff, and krineon verify CLI."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.kernel import (
    ContainerDriver,
    ExecutionRequest,
    IngressSpec,
    KernelError,
    OracleId,
    PolicySignOff,
    ProofKernel,
    ProofTier,
    SandboxUnavailableError,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    evaluate_promotion,
)
from krineon.cli import main as sdk_main


class ContainerDriverTests(unittest.TestCase):
    def _make_git_spec(self, root: Path, *, ingress_kind: str = "stdin") -> tuple[TargetSpec, Path]:
        src = root / "src"
        src.mkdir(exist_ok=True)
        binary = root / "target_bin"
        binary.write_bytes(b"\x7fELF-mock")
        spec = TargetSpec(
            spec_id="ctr-native",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="1" * 40,
            ingress=IngressSpec(kind=ingress_kind),
            build_command=("true",),
            benign_baseline=b"ok\n",
            metadata={"containerImage": "local/runner@sha256:" + "a" * 64},
        )
        return spec, binary

    def test_docker_backend_enforces_offline_readonly_and_reads_private_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec, binary = self._make_git_spec(root, ingress_kind="file")
            captured: list[list[str]] = []

            def fake_runner(argv: list[str], *, stdin_bytes: bytes | None, timeout: float):
                captured.append(list(argv))
                self.assertIsNone(stdin_bytes)
                self.assertGreater(timeout, 0)
                for idx, tok in enumerate(argv):
                    if tok == "-v" and ":/krineon-san:rw" in argv[idx + 1]:
                        san_dir = Path(argv[idx + 1].split(":", 1)[0])
                        (san_dir / "sanitizer.log.777").write_bytes(
                            b"==777==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
                            b"READ of size 4 at 0x602000000010 thread T0\n"
                        )
                return -6, b"", b"ignored stderr", False

            driver = ContainerDriver(
                backend="docker",
                which_fn=lambda name: "/usr/bin/docker" if name == "docker" else None,
                runner_fn=fake_runner,
            )
            tel = driver.execute(
                ExecutionRequest(
                    target_spec=spec,
                    work_dir=root,
                    binary_path=binary,
                    witness_bytes=b"sample-bytes",
                    nonce_hex="abcd1234",
                    timeout_seconds=10.0,
                )
            )
            self.assertEqual(len(captured), 1)
            argv = captured[0]
            self.assertIn("--network=none", argv)
            self.assertIn("--read-only", argv)
            self.assertIn("--cap-drop=ALL", argv)
            self.assertIn("--security-opt=no-new-privileges:true", argv)
            self.assertIn("--user", argv)
            self.assertIn(f"{os.getuid()}:{os.getgid()}", argv)
            self.assertTrue(any("ASAN_OPTIONS=" in tok and "log_path=/krineon-san/sanitizer.log" in tok for tok in argv))
            self.assertEqual(tel.target_pid, 777)
            self.assertEqual(tel.sandbox_kind, "container-docker")
            self.assertIn(b"AddressSanitizer", tel.asan_private_log)

    def test_nsjail_backend_builds_isolated_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec, binary = self._make_git_spec(root, ingress_kind="stdin")
            captured: list[list[str]] = []

            def fake_runner(argv: list[str], *, stdin_bytes: bytes | None, timeout: float):
                captured.append(list(argv))
                self.assertEqual(stdin_bytes, b"input-data")
                return 0, b"ok", b"", False

            driver = ContainerDriver(
                backend="nsjail",
                which_fn=lambda name: "/usr/bin/nsjail" if name == "nsjail" else None,
                runner_fn=fake_runner,
            )
            tel = driver.execute(
                ExecutionRequest(
                    target_spec=spec,
                    work_dir=root,
                    binary_path=binary,
                    witness_bytes=b"input-data",
                    nonce_hex="11223344",
                    timeout_seconds=5.0,
                )
            )
            self.assertEqual(tel.sandbox_kind, "container-nsjail")
            self.assertIn("--disable_clone_newnet=false", captured[0])

    def test_fails_closed_when_runtime_or_daemon_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec, binary = self._make_git_spec(root)
            req = ExecutionRequest(
                target_spec=spec,
                work_dir=root,
                binary_path=binary,
                witness_bytes=b"data",
                nonce_hex="deadbeef",
            )
            missing_driver = ContainerDriver(backend="auto", which_fn=lambda _name: None)
            with self.assertRaises(SandboxUnavailableError):
                missing_driver.execute(req)

            unreachable_driver = ContainerDriver(
                backend="docker",
                which_fn=lambda name: "/usr/bin/docker" if name == "docker" else None,
                runner_fn=lambda _argv, **_kw: (125, b"", b"Cannot connect to the Docker daemon", False),
            )
            with self.assertRaises(SandboxUnavailableError):
                unreachable_driver.execute(req)

    def test_kernel_fails_closed_when_container_driver_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = ProofKernel(
                root / "state",
                drivers={TargetKind.OCI_IMAGE: ContainerDriver(backend="docker", which_fn=lambda _n: None)},
            )
            spec = TargetSpec(
                spec_id="oci-sample",
                kind=TargetKind.OCI_IMAGE,
                source_uri="registry.local/sample",
                revision="registry.local/sample@sha256:" + "b" * 64,
                ingress=IngressSpec(kind="stdin", argv=("/bin/app",)),
                benign_baseline=b"ok",
            )
            kernel.registry.register(spec)
            with mock.patch.dict(os.environ, {"KRINEON_SANDBOX": "require"}):
                receipt = kernel.verify("oci-sample", OracleId.ASAN_FAULT, b"test")
            self.assertEqual(receipt.status, VerdictStatus.NOT_VERIFIED)
            self.assertIn("sandbox-unavailable", receipt.reason)


class PolicySignOffAndVerifyCliTests(unittest.TestCase):
    def test_policy_signoff_gate_checks_status_derivation_and_tier(self) -> None:
        confirmed_stock = {
            "status": VerdictStatus.CONFIRMED.value,
            "derivationSha256": "a" * 64,
            "proofTier": ProofTier.STOCK_INGRESS.value,
            "trustBoundary": "isolated-verifier",
        }
        without_policy = evaluate_promotion(confirmed_stock, None)
        self.assertFalse(without_policy["reportable"])
        self.assertIn("policy-signoff:missing", without_policy["blockers"])

        signoff = PolicySignOff(
            derivation_sha256="a" * 64,
            reviewer_id="reviewer-one",
            severity="High",
            program_scope_confirmed=True,
            notes="in scope",
        )
        ok = evaluate_promotion(confirmed_stock, signoff)
        self.assertTrue(ok["reportable"], ok)
        self.assertEqual(ok["blockers"], [])

        harness_only = dict(confirmed_stock, proofTier=ProofTier.HARNESS_ONLY.value)
        blocked_tier = evaluate_promotion(harness_only, signoff)
        self.assertFalse(blocked_tier["reportable"])
        self.assertTrue(any("proof-tier" in b for b in blocked_tier["blockers"]))

        waived = PolicySignOff(
            derivation_sha256="a" * 64,
            reviewer_id="reviewer-one",
            severity="Medium",
            program_scope_confirmed=True,
            allow_non_stock_tier=True,
        )
        self.assertTrue(evaluate_promotion(harness_only, waived)["reportable"])

        with self.assertRaises(KernelError):
            PolicySignOff(
                derivation_sha256="a" * 64,
                reviewer_id="reviewer-one",
                severity="High",
                program_scope_confirmed=False,
            )

    @unittest.skipUnless(shutil.which("clang"), "clang is required for CLI verify test")
    def test_krineon_sdk_verify_cli_returns_confirmed_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "repo"
            src.mkdir()
            (src / "sample.c").write_text(
                "#include <stdio.h>\n"
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int main(void) {\n"
                "    char buf[64] = {0};\n"
                "    size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);\n"
                "    buf[n] = '\\0';\n"
                "    if (strncmp(buf, \"FAULT\", 5) == 0) {\n"
                "        char *p = (char *)malloc(16);\n"
                "        free(p);\n"
                "        p[0] = 1;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            state_dir = root / "kernel-state"
            kernel = ProofKernel(state_dir)
            spec = TargetSpec(
                spec_id="cli-sample",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="9" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("clang", "-O0", "-g", "-fsanitize=address", "{src}/sample.c", "-o", "{out}/target"),
                benign_baseline=b"SAFE\n",
            )
            kernel.registry.register(spec)
            witness = root / "witness.bin"
            witness.write_bytes(b"FAULT\n")

            out_buf = []
            with mock.patch("builtins.print", side_effect=lambda s, **_kw: out_buf.append(str(s))):
                rc = sdk_main(
                    [
                        "--compact",
                        "verify",
                        "--spec-id",
                        "cli-sample",
                        "--oracle",
                        "asan-fault",
                        "--witness",
                        str(witness),
                        "--state-dir",
                        str(state_dir),
                        "--repetitions",
                        "2",
                    ]
                )
            self.assertEqual(rc, 0, out_buf)
            parsed = json.loads("\n".join(out_buf))
            self.assertEqual(parsed["status"], "confirmed")
            self.assertEqual(parsed["proofTier"], "stock-ingress")


if __name__ == "__main__":
    unittest.main()
