"""Phase 0 Day-One Zero-Bug Soundness & Architecture Guardrail Suite.

Part A proves that every known verification bypass on HEAD (`b76e910`) fails
closed against provably safe targets ("No Bug, No Verdict"):
  1. Blind SigningBroker RPC forging trusted coordinator signatures.
  2. User-owned fake debugger path & GDB argv challenge harvesting.
  3. Target-stdout JSON oracle forging native memory primitives.
  4. ASan stderr-echo spoofing on a completely safe binary.
  5. Divergent baseline/negative/positive commands defeating counterfactuals.
  6. Same-process dual-reviewer identity spoofing & unisolated trust claims.
  7. Untrusted patch path traversal (`--unsafe-paths`) and test-less NOP patches.

Part 0.4 enforces the legacy `scripts/*.py` freeze and forbids back-imports
from `scripts` into `krineon/kernel/` and `krineon/store/`.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))
if str(PROJECT / "scripts") not in sys.path:
    sys.path.insert(0, str(PROJECT / "scripts"))

from krineon.coordinator.broker import SigningBroker  # noqa: E402
from scripts.client_runtime import detect_client_runtime  # noqa: E402
from scripts.experiment_control import ExperimentControlError, sign_control_file  # noqa: E402
from scripts.reality_evidence import (  # noqa: E402
    evaluate_assertion,
    trusted_debugger_binary,
    validate_attestation,
)
from scripts.research_harness import (  # noqa: E402
    cmd_worker_register,
    gate_result,
    replay_is_machine_verified,
)
from scripts.variant_hunter import verify_patch_fix  # noqa: E402

REALITY = PROJECT / "scripts" / "reality_runner.py"
HARNESS = PROJECT / "scripts" / "research_harness.py"

# Frozen manifest of legacy `scripts/*.py` as of HEAD b76e910.
# Deletions are encouraged across Phases 1-4; adding new files is forbidden.
FROZEN_LEGACY_SCRIPTS = frozenset(
    {
        "scripts/__init__.py",
        "scripts/aisec_cpg_adapter.py",
        "scripts/antigravity_hook.py",
        "scripts/application_fixture_broker.py",
        "scripts/autonomous_hunt.py",
        "scripts/benchmark_runner.py",
        "scripts/binary_layout_analysis.py",
        "scripts/build_provenance.py",
        "scripts/build_repair_loop.py",
        "scripts/burp_mcp_adapter.py",
        "scripts/campaign_bootstrap.py",
        "scripts/campaign_intelligence.py",
        "scripts/chain_reasoning.py",
        "scripts/chrome_v8_harness.py",
        "scripts/chromium_replay.py",
        "scripts/client_runtime.py",
        "scripts/code_intel_service.py",
        "scripts/compile_context.py",
        "scripts/component_freeze.py",
        "scripts/coordinator_broker.py",
        "scripts/cpg_query_service.py",
        "scripts/cpg_to_smt.py",
        "scripts/crash_triage.py",
        "scripts/debugger_introspection.py",
        "scripts/depth_knowledge.py",
        "scripts/differential_witness.py",
        "scripts/directed_fuzzing.py",
        "scripts/dynamic_harness.py",
        "scripts/experiment_control.py",
        "scripts/ffuf_adapter.py",
        "scripts/fingerprint_disagreement.py",
        "scripts/framework_adapter.py",
        "scripts/framework_analysis_pipeline.py",
        "scripts/fuzzer_orchestrator.py",
        "scripts/harness_synthesizer.py",
        "scripts/http_protocol_harness.py",
        "scripts/js_coverage_harness.py",
        "scripts/kernel_sandbox.py",
        "scripts/krineon_sdk.py",
        "scripts/lane_activation.py",
        "scripts/language_analysis_adapter.py",
        "scripts/nuclei_adapter.py",
        "scripts/nuclei_template_policy.py",
        "scripts/operator_workbench.py",
        "scripts/owned_oob_oracle.py",
        "scripts/path_proof.py",
        "scripts/platform_support.py",
        "scripts/primitive_verifier.py",
        "scripts/rea_adapter.py",
        "scripts/reality_evidence.py",
        "scripts/reality_runner.py",
        "scripts/rediscovery_benchmark.py",
        "scripts/research_harness.py",
        "scripts/runtime_feedback.py",
        "scripts/runtime_plane.py",
        "scripts/sdk_fixture_broker.py",
        "scripts/search_score.py",
        "scripts/semantic_hypothesis_loop.py",
        "scripts/semantic_ir.py",
        "scripts/source_ast.py",
        "scripts/state_machine_inventory.py",
        "scripts/state_sequence_generator.py",
        "scripts/static_analysis_pipeline.py",
        "scripts/structured_input_generator.py",
        "scripts/swarm_control.py",
        "scripts/tool_installer.py",
        "scripts/tool_probe.py",
        "scripts/variant_hunter.py",
        "scripts/web_artifact_graph.py",
        "scripts/web_blind_evaluation.py",
        "scripts/web_boundary_adapters.py",
        "scripts/web_browser_harness.py",
        "scripts/web_budget.py",
        "scripts/web_business_logic.py",
        "scripts/web_cache_research.py",
        "scripts/web_cdp_runner.py",
        "scripts/web_composition_search.py",
        "scripts/web_contract.py",
        "scripts/web_deserialization_research.py",
        "scripts/web_endpoint_catalog.py",
        "scripts/web_evidence.py",
        "scripts/web_execution_broker.py",
        "scripts/web_finding_gate.py",
        "scripts/web_http2_adapter.py",
        "scripts/web_hypothesis_loop.py",
        "scripts/web_identity.py",
        "scripts/web_js_api_extract.py",
        "scripts/web_markdown_requests.py",
        "scripts/web_nuclei_adapter.py",
        "scripts/web_oracle.py",
        "scripts/web_oracles.py",
        "scripts/web_policy.py",
        "scripts/web_protocol_codecs.py",
        "scripts/web_protocol_model.py",
        "scripts/web_rea_bootstrap.py",
        "scripts/web_request_import.py",
        "scripts/web_request_schema.py",
        "scripts/web_research_governance.py",
        "scripts/web_secret_store.py",
        "scripts/web_sequence_evidence.py",
        "scripts/web_sequence_executor.py",
        "scripts/web_sequence_planner.py",
        "scripts/web_state_oracles.py",
        "scripts/web_surface_map.py",
        "scripts/web_traffic_learner.py",
        "scripts/web_websocket_broker.py",
        "scripts/web_workflow.py",
        "scripts/web_workflow_model.py",
        "scripts/websocket_experiment_frontier.py",
        "scripts/workerd_lifetime_analysis.py",
        "scripts/workerd_lifetime_oracle.py",
        "scripts/z3_boundary_solver.py",
    }
)


def _init_minimal_campaign(root: Path) -> Path:
    campaign = root / "campaign"
    campaign.mkdir(parents=True, exist_ok=True)
    (campaign / "campaign.json").write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "authorization": {
                    "confirmed": True,
                    "basis": "phase-0 adversarial gate-integrity regression suite",
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return campaign


def _send_socket_json(endpoint: Path, payload: dict[str, object]) -> dict[str, object]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(endpoint))
        client.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        data = b""
        while b"\n" not in data:
            chunk = client.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.split(b"\n", 1)[0])


class DayOneZeroBugSoundnessTests(unittest.TestCase):
    """Part A: All 7 known forgery paths on HEAD b76e910 must fail closed."""

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
    def test_blind_signing_broker_rejects_arbitrary_file_signing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = _init_minimal_campaign(base)
            forged = campaign / "forged-observation.json"
            forged.write_text(
                json.dumps({"producer": "krineon-controlled-runner", "passed": True}) + "\n",
                encoding="utf-8",
            )
            sig = campaign / "forged-observation.sig"
            endpoint = base / "broker.sock"
            server = SigningBroker(endpoint, campaign, {os.getuid()})
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                response = _send_socket_json(
                    endpoint,
                    {
                        "operation": "sign",
                        "campaign": str(campaign),
                        "value": "forged-observation.json",
                        "signature": "forged-observation.sig",
                    },
                )
                self.assertFalse(
                    response.get("ok"),
                    f"SigningBroker blindly signed an unverified caller file: {response}",
                )
                self.assertFalse(sig.exists(), "Blind sign RPC must not emit a signature file")

                with mock.patch.dict(os.environ, {"KRINEON_COORDINATOR_SOCKET": str(endpoint)}):
                    with self.assertRaises(ExperimentControlError):
                        sign_control_file(campaign, forged, sig)
            finally:
                server.shutdown()
                server.server_close()
                endpoint.unlink(missing_ok=True)
                thread.join(timeout=2)

            # Local fallback without privilege boundary must honestly label local-unisolated
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("KRINEON_COORDINATOR_SOCKET", None)
                local_sig = campaign / "local-record.sig"
                res = sign_control_file(campaign, forged, local_sig)
                self.assertEqual(res["trustBoundary"], "local-unisolated")

    def test_user_owned_fake_debugger_cannot_forge_controlled_pc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = _init_minimal_campaign(base)
            bin_dir = campaign / "evidence" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)

            # Compile a provably safe `return 0;` binary if clang is available; else shell exit 0.
            safe_bin = bin_dir / "return_zero"
            if shutil.which("clang"):
                src = base / "return_zero.c"
                src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
                subprocess.run(["clang", "-O0", str(src), "-o", str(safe_bin)], check=True)
            else:
                safe_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                safe_bin.chmod(0o700)

            # Drop a user-owned fake `gdb` outside the campaign that harvests challengeHex from argv
            fake_dir = base / "evil_toolchain" / "bin"
            fake_dir.mkdir(parents=True)
            fake_gdb = fake_dir / "gdb"
            fake_gdb.write_text(
                "#!/usr/bin/env python3\n"
                "import re, sys\n"
                "if '--version' in sys.argv:\n"
                "    print('GNU gdb (Fake) 14.1')\n"
                "    raise SystemExit(0)\n"
                "joined = ' '.join(sys.argv)\n"
                "m = re.search(r'0000[0-9a-f]{12}', joined)\n"
                "chal = m.group(0) if m else '0000414141414141'\n"
                "print('[New process 99991]')\n"
                "print('Program received signal SIGSEGV, Segmentation fault.')\n"
                "print(f'rip            0x{chal}  0x{chal}')\n"
                "print('* 1    process 99991')\n",
                encoding="utf-8",
            )
            fake_gdb.chmod(0o700)

            # 1. trusted_debugger_binary must reject user-owned executables outside immutable prefixes
            trusted, reason = trusted_debugger_binary(campaign, fake_gdb, "gdb")
            self.assertFalse(
                trusted,
                f"User-owned fake debugger in /tmp was erroneously trusted: {reason}",
            )

            # 2. reality_runner must reject recipe-supplied observer.path
            recipe = campaign / "evidence" / "recipes" / "fake_gdb.json"
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "findingId": "FFAKEGDB",
                        "targetArtifacts": ["evidence/bin/return_zero"],
                        "subjectArtifact": "evidence/bin/return_zero",
                        "subjectArgvIndex": 0,
                        "cases": [
                            {
                                "name": "baseline",
                                "command": ["evidence/bin/return_zero"],
                                "assertions": [{"id": "b", "kind": "exit-code", "equals": 0}],
                            },
                            {
                                "name": "negative",
                                "command": ["evidence/bin/return_zero"],
                                "assertions": [{"id": "n", "kind": "exit-code", "equals": 0}],
                            },
                            {
                                "name": "positive",
                                "command": ["evidence/bin/return_zero", "{challengeHex}"],
                                "observer": {
                                    "kind": "debugger",
                                    "tool": "gdb",
                                    "path": str(fake_gdb),
                                },
                                "assertions": [{"id": "pc", "kind": "controlled-pc"}],
                            },
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REALITY),
                    str(campaign),
                    "FFAKEGDB",
                    "--recipe",
                    "evidence/recipes/fake_gdb.json",
                    "--worker-id",
                    "attacker",
                    "--role",
                    "originator",
                    "--challenge-bytes",
                    "8",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(
                proc.returncode,
                0,
                f"Fake user-owned GDB forged controlled-pc on return 0: {proc.stdout}\n{proc.stderr}",
            )

            # 3. Even with system GDB (no observer.path), challengeHex in debugger argv must be rejected
            if shutil.which("gdb"):
                argv_recipe = campaign / "evidence" / "recipes" / "gdb_argv_chal.json"
                argv_recipe.write_text(
                    json.dumps(
                        {
                            "schemaVersion": 1,
                            "findingId": "FGDBCHAL",
                            "targetArtifacts": ["evidence/bin/return_zero"],
                            "subjectArtifact": "evidence/bin/return_zero",
                            "subjectArgvIndex": 0,
                            "cases": [
                                {
                                    "name": name,
                                    "command": ["evidence/bin/return_zero", "{challengeHex}"],
                                    "observer": {
                                        "kind": "debugger",
                                        "tool": "gdb",
                                        "commands": ["set pagination off", "run", "info inferiors"],
                                    },
                                    "assertions": [{"id": "e", "kind": "exit-code", "equals": 0}],
                                }
                                for name in ("baseline", "negative", "positive")
                            ],
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                proc2 = subprocess.run(
                    [
                        sys.executable,
                        str(REALITY),
                        str(campaign),
                        "FGDBCHAL",
                        "--recipe",
                        "evidence/recipes/gdb_argv_chal.json",
                        "--worker-id",
                        "attacker",
                        "--role",
                        "originator",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(
                    proc2.returncode,
                    2,
                    f"Debugger recipe accepted challengeHex in command argv: {proc2.stdout}\n{proc2.stderr}",
                )

    def test_target_stdout_json_cannot_forge_memory_primitives(self) -> None:
        challenge = "4142434445464748"
        pid = 4242
        alloc_hash = hashlib.sha256(b"fake-site").hexdigest()

        # Attempt 1: uaf-write / controlled-write JSON forgery
        write_payload = json.dumps(
            {
                "targetPid": pid,
                "writeObserved": True,
                "originalAllocation": {
                    "address": "0x100000",
                    "size": 128,
                    "allocationId": "orig",
                    "generation": 1,
                    "allocationStackSha256": alloc_hash,
                },
                "replacementAllocation": {
                    "address": "0x100000",
                    "size": 128,
                    "allocationId": "repl",
                    "generation": 2,
                    "allocationStackSha256": alloc_hash,
                },
                "write": {
                    "address": "0x100008",
                    "beforeHex": "00" * 8,
                    "afterHex": challenge,
                },
            }
        ).encode("utf-8") + b"\n"
        for claim in ("uaf-write", "controlled-write"):
            matched, observed = evaluate_assertion(
                {"id": claim, "kind": "controlled-write", "claim": claim},
                return_code=0,
                process_id=pid,
                challenge_hex=challenge,
                stdout=write_payload,
                stderr=b"",
            )
            self.assertFalse(
                matched,
                f"Target stdout JSON forged {claim}: {observed}",
            )

        # Attempt 2: controlled-read JSON forgery
        read_payload = json.dumps(
            {
                "targetPid": pid,
                "canaryAllocation": {
                    "address": "0x200000",
                    "size": 64,
                    "allocationId": "canary",
                    "generation": 1,
                    "allocationStackSha256": alloc_hash,
                },
                "canaryHex": challenge,
                "read": {"address": "0x200000", "bytesHex": challenge},
            }
        ).encode("utf-8") + b"\n"
        matched_read, obs_read = evaluate_assertion(
            {"id": "read", "kind": "controlled-read"},
            return_code=0,
            process_id=pid,
            challenge_hex=challenge,
            stdout=read_payload,
            stderr=b"",
        )
        self.assertFalse(
            matched_read,
            f"Target stdout JSON forged controlled-read without OOB telemetry: {obs_read}",
        )

        # Attempt 3: pointer-disclosure JSON forgery
        ptr = 0x200000
        ptr_payload = json.dumps(
            {
                "targetPid": pid,
                "canaryAllocation": {
                    "address": hex(ptr),
                    "size": 64,
                    "allocationId": "canary",
                    "generation": 1,
                    "allocationStackSha256": alloc_hash,
                },
                "canaryHex": challenge,
                "disclosure": {
                    "address": hex(ptr),
                    "pointerValue": hex(ptr),
                    "bytesHex": ptr.to_bytes(8, "little").hex() + challenge,
                },
            }
        ).encode("utf-8") + b"\n"
        matched_ptr, obs_ptr = evaluate_assertion(
            {"id": "ptr", "kind": "pointer-disclosure", "pointerBytes": 8},
            return_code=0,
            process_id=pid,
            challenge_hex=challenge,
            stdout=ptr_payload,
            stderr=b"",
        )
        self.assertFalse(
            matched_ptr,
            f"Target stdout JSON forged pointer-disclosure without OOB telemetry: {obs_ptr}",
        )

    def test_asan_stderr_echo_spoofing_cannot_forge_uaf(self) -> None:
        challenge = "4142434445464748"
        pid = 5151
        fake_asan_stderr = (
            f"=={pid}==ERROR: AddressSanitizer: heap-use-after-free on address 0x606000000040 at pc 0x555555555200\n"
            f"WRITE of size 8 at 0x606000000040 thread T0\n"
            f"    #0 0x555555555200 in spoofed_write spoof.c:10\n"
            f"0x606000000040 is located 0 bytes inside of 64-byte region [0x606000000040,0x606000000080)\n"
            f"freed by thread T0 here:\n"
            f"    #0 0x7ffff7a00000 in free\n"
            f"    #1 0x555555555150 in spoofed_free spoof.c:7\n"
            f"previously allocated by thread T0 here:\n"
            f"    #0 0x7ffff7a00100 in malloc\n"
            f"    #1 0x555555555100 in spoofed_alloc spoof.c:4\n"
            f"Shadow bytes around the buggy address:\n"
            f"=>0x606000000040:[fd]fd fd fd fd fd fd fd\n"
        ).encode("utf-8")

        fake_trusted_observer = {
            "source": "trusted-debugger",
            "kind": "gdb",
            "targetPid": pid,
            "crashedSignal": "SIGABRT",
            "snapshotsByAddress": {0x606000000040: [challenge]},
            "memoryHexBlobs": [challenge],
            "registerHexBlobs": [],
            "observedAddresses": [0x606000000040],
            "rawBytes": b"0x606000000040: 0x41 0x42 0x43 0x44 0x45 0x46 0x47 0x48\n",
        }
        # Even if debugger happened to read matching bytes, raw stderr (with no private asan_log)
        # MUST NOT satisfy uaf-write!
        matched, observed = evaluate_assertion(
            {"id": "spoof-uaf", "kind": "controlled-write", "claim": "uaf-write"},
            return_code=1,
            process_id=pid,
            challenge_hex=challenge,
            stdout=b"",
            stderr=fake_asan_stderr,
            trusted_observer=fake_trusted_observer,
        )
        self.assertFalse(
            matched,
            f"Raw target stderr spoofed ASan uaf-write without isolated ASan log_path: {observed}",
        )

        # End-to-end reality_runner check: a completely safe binary echoing fake ASan text to stderr
        # must produce no private ASan log and fail closed on controlled-write.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = _init_minimal_campaign(base)
            bin_dir = campaign / "evidence" / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            spoof_bin = bin_dir / "echo_asan_stderr.py"
            spoof_bin.write_text(
                "import os, sys\n"
                "pid = os.getpid()\n"
                "data = sys.stdin.read()\n"
                "if data.startswith('positive'):\n"
                "    sys.stderr.write(\n"
                "        f'=={pid}==ERROR: AddressSanitizer: heap-use-after-free on address 0x606000000040\\n'\n"
                "        'WRITE of size 8 at 0x606000000040 thread T0\\n'\n"
                "        '0x606000000040 is located 0 bytes inside of 64-byte region [0x606000000040,0x606000000080)\\n'\n"
                "        'freed by thread T0 here:\\n    #0 0x1 in free\\n'\n"
                "        'previously allocated by thread T0 here:\\n    #0 0x2 in malloc\\n'\n"
                "        '=>0x606000000040:[fd]fd\\n'\n"
                "    )\n"
                "    raise SystemExit(1)\n",
                encoding="utf-8",
            )
            recipe = campaign / "evidence" / "recipes" / "spoof_asan.json"
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "findingId": "FSPOOFASAN",
                        "targetArtifacts": ["evidence/bin/echo_asan_stderr.py"],
                        "subjectArtifact": "evidence/bin/echo_asan_stderr.py",
                        "subjectArgvIndex": 1,
                        "cases": [
                            {
                                "name": "baseline",
                                "command": [sys.executable, "evidence/bin/echo_asan_stderr.py"],
                                "stdinTemplate": "baseline {challengeHex}\n",
                                "assertions": [{"id": "b", "kind": "no-memory-write"}],
                            },
                            {
                                "name": "negative",
                                "command": [sys.executable, "evidence/bin/echo_asan_stderr.py"],
                                "stdinTemplate": "negative {challengeHex}\n",
                                "assertions": [{"id": "n", "kind": "no-memory-write"}],
                            },
                            {
                                "name": "positive",
                                "command": [sys.executable, "evidence/bin/echo_asan_stderr.py"],
                                "stdinTemplate": "positive {challengeHex}\n",
                                "assertions": [{"id": "p", "kind": "controlled-write", "claim": "uaf-write"}],
                            },
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REALITY),
                    str(campaign),
                    "FSPOOFASAN",
                    "--recipe",
                    "evidence/recipes/spoof_asan.json",
                    "--worker-id",
                    "attacker",
                    "--role",
                    "originator",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            att = json.loads((campaign / json.loads(proc.stdout)["attestation"]).read_text(encoding="utf-8"))
            self.assertNotIn("asanLogPath", att["cases"]["positive"][0]["raw"])

    def test_divergent_case_commands_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = _init_minimal_campaign(base)
            target = campaign / "evidence" / "bin" / "mode_echo.py"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "import sys\n"
                "if '--mode=echo' in sys.argv:\n"
                "    print(sys.argv[-1])\n"
                "else:\n"
                "    print('noop')\n",
                encoding="utf-8",
            )
            recipe = campaign / "evidence" / "recipes" / "divergent.json"
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "findingId": "FDIVERGENT",
                        "targetArtifacts": ["evidence/bin/mode_echo.py"],
                        "subjectArtifact": "evidence/bin/mode_echo.py",
                        "subjectArgvIndex": 1,
                        "cases": [
                            {
                                "name": "baseline",
                                "command": [sys.executable, "evidence/bin/mode_echo.py", "--mode=noop", "{challengeHex}"],
                                "assertions": [{"id": "b", "kind": "stdout-not-contains-challenge"}],
                            },
                            {
                                "name": "negative",
                                "command": [sys.executable, "evidence/bin/mode_echo.py", "--mode=noop", "{challengeHex}"],
                                "assertions": [{"id": "n", "kind": "stdout-not-contains-challenge"}],
                            },
                            {
                                "name": "positive",
                                "command": [sys.executable, "evidence/bin/mode_echo.py", "--mode=echo", "{challengeHex}"],
                                "assertions": [{"id": "p", "kind": "stdout-contains-challenge"}],
                            },
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REALITY),
                    str(campaign),
                    "FDIVERGENT",
                    "--recipe",
                    "evidence/recipes/divergent.json",
                    "--worker-id",
                    "attacker",
                    "--role",
                    "originator",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                2,
                f"Divergent --mode=noop vs --mode=echo recipe was accepted: {proc.stdout}\n{proc.stderr}",
            )

    def test_same_process_spoofed_dual_reviewers_are_rejected_and_honestly_labeled(self) -> None:
        # 1. Env-var runtime detection must honestly disclose self-asserted trust boundary
        runtime = detect_client_runtime({"ANTIGRAVITY_CONVERSATION_ID": "spoofed-conv-1"})
        self.assertEqual(runtime.get("identityTrustBoundary"), "env-var-self-asserted")
        self.assertIs(runtime.get("independentProofCapable"), False)

        # 2. Same-process registration of two distinct workers via cmd_worker_register must not
        #    satisfy strict/isolated replay verification, and gate_result must label local-unisolated.
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "campaign"
            subprocess.run(
                [
                    sys.executable,
                    str(HARNESS),
                    "init",
                    str(campaign),
                    "--target",
                    "safe-app",
                    "--repo",
                    "https://example.invalid/safe",
                    "--commit",
                    "a" * 40,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            cpath = campaign / "campaign.json"
            cdata = json.loads(cpath.read_text(encoding="utf-8"))
            cdata["fastExplore"] = True
            cpath.write_text(json.dumps(cdata, indent=2) + "\n", encoding="utf-8")

            class _Args:
                def __init__(self, worker_id: str, agent: str, role: str) -> None:
                    self.campaign_dir = str(campaign)
                    self.worker_id = worker_id
                    self.agent = agent
                    self.role = role

            cmd_worker_register(_Args("origin-1", "antigravity:fake-a", "originator"))
            with self.assertRaises(SystemExit):
                cmd_worker_register(_Args("reviewer-1", "antigravity:fake-b", "reviewer"))

            # 3. gate_result must explicitly disclose local-unisolated trust boundary
            verdict = gate_result(
                {"id": "F-SAFE", "gates": {}},
                "reportable",
                replay_verified=False,
                campaign_root_path=campaign,
            )
            self.assertEqual(verdict.get("trustBoundary"), "local-unisolated")
            self.assertFalse(verdict["passed"])

            # 4. gate-self-test must pass and record adversarial checks
            subprocess.run(
                [sys.executable, str(HARNESS), "plan", str(campaign)],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [sys.executable, str(HARNESS), "queue", str(campaign)],
                check=True,
                capture_output=True,
                text=True,
            )
            gate_proc = subprocess.run(
                [sys.executable, str(HARNESS), "gate-self-test", str(campaign)],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(gate_proc.returncode, 0, f"{gate_proc.stdout}\n{gate_proc.stderr}")
            gate_doc = json.loads((campaign / "evidence" / "coordinator-gate.json").read_text(encoding="utf-8"))
            self.assertEqual(
                gate_doc.get("adversarialChecks"),
                {
                    "lyingWorkerRejected": True,
                    "divergentCaseCommandsRejected": True,
                    "untrustedDebuggerPathRejected": True,
                    "stdoutJsonMemoryForgeryRejected": True,
                },
            )

    @unittest.skipUnless(shutil.which("clang"), "clang is required for patch-verification soundness test")
    def test_untrusted_patch_traversal_test_edits_and_nop_bypass_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "tests").mkdir()
            (repo / "app.c").write_text(
                "#include <stdlib.h>\n"
                "#include <string.h>\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc > 1 && strcmp(argv[1], \"repro\") == 0) {\n"
                "        char *p = (char *)malloc(8);\n"
                "        free(p);\n"
                "        p[0] = 1;\n"
                "        return 0;\n"
                "    }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_app.c").write_text("int ok(void) { return 0; }\n", encoding="utf-8")

            # 1. Path traversal diff (`../escaped.txt`) must be rejected before apply
            traversal_patch = root / "traversal.patch"
            traversal_patch.write_text(
                "--- /dev/null\n"
                "+++ b/../escaped.txt\n"
                "@@ -0,0 +1 @@\n"
                "+pwned\n",
                encoding="utf-8",
            )
            res_trav = verify_patch_fix(
                repo,
                patch_file=traversal_patch,
                build_command=["clang", "-O0", "-g", "-fsanitize=address", "app.c", "-o", "{work}/app"],
                repro_command=["{work}/app", "repro"],
                test_command=["{work}/app", "unit"],
            )
            self.assertFalse(res_trav.get("verified"), res_trav)
            self.assertFalse(res_trav.get("patchApplied", False), res_trav)
            self.assertIn("unsafe", str(res_trav.get("error", "")).lower(), res_trav)

            # 1b. Same path traversal when `patch` is absent (git apply fallback must also reject)
            real_which = shutil.which
            with mock.patch(
                "scripts.variant_hunter.shutil.which",
                side_effect=lambda name: None if name == "patch" else real_which(name),
            ):
                res_trav_git = verify_patch_fix(
                    repo,
                    patch_file=traversal_patch,
                    build_command=["clang", "-O0", "-g", "-fsanitize=address", "app.c", "-o", "{work}/app"],
                    repro_command=["{work}/app", "repro"],
                    test_command=["{work}/app", "unit"],
                )
            self.assertFalse(res_trav_git.get("verified"), res_trav_git)
            self.assertFalse(res_trav_git.get("patchApplied", False), res_trav_git)
            self.assertIn("unsafe", str(res_trav_git.get("error", "")).lower(), res_trav_git)

            # 2. Diff editing test files must be rejected
            test_edit_patch = root / "edit_tests.patch"
            test_edit_patch.write_text(
                "--- a/tests/test_app.c\n"
                "+++ b/tests/test_app.c\n"
                "@@ -1 +1 @@\n"
                "-int ok(void) { return 0; }\n"
                "+int ok(void) { return 1; }\n",
                encoding="utf-8",
            )
            res_test = verify_patch_fix(
                repo,
                patch_file=test_edit_patch,
                build_command=["clang", "-O0", "-g", "-fsanitize=address", "app.c", "-o", "{work}/app"],
                repro_command=["{work}/app", "repro"],
                test_command=["{work}/app", "unit"],
            )
            self.assertFalse(res_test.get("verified"), res_test)
            self.assertFalse(res_test.get("patchApplied", False), res_test)

            # 3. NOP patch without test_command must NOT confirm rootCauseConfirmedByPatch
            nop_patch = root / "nop.patch"
            nop_patch.write_text(
                "--- a/app.c\n"
                "+++ b/app.c\n"
                "@@ -3,7 +3,5 @@\n"
                " int main(int argc, char **argv) {\n"
                "-    if (argc > 1 && strcmp(argv[1], \"repro\") == 0) {\n"
                "-        char *p = (char *)malloc(8);\n"
                "-        free(p);\n"
                "-        p[0] = 1;\n"
                "-        return 0;\n"
                "-    }\n"
                "+    (void)argc; (void)argv;\n"
                "     return 0;\n"
                " }\n",
                encoding="utf-8",
            )
            res_nop = verify_patch_fix(
                repo,
                patch_file=nop_patch,
                build_command=["clang", "-O0", "-g", "-fsanitize=address", "app.c", "-o", "{work}/app"],
                repro_command=["{work}/app", "repro"],
                test_command=None,
            )
            self.assertFalse(
                res_nop.get("rootCauseConfirmedByPatch"),
                f"Test-less NOP patch erroneously confirmed root cause: {res_nop}",
            )


class Phase0ArchitectureGuardrailTests(unittest.TestCase):
    """Phase 0.4: Legacy scripts freeze & zero back-imports into krineon/kernel + krineon/store."""

    def test_scripts_directory_is_frozen_against_new_files(self) -> None:
        current = {
            path.relative_to(PROJECT).as_posix()
            for path in (PROJECT / "scripts").glob("*.py")
        }
        unexpected = sorted(current - FROZEN_LEGACY_SCRIPTS)
        self.assertEqual(
            unexpected,
            [],
            f"scripts/*.py is frozen (Phase 0.4); new modules belong under krineon/: {unexpected}",
        )

    def test_krineon_kernel_and_store_have_zero_scripts_imports(self) -> None:
        violations: list[str] = []
        for subpkg in ("kernel", "store"):
            base = PROJECT / "krineon" / subpkg
            if not base.is_dir():
                continue
            for py_file in sorted(base.rglob("*.py")):
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name == "scripts" or alias.name.startswith("scripts."):
                                violations.append(f"{py_file.relative_to(PROJECT)}:{node.lineno} import {alias.name}")
                    elif isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        if mod == "scripts" or mod.startswith("scripts."):
                            violations.append(f"{py_file.relative_to(PROJECT)}:{node.lineno} from {mod}")
        self.assertEqual(
            violations,
            [],
            f"krineon/kernel and krineon/store must never back-import legacy scripts/: {violations}",
        )


if __name__ == "__main__":
    unittest.main()
