"""Unit tests for mandatory finding exclusions (untrusted code clone/download & dev-server-only)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import run_prepass
from krineon.export import export_markdown, export_sarif
from krineon.kernel import (
    IngressSpec,
    KernelError,
    OracleId,
    PolicySignOff,
    ProofKernel,
    ProofTier,
    RejectionCode,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    check_command_exclusions,
    check_finding_exclusions,
    check_text_exclusions,
    evaluate_promotion,
    is_dev_server_http_path,
    is_dev_server_only_path,
)
from krineon.store import CampaignStore


class FindingExclusionsTests(unittest.TestCase):
    def test_command_and_path_classifiers_reject_dev_servers_and_clone_ingress(self) -> None:
        dev_cmds = [
            ["npx", "vite", "dev"],
            ["vite", "--host"],
            ["npx", "next", "dev"],
            ["webpack-dev-server", "--port", "8080"],
            ["npm", "run", "dev"],
            ["pnpm", "dev"],
            ["python3", "manage.py", "runserver"],
            ["uvicorn", "app:main", "--reload"],
            ["sh", "-c", "NODE_ENV=development node server.js"],
            ["esbuild", "app.js", "--serve=8000"],
        ]
        for argv in dev_cmds:
            hits = check_command_exclusions(argv)
            codes = {h["code"] for h in hits}
            self.assertIn(RejectionCode.DEV_SERVER_ONLY.value, codes, argv)

        clone_cmds = [
            ["git", "clone", "https://example.invalid/repo.git"],
            ["gh", "repo", "clone", "org/sample"],
            ["sh", "-c", "git clone https://example.invalid/sample && ./tool sample"],
        ]
        for argv in clone_cmds:
            hits = check_command_exclusions(argv)
            codes = {h["code"] for h in hits}
            self.assertIn(RejectionCode.REQUIRES_UNTRUSTED_CODE.value, codes, argv)

        # Legitimate production / build commands must NOT be falsely rejected
        allowed_cmds = [
            ["vite", "build"],
            ["next", "start"],
            ["uvicorn", "app:main", "--workers", "4"],
            ["/usr/local/bin/parser", "--strict"],
            ["clang", "-O2", "main.c", "-o", "target"],
        ]
        for argv in allowed_cmds:
            self.assertEqual(check_command_exclusions(argv), [], argv)

        # Dev-server-only HTTP and source paths
        self.assertTrue(is_dev_server_http_path("/@fs/etc/hosts"))
        self.assertTrue(is_dev_server_http_path("/@vite/client"))
        self.assertTrue(is_dev_server_http_path("/__open-in-editor?file=app.ts"))
        self.assertTrue(is_dev_server_http_path("http://127.0.0.1:5173/__webpack_hmr"))
        self.assertFalse(is_dev_server_http_path("/api/v1/records"))

        self.assertTrue(is_dev_server_only_path("src/dev-server/handler.js"))
        self.assertTrue(is_dev_server_only_path("webpack.dev.js"))
        self.assertTrue(is_dev_server_only_path("tools/dev_server.py"))
        self.assertFalse(is_dev_server_only_path("src/server.js"))

    def test_text_classifier_rejects_excluded_preconditions_and_respects_negations(self) -> None:
        rejected_clone_notes = [
            "Requires user to clone untrusted code before running CLI",
            "User must clone/download untrusted repository to trigger behavior",
            "Victim downloads untrusted package archive and opens workspace",
        ]
        for note in rejected_clone_notes:
            codes = {h["code"] for h in check_text_exclusions(note)}
            self.assertIn(RejectionCode.REQUIRES_UNTRUSTED_CODE.value, codes, note)

        rejected_dev_notes = [
            "Impacts only dev server during local development",
            "Only affects the development server listener",
            "Reproducible only in dev server mode (dev-server-only)",
        ]
        for note in rejected_dev_notes:
            codes = {h["code"] for h in check_text_exclusions(note)}
            self.assertIn(RejectionCode.DEV_SERVER_ONLY.value, codes, note)

        # Explicit negations and normal production notes must pass
        allowed_notes = [
            "Verified on production build; does not require user to clone untrusted code; not dev server only.",
            "Confirmed against stock staging HTTP service on loopback.",
            "In scope for production binary.",
        ]
        for note in allowed_notes:
            self.assertEqual(check_text_exclusions(note), [], note)

    def test_registry_and_verifier_reject_disqualified_targets_and_dev_witnesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = ProofKernel(root / "verifier")

            # 1. Registry rejects explicit requires_untrusted_code TargetSpec
            clone_spec = TargetSpec(
                spec_id="clone-required",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(root),
                revision="1" * 40,
                ingress=IngressSpec(kind="file", requires_untrusted_code=True),
                benign_baseline=b"ok\n",
            )
            with self.assertRaises(KernelError) as ctx1:
                kernel.registry.register(clone_spec)
            self.assertIn(RejectionCode.REQUIRES_UNTRUSTED_CODE.value, str(ctx1.exception))

            # 2. Registry rejects dev-server-only TargetSpec (flag, argv, and webContract prefix)
            dev_spec = TargetSpec(
                spec_id="dev-only-app",
                kind=TargetKind.OCI_IMAGE,
                source_uri="registry.local/app",
                revision="registry.local/app@sha256:" + "2" * 64,
                ingress=IngressSpec(kind="protocol", argv=("npx", "vite", "dev")),
                benign_baseline=b"ok\n",
            )
            with self.assertRaises(KernelError) as ctx2:
                kernel.registry.register(dev_spec)
            self.assertIn(RejectionCode.DEV_SERVER_ONLY.value, str(ctx2.exception))

            dev_web_spec = TargetSpec(
                spec_id="dev-web-prefix",
                kind=TargetKind.WEB_CONTRACT,
                source_uri="http://127.0.0.1:5173",
                revision="3" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=b'{"steps":[]}',
                metadata={
                    "webContract": {
                        "allowedOrigins": ["http://127.0.0.1:5173"],
                        "allowedMethods": ["GET"],
                        "allowedPathPrefixes": ["/@fs/"],
                    }
                },
            )
            with self.assertRaises(KernelError) as ctx3:
                kernel.registry.register(dev_web_spec)
            self.assertIn(RejectionCode.DEV_SERVER_ONLY.value, str(ctx3.exception))

            # 3. Valid staging web contract registers fine, but a witness hitting /@fs/ is REFUTED by ProofKernel
            valid_web_spec = TargetSpec(
                spec_id="staging-web",
                kind=TargetKind.WEB_CONTRACT,
                source_uri="http://127.0.0.1:8080",
                revision="4" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=b'{"steps":[{"principal":"user-a","method":"GET","path":"/api/health"}]}',
                metadata={
                    "webContract": {
                        "allowedOrigins": ["http://127.0.0.1:8080"],
                        "allowedMethods": ["GET"],
                        "allowedPathPrefixes": ["/"],
                    }
                },
            )
            kernel.registry.register(valid_web_spec)

            dev_route_witness = json.dumps(
                {"steps": [{"principal": "user-a", "method": "GET", "path": "/@fs/etc/hostname"}]}
            ).encode("utf-8")
            receipt = kernel.verify("staging-web", OracleId.WEB_CROSS_TENANT_READ, dev_route_witness)
            self.assertEqual(receipt.status, VerdictStatus.REFUTED)
            self.assertTrue(receipt.differential_matrix.get("rejected"))
            codes = {r["code"] for r in receipt.differential_matrix.get("rejectionReasons", [])}
            self.assertIn(RejectionCode.DEV_SERVER_ONLY.value, codes)

            # 4. Explicit flags during verify() also immediately REFUTE without running target
            clone_receipt = kernel.verify(
                "staging-web",
                OracleId.WEB_CROSS_TENANT_READ,
                b'{"steps":[]}',
                requires_untrusted_code=True,
            )
            self.assertEqual(clone_receipt.status, VerdictStatus.REFUTED)
            clone_codes = {r["code"] for r in clone_receipt.differential_matrix.get("rejectionReasons", [])}
            self.assertIn(RejectionCode.REQUIRES_UNTRUSTED_CODE.value, clone_codes)

    def test_policy_signoff_and_promotion_are_non_waivable_for_exclusions(self) -> None:
        with self.assertRaises(KernelError):
            PolicySignOff(
                derivation_sha256="a" * 64,
                reviewer_id="reviewer-one",
                severity="High",
                program_scope_confirmed=True,
                requires_untrusted_code=True,
            )

        with self.assertRaises(KernelError):
            PolicySignOff(
                derivation_sha256="a" * 64,
                reviewer_id="reviewer-one",
                severity="High",
                program_scope_confirmed=True,
                dev_server_only=True,
            )

        with self.assertRaises(KernelError):
            PolicySignOff(
                derivation_sha256="a" * 64,
                reviewer_id="reviewer-one",
                severity="Medium",
                program_scope_confirmed=True,
                notes="Impacts only dev server when HMR is enabled",
            )

        # Even with a valid sign-off and allow_non_stock_tier=True, a rejected receipt stays non-reportable
        signoff = PolicySignOff(
            derivation_sha256="b" * 64,
            reviewer_id="reviewer-one",
            severity="High",
            program_scope_confirmed=True,
            allow_non_stock_tier=True,
            notes="Verified against production service.",
        )
        tampered_receipt = {
            "status": VerdictStatus.CONFIRMED.value,
            "derivationSha256": "b" * 64,
            "proofTier": ProofTier.STOCK_INGRESS.value,
            "trustBoundary": "isolated-verifier",
            "differentialMatrix": {
                "rejected": True,
                "rejectionReasons": [
                    {"code": RejectionCode.DEV_SERVER_ONLY.value, "detail": "dev server route"}
                ],
            },
        }
        promo = evaluate_promotion(tampered_receipt, signoff)
        self.assertFalse(promo["reportable"])
        self.assertTrue(promo["rejected"])
        self.assertIn(f"rejected:{RejectionCode.DEV_SERVER_ONLY.value}", promo["blockers"])

        # Passing an excluded TargetSpec directly to evaluate_promotion also blocks promotion
        bad_spec = TargetSpec(
            spec_id="clone-target",
            kind=TargetKind.GIT_BUILD,
            source_uri="/tmp/src",
            revision="5" * 40,
            ingress=IngressSpec(kind="file", requires_untrusted_code=True),
            benign_baseline=b"ok",
        )
        clean_receipt = {
            "status": VerdictStatus.CONFIRMED.value,
            "derivationSha256": "b" * 64,
            "proofTier": ProofTier.STOCK_INGRESS.value,
            "trustBoundary": "isolated-verifier",
        }
        promo2 = evaluate_promotion(clean_receipt, signoff, target_spec=bad_spec)
        self.assertFalse(promo2["reportable"])
        self.assertTrue(promo2["rejected"])
        self.assertIn(f"rejected:{RejectionCode.REQUIRES_UNTRUSTED_CODE.value}", promo2["blockers"])

    def test_prepass_skips_dev_server_files_and_exports_exclude_rejected_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            (repo / "src" / "dev-server").mkdir(parents=True)
            (repo / "src" / "prod.js").write_text(
                "export function render(el, x) { el.innerHTML = x; }\n",
                encoding="utf-8",
            )
            (repo / "src" / "dev-server" / "hmr.js").write_text(
                "export function devRender(el, x) { el.innerHTML = x; }\n",
                encoding="utf-8",
            )
            (repo / "webpack.dev.js").write_text(
                "const cp = require('child_process'); cp.exec('echo dev');\n",
                encoding="utf-8",
            )

            with CampaignStore(base / "campaign") as store:
                summary = run_prepass(store, repo, enable_external_scanners=False)
                self.assertEqual(summary["sourceFilesIndexed"], 1)
                self.assertEqual(summary["skippedExcluded"], 2)

                # Record a rejected receipt and confirm SARIF + Markdown exclude it by default
                rejected_receipt = {
                    "schemaVersion": 1,
                    "producer": "krineon-proof-kernel",
                    "status": "confirmed",
                    "reason": "rejected-finding[impacts-only-dev-server]",
                    "derivationSha256": "c" * 64,
                    "targetSpecId": "demo-app",
                    "targetSpecSha256": "d" * 64,
                    "oracleId": "web-cross-tenant-read",
                    "proofTier": "stock-ingress",
                    "trustBoundary": "local-unisolated",
                    "differentialMatrix": {
                        "rejected": True,
                        "rejectionReasons": [
                            {"code": RejectionCode.DEV_SERVER_ONLY.value, "detail": "dev server route"}
                        ],
                    },
                    "telemetryBlobs": {},
                    "createdAt": "2026-12-06T00:00:00+00:00",
                    "signature": None,
                }
                store.record_receipt(rejected_receipt, file_path="src/prod.js", start_line=1)

                sarif_default = export_sarif(store, source_root=repo, include_non_confirmed=False)
                self.assertEqual(sarif_default["runs"][0]["results"], [])
                md_default = export_markdown(store, source_root=repo, include_non_confirmed=False)
                self.assertIn("No confirmed verdicts recorded.", md_default)

                sarif_all = export_sarif(store, source_root=repo, include_non_confirmed=True)
                self.assertEqual(len(sarif_all["runs"][0]["results"]), 1)
                props = sarif_all["runs"][0]["results"][0]["properties"]
                self.assertTrue(props["rejected"])
                self.assertEqual(props["rejectionReasons"][0]["code"], RejectionCode.DEV_SERVER_ONLY.value)

    def test_cli_register_target_and_verify_enforce_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            campaign = base / "campaign"
            witness = base / "witness.bin"
            witness.write_bytes(b"SAMPLE\n")

            # register-target rejects --dev-server-only and --requires-untrusted-code
            for flag, expected_code in (
                ("--dev-server-only", RejectionCode.DEV_SERVER_ONLY.value),
                ("--requires-untrusted-code", RejectionCode.REQUIRES_UNTRUSTED_CODE.value),
            ):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(PROJECT / "scripts" / "krineon"),
                        "--compact",
                        "--campaign",
                        str(campaign),
                        "register-target",
                        "--spec-id",
                        "bad-spec",
                        "--source",
                        str(base),
                        "--revision",
                        "6" * 40,
                        flag,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 2, f"{proc.stdout}\n{proc.stderr}")
                self.assertIn(expected_code, proc.stderr)

            # Register a valid spec, then verify with --dev-server-only -> REFUTED (exit 1)
            ok_reg = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "register-target",
                    "--spec-id",
                    "valid-spec",
                    "--source",
                    str(base),
                    "--revision",
                    "7" * 40,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(ok_reg.returncode, 0, f"{ok_reg.stdout}\n{ok_reg.stderr}")

            ver = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT / "scripts" / "krineon"),
                    "--compact",
                    "--campaign",
                    str(campaign),
                    "verify",
                    "--spec-id",
                    "valid-spec",
                    "--oracle",
                    "asan-fault",
                    "--witness",
                    str(witness),
                    "--requires-untrusted-code",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(ver.returncode, 1, f"{ver.stdout}\n{ver.stderr}")
            receipt = json.loads(ver.stdout)
            self.assertEqual(receipt["status"], "refuted")
            self.assertTrue(receipt["differentialMatrix"]["rejected"])
            self.assertEqual(
                receipt["differentialMatrix"]["rejectionReasons"][0]["code"],
                RejectionCode.REQUIRES_UNTRUSTED_CODE.value,
            )


if __name__ == "__main__":
    unittest.main()
