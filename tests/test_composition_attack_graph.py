"""Neutral regression tests for compositional attack-graph pass, numeric UID oracle, and fact/assumption separation."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.cli import main as cli_main
from krineon.discovery import run_composition_analysis
from krineon.export import render_markdown
from krineon.kernel import (
    IngressSpec,
    KernelError,
    OracleId,
    PolicySignOff,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
)
from krineon.store import CampaignStore


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = cli_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class CompositionAttackGraphTests(unittest.TestCase):
    def test_compose_discovers_complete_control_plane_chain_and_negative_control_breaks_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "control_plane_fixture"
            (repo / "app").mkdir(parents=True)
            (repo / "deploy").mkdir(parents=True)

            (repo / "app" / "service.py").write_text(
                "import subprocess\n"
                "from pathlib import Path\n\n"
                "@app.post('/api/ipc/dispatch')\n"
                "def dispatch(target_unit: str, action: str):\n"
                "    # Vulnerable: list-based subprocess call with option-sensitive variable arg (no '--')\n"
                "    cmd = ['busctl', '--user', 'call', target_unit, '/org/demo', 'org.demo.Iface', action]\n"
                "    return subprocess.run(cmd, check=False)\n\n"
                "@app.post('/api/config/runtime')\n"
                "def save_runtime_env(body: str):\n"
                "    Path('/etc/demo-agent/runtime.env').write_text(body, encoding='utf-8')\n"
                "    return {'saved': True}\n",
                encoding="utf-8",
            )
            (repo / "deploy" / "demo-agent.service").write_text(
                "[Unit]\n"
                "Description=Owned Synthetic Control-Plane Worker\n\n"
                "[Service]\n"
                "User=root\n"
                "EnvironmentFile=/etc/demo-agent/runtime.env\n"
                "ExecStart=/usr/local/bin/demo-worker.sh\n",
                encoding="utf-8",
            )
            (repo / "deploy" / "nginx.conf").write_text(
                "server {\n"
                "    listen 0.0.0.0:8080;\n"
                "    location /api/ {\n"
                "        proxy_pass http://127.0.0.1:9000;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "deploy" / "org.demo.agent.conf").write_text(
                "<busconfig>\n"
                "  <policy user=\"root\">\n"
                "    <allow own=\"org.demo.Agent\"/>\n"
                "    <allow send_destination=\"org.freedesktop.systemd1\"/>\n"
                "  </policy>\n"
                "</busconfig>\n",
                encoding="utf-8",
            )

            camp = root / "campaign"
            rc, out, err = _run_cli(
                ["--compact", "--campaign", str(camp), "compose", "--source", str(repo)]
            )
            self.assertEqual(rc, 0, err)
            doc = json.loads(out)
            self.assertEqual(doc["counts"]["completeChains"], 1, doc)
            self.assertEqual(doc["counts"]["optionInjectionCandidates"], 1, doc)
            self.assertGreaterEqual(doc["counts"]["policies"], 2, doc)

            chain = doc["chains"][0]
            self.assertTrue(chain["complete"], chain)
            self.assertFalse(chain["promotable"])
            self.assertEqual(chain["score"], 7)
            self.assertEqual(chain["missingStages"], [])
            self.assertEqual(chain["tool"], "busctl")
            self.assertIn("demo-agent.service", chain["privilegedUnits"])
            self.assertTrue(
                any(lnk["path"] == "/etc/demo-agent/runtime.env" for lnk in chain["writeConsumeLinks"]),
                chain,
            )
            self.assertTrue(chain["demonstratedFacts"])
            self.assertTrue(chain["deploymentAssumptions"])
            self.assertIn("numericUidCanary", chain["requiredControls"])

            with CampaignStore(camp) as store:
                relations = {e["relation"] for e in store.list_edges()}
                self.assertTrue(
                    {"invokes_argv", "consumes_path", "switches_ipc_authority", "chain_member"}.issubset(
                        relations
                    ),
                    relations,
                )

            # Negative control: adding `--` guard before variable args eliminates option-injection chain
            safe_repo = root / "safe_fixture"
            (safe_repo / "app").mkdir(parents=True)
            (safe_repo / "app" / "service.py").write_text(
                "import subprocess\n\n"
                "@app.post('/api/ipc/dispatch')\n"
                "def dispatch(target_unit: str):\n"
                "    return subprocess.run(['busctl', '--user', 'status', '--', target_unit], check=False)\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "safe_camp") as safe_store:
                safe_res = run_composition_analysis(safe_store, safe_repo)
                self.assertEqual(safe_res["counts"]["optionInjectionCandidates"], 0, safe_res)
                self.assertEqual(safe_res["counts"]["completeChains"], 0, safe_res)

    def test_numeric_uid_privilege_oracle_and_fact_assumption_markdown_separation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            camp = root / "campaign"
            src = root / "fixture"
            src.mkdir()
            (src / "runner.py").write_text(
                "#!/usr/bin/env python3\n"
                "import json, subprocess, sys\n"
                "doc = json.loads(open(sys.argv[1], 'r', encoding='utf-8').read())\n"
                "if doc.get('mode') == 'trigger':\n"
                "    subprocess.run([doc['bin']], check=True)\n",
                encoding="utf-8",
            )

            kernel = ProofKernel(camp / "store" / "verifier")
            benign = json.dumps({"mode": "benign"}).encode("utf-8")
            witness = json.dumps({"mode": "trigger", "bin": "{krineonCanaryBin}"}).encode("utf-8")

            # 1. Expected UID matches current euid -> CONFIRMED and records numeric UID/EUID/GID
            spec_match = TargetSpec(
                spec_id="uid-match-demo",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="a" * 40,
                ingress=IngressSpec(kind="file", argv=()),
                build_command=("sh", "-c", "cp {src}/runner.py {out}/target && chmod +x {out}/target"),
                benign_baseline=benign,
                metadata={"boundary": {"expectedUid": os.geteuid()}},
            )
            kernel.registry.register(spec_match)
            rec_ok = kernel.verify(
                "uid-match-demo",
                OracleId.NATIVE_COMMAND_EXEC,
                witness,
                repetitions=2,
                require_sandbox=False,
            )
            self.assertEqual(rec_ok.status, VerdictStatus.CONFIRMED, rec_ok.to_dict())
            run0_details = rec_ok.differential_matrix["witnessRuns"][0]["details"]
            self.assertEqual(run0_details["childUid"], os.getuid())
            self.assertEqual(run0_details["childEuid"], os.geteuid())
            self.assertEqual(run0_details["childGid"], os.getgid())

            # 2. Expected UID mismatch -> REFUTED fail-closed
            spec_mismatch = TargetSpec(
                spec_id="uid-mismatch-demo",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="b" * 40,
                ingress=IngressSpec(kind="file", argv=()),
                build_command=("sh", "-c", "cp {src}/runner.py {out}/target && chmod +x {out}/target"),
                benign_baseline=benign,
                metadata={"boundary": {"expectedUid": os.geteuid() + 99999}},
            )
            kernel.registry.register(spec_mismatch)
            rec_bad = kernel.verify(
                "uid-mismatch-demo",
                OracleId.NATIVE_COMMAND_EXEC,
                witness,
                repetitions=2,
                require_sandbox=False,
            )
            self.assertEqual(rec_bad.status, VerdictStatus.REFUTED, rec_bad.to_dict())
            self.assertIn("expectedUid", rec_bad.reason)

            # 3. requirePrivilegeGain when non-root euid == callerUid -> REFUTED fail-closed
            if os.geteuid() != 0:
                spec_gain = TargetSpec(
                    spec_id="uid-gain-demo",
                    kind=TargetKind.GIT_BUILD,
                    source_uri=str(src),
                    revision="c" * 40,
                    ingress=IngressSpec(kind="file", argv=()),
                    build_command=("sh", "-c", "cp {src}/runner.py {out}/target && chmod +x {out}/target"),
                    benign_baseline=benign,
                    metadata={"boundary": {"requirePrivilegeGain": True}},
                )
                kernel.registry.register(spec_gain)
                rec_gain = kernel.verify(
                    "uid-gain-demo",
                    OracleId.NATIVE_COMMAND_EXEC,
                    witness,
                    repetitions=2,
                    require_sandbox=False,
                )
                self.assertEqual(rec_gain.status, VerdictStatus.REFUTED, rec_gain.to_dict())
                self.assertIn("privilege transition", rec_gain.reason)

            # 4. record-lead CLI with --fact / --assumption / --control + Markdown rendering
            with CampaignStore(camp) as store:
                store.record_receipt(rec_ok.to_dict(), file_path="runner.py", start_line=4)

            rc, out, err = _run_cli(
                [
                    "--compact",
                    "--campaign",
                    str(camp),
                    "record-lead",
                    "--title",
                    "Control-plane option injection chain",
                    "--summary",
                    "Demonstrated argv injection + write + reload activation in owned lab.",
                    "--severity",
                    "Critical",
                    "--confidence",
                    "conditional",
                    "--file-path",
                    "app/service.py",
                    "--fact",
                    "Unauthenticated route denied with 401; authenticated request crossed to system bus.",
                    "--assumption",
                    "Production reverse proxy exposes /api/ without upstream allowlist.",
                    "--control",
                    "authFailAndPass=true",
                    "--control",
                    "inertWriteOnly=true",
                ]
            )
            self.assertEqual(rc, 0, err)
            lead_doc = json.loads(out)
            self.assertEqual(lead_doc["payload"]["matchedControls"]["authFailAndPass"], True)

            with CampaignStore(camp) as store:
                md = render_markdown(store)
            self.assertIn("Observed Privilege (Numeric UID)", md)
            self.assertIn("Demonstrated Facts:", md)
            self.assertIn("Deployment Assumptions (Unverified):", md)
            self.assertIn("`authFailAndPass=True`", md)

            # 5. PolicySignOff still enforces mandatory exclusions across deployment_assumptions
            with self.assertRaises(KernelError):
                PolicySignOff(
                    derivation_sha256=rec_ok.derivation_sha256,
                    reviewer_id="sec-reviewer",
                    severity="High",
                    program_scope_confirmed=True,
                    deployment_assumptions=("only works against vite dev server with HMR",),
                )

    def test_profile_control_plane_card_and_skill_budget(self) -> None:
        for name in ("profile-control-plane.md", "profile-protocol-audit.md"):
            card = PROJECT / "references" / name
            self.assertTrue(card.is_file(), name)
            self.assertLess(len(card.read_text(encoding="utf-8").splitlines()), 150)
        self.assertLessEqual((PROJECT / "SKILL.md").stat().st_size, 4096)

    def test_blindspots_coverage_drift_and_calibrated_variant_sweep(self) -> None:
        from krineon.discovery import run_blindspot_audit, sweep_sibling_variants

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "pkg_a" / "src").mkdir(parents=True)
            (repo / "pkg_b" / "src").mkdir(parents=True)
            (repo / "pkg_a" / "tests").mkdir(parents=True)

            (repo / "pkg_a" / "src" / "component.rs").write_text(
                "pub fn helper(d: &Path, n: &str) { let _x = util::make_component_path(d, n); }\n"
                "pub fn download(d: &Path, n: &str) {\n"
                "    let _p = util::make_component_path(d, n);\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "pkg_a" / "src" / "claim.rs").write_text(
                "pub fn check(d: &Path, n: &str) { let _q = util::make_component_path(d, n); }\n",
                encoding="utf-8",
            )
            (repo / "pkg_b" / "src" / "signer.rs").write_text("pub fn sign() {}\n", encoding="utf-8")
            (repo / "pkg_b" / "src" / "verify.rs").write_text("pub fn verify() {}\n", encoding="utf-8")
            (repo / "pkg_a" / "tests" / "unit.rs").write_text("#[test] fn t() {}\n", encoding="utf-8")

            (repo / "Cargo.lock").write_text(
                '[[package]]\nname = "ring"\nversion = "0.16.20"\n\n'
                '[[package]]\nname = "ring"\nversion = "0.17.8"\n\n'
                '[[package]]\nname = "log"\nversion = "0.4.20"\n\n'
                '[[package]]\nname = "log"\nversion = "0.4.22"\n',
                encoding="utf-8",
            )
            (repo / "package-lock.json").write_text(
                json.dumps({
                    "packages": {
                        "": {},
                        "node_modules/jsonwebtoken": {"version": "8.5.1"},
                        "node_modules/sub/node_modules/jsonwebtoken": {"version": "9.0.2"},
                    }
                }),
                encoding="utf-8",
            )

            # 1. Calibrated variant sweep: positive control passes and catches both siblings
            patch_bytes = (
                b"diff --git a/pkg_a/src/component.rs b/pkg_a/src/component.rs\n"
                b"--- a/pkg_a/src/component.rs\n"
                b"+++ b/pkg_a/src/component.rs\n"
                b"@@ -2,3 +2,4 @@\n"
                b" pub fn download(d: &Path, n: &str) {\n"
                b"+    validate(n);\n"
                b"     let _p = util::make_component_path(d, n);\n"
                b" }\n"
            )
            good_sweep = sweep_sibling_variants(repo, patch_diff=patch_bytes)
            self.assertTrue(good_sweep["calibrationPassed"], good_sweep)
            self.assertTrue(
                any(h["filePath"] == "pkg_a/src/component.rs" and h["line"] == 3 for h in good_sweep["calibrationHits"]),
                good_sweep,
            )
            sib_set = {(h["filePath"], h["line"]) for h in good_sweep["siblings"]}
            self.assertIn(("pkg_a/src/component.rs", 1), sib_set)
            self.assertIn(("pkg_a/src/claim.rs", 1), sib_set)
            self.assertNotIn(("pkg_a/src/component.rs", 3), sib_set)

            # Bad keyword filter fails positive-control calibration (warns not to trust 0 siblings)
            bad_sweep = sweep_sibling_variants(repo, patch_diff=patch_bytes, keywords=["nonexistent_symbol"])
            self.assertFalse(bad_sweep["calibrationPassed"], bad_sweep)
            self.assertEqual(bad_sweep["siblingCount"], 0)

            # 2. Blindspots audit via CLI (coverage diff, worker dossier pickup, asymmetry, drift, stale path)
            camp = root / "campaign"
            (camp / "workers" / "w1").mkdir(parents=True)
            (camp / "workers" / "w1" / "dossier.md").write_text(
                "Reviewed pkg_a/src/claim.rs and confirmed input handling.\n",
                encoding="utf-8",
            )
            with CampaignStore(camp) as store:
                store.upsert_node(
                    "CHECKOUT-1",
                    "isolated_checkout",
                    fingerprint="abc",
                    payload={"isolatedPath": str(repo)},
                )
                store.record_receipt(
                    {
                        "schemaVersion": 1,
                        "status": "confirmed",
                        "reason": "differential verification passed",
                        "derivationSha256": "d" * 64,
                        "targetSpecId": "demo-spec",
                        "targetSpecSha256": "e" * 64,
                        "oracleId": "asan-fault",
                        "proofTier": "harness-only",
                        "trustBoundary": "local-unisolated",
                        "differentialMatrix": {},
                        "telemetryBlobs": {},
                    },
                    file_path="pkg_a/src/component.rs",
                    start_line=3,
                )
                store.record_lead(
                    title="Stale path lead",
                    summary="References deleted file",
                    file_path="deleted/ghost.rs",
                    deployment_assumptions=["Assumes prod config"],
                )

            # CLI resolves isolated_checkout automatically when --source is omitted
            rc, out, err = _run_cli(["--compact", "--campaign", str(camp), "blindspots"])
            self.assertEqual(rc, 0, err)
            rep = json.loads(out)
            cov = rep["coverage"]
            self.assertEqual(cov["totalProductionFiles"], 4, cov)
            self.assertEqual(cov["totalTestFiles"], 1, cov)
            self.assertEqual(cov["examinedProductionFiles"], 2, cov)  # component.rs (store) + claim.rs (worker dossier)
            self.assertEqual(cov["unexaminedProductionFiles"], 2, cov)
            self.assertEqual(cov["zeroCoveragePackages"], [{"package": "pkg_b", "productionFiles": 2}])
            self.assertIn("deleted/ghost.rs", cov["staleStorePaths"])

            sec_pkgs = {d["package"] for d in rep["versionDrift"]["securityCriticalDrift"]}
            self.assertEqual(sec_pkgs, {"ring", "jsonwebtoken"}, rep["versionDrift"])
            self.assertEqual(rep["versionDrift"]["otherMultiVersionCount"], 1)

            lenses = {b["lens"] for b in rep["blindspots"]}
            self.assertTrue(
                {
                    "file-coverage-diff",
                    "asymmetric-oracle-density",
                    "proof-tier-asymmetry",
                    "lockfile-version-drift",
                    "stale-store-entries",
                }.issubset(lenses),
                rep["blindspots"],
            )

            # Direct Python call with explicit --source matches CLI
            with CampaignStore(camp) as store:
                direct = run_blindspot_audit(store, repo)
                self.assertEqual(direct["coverage"]["coverageRatio"], 0.5)


if __name__ == "__main__":
    unittest.main()
