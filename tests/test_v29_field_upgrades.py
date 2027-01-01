"""Neutral local regression tests for Krineon v2.9 field-driven upgrades (6 pillars)."""

from __future__ import annotations

import http.server
import json
import stat
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from krineon.discovery.artifacts import ArtifactError, extract_artifact, index_artifact, restore_sources
from krineon.discovery.mental_model import check_model_contradictions, record_model_rule
from krineon.discovery.research_loop import (
    NOTEBOOK_CATEGORIES,
    SANDBOX_TEMPORAL_WINDOW_RUBRIC,
    add_notebook_entry,
    build_subsystem_challenge_packet,
    record_territory_map,
)
from krineon.discovery.risk_spec import evaluate_spec_rule, record_spec_rule
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.kernel.drivers.web_broker import PrincipalCredentials, PrincipalVault, WebBrokerDriver
from krineon.store import CampaignStore


def _make_script(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _init_git_repo(repo: Path) -> str:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()


def _build_asar(dest: Path, files: dict[str, bytes], *, symlink_name: str = "") -> Path:
    """Build a valid minimal Electron ASAR archive in pure Python for neutral offline tests."""
    payload = bytearray()
    tree: dict[str, Any] = {"files": {}}
    for rel, content in sorted(files.items()):
        parts = rel.split("/")
        cur = tree["files"]
        for d in parts[:-1]:
            cur = cur.setdefault(d, {"files": {}})["files"]
        off = len(payload)
        payload.extend(content)
        cur[parts[-1]] = {"size": len(content), "offset": str(off)}
    if symlink_name:
        tree["files"][symlink_name] = {"link": "../outside.txt"}
    header_json = json.dumps(tree, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    inner_payload_size = 4 + len(header_json) + pad
    header_size = 4 + inner_payload_size
    blob = struct.pack("<4I", 4, header_size, inner_payload_size, len(header_json)) + header_json + (b"\x00" * pad) + bytes(payload)
    dest.write_bytes(blob)
    return dest


class KrineonV29FieldUpgradesTests(unittest.TestCase):
    def test_upgrade1_multi_backend_and_sibling_mode_spec_parity_matrix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v29-spec-") as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "tls.py").write_text("def verify_cert(mode, ok):\n    return ok\n", encoding="utf-8")
            # Backend A strictly rejects all invalid inputs (exit 1); Backend B accepts hostname mode (exit 0)
            drv_strict = root / "backend_a.py"
            drv_strict.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            drv_permissive = root / "backend_b.py"
            drv_permissive.write_text(
                "import sys\n"
                "data = open(sys.argv[1], 'rb').read().decode('utf-8', 'replace')\n"
                "sys.exit(0 if 'hostname' in data else 1)\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "camp") as store:
                rec = record_spec_rule(
                    store,
                    source_ref="TLS-Contract §4.2",
                    modality="MUST",
                    rule_text="Reject missing server certificate across every TLS backend and address mode",
                    must_reject_input="no-cert:hostname",
                )
                rid = rec["specRuleId"]

                # Matrix across 2 sibling drivers x 2 sibling modes (ip vs hostname)
                res = evaluate_spec_rule(
                    store,
                    None,
                    spec_rule_id=rid,
                    source_root=src,
                    matrix_drivers=(drv_strict, drv_permissive),
                    matrix_inputs=(("ip", b"no-cert:ip"), ("hostname", b"no-cert:hostname")),
                )
                self.assertEqual(res["status"], "VIOLATED_PERMISSIVE")
                self.assertTrue(res["violated"])
                self.assertTrue(res["parityDisagreement"])
                self.assertEqual(len(res["matrixResults"]), 4)
                self.assertEqual(res["violatingBackends"], ["backend_b.py[hostname]"])
                self.assertEqual(len(res["enforcingBackends"]), 3)
                self.assertIsNotNone(res["leadId"])

                # If both backends enforce all modes -> ENFORCED with no parity disagreement
                res_ok = evaluate_spec_rule(
                    store,
                    None,
                    spec_rule_id=rid,
                    source_root=src,
                    matrix_drivers=(drv_strict,),
                    matrix_inputs=(("ip", b"no-cert:ip"), ("hostname", b"no-cert:hostname")),
                )
                self.assertEqual(res_ok["status"], "ENFORCED")
                self.assertFalse(res_ok["parityDisagreement"])

    def test_upgrade2_three_phase_sandbox_temporal_window_coaching(self) -> None:
        self.assertIn("guard_window", NOTEBOOK_CATEGORIES)
        self.assertIn("preGuardIntake", SANDBOX_TEMPORAL_WINDOW_RUBRIC)
        self.assertIn("postGuardCallbacks", SANDBOX_TEMPORAL_WINDOW_RUBRIC)
        self.assertIn("declaredVsOsEnforcement", SANDBOX_TEMPORAL_WINDOW_RUBRIC)
        with tempfile.TemporaryDirectory(prefix="krineon-v29-win-") as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "sandbox").mkdir(parents=True)
            (src / "sandbox" / "runner.py").write_text("def run_untrusted(fn):\n    return fn()\n", encoding="utf-8")
            with CampaignStore(root / "camp") as store:
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="sandbox/runner.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="guard active only during call; returned object callbacks run after disarm",
                    state_flow="untrusted callable runs inside window and returns host-reachable value",
                )
                nb = add_notebook_entry(
                    store,
                    module="sandbox",
                    category="guard_window",
                    subject="run_untrusted",
                    note="guard disarms on return before host invokes toString/getter",
                    site="sandbox/runner.py:1",
                    source_root=src,
                    actor="worker-a",
                )
                self.assertEqual(nb["category"], "guard_window")
                pkt = build_subsystem_challenge_packet(store, subsystem="sandbox", source_root=src)
                self.assertEqual(pkt["sandboxTemporalWindowRubric"], SANDBOX_TEMPORAL_WINDOW_RUBRIC)
                self.assertIn("TEMPORAL-WINDOW CHECK", pkt["adversarialDirective"])

    def test_upgrade3_pre_reject_mutation_detection_truncation_on_nonzero_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v29-trunc-") as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            # Simulates a tool that truncates an existing file on item #1, then exits 1 on item #2!
            _make_script(
                src / "trunc_before_reject.py",
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "protected = sys.argv[1]\n"
                "data = sys.stdin.read()\n"
                "if 'TRUNCATE' in data:\n"
                "    open(f'{protected}/sentinel.txt', 'wb').close()\n"
                "    sys.exit(23)\n"
                "sys.exit(0)\n",
            )
            rev = _init_git_repo(src)
            kernel = ProofKernel(root / "state")
            spec = TargetSpec(
                spec_id="trunc-target",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="stdin", argv=("{protectedDir}",)),
                build_command=("sh", "-c", "cp {src}/trunc_before_reject.py {out}/target && chmod +x {out}/target"),
                benign_baseline=b"SAFE\n",
                metadata={"boundary": {"seedSentinel": True, "allowNonZeroExit": False}},
            )
            kernel.registry.register(spec)

            # Even though allowNonZeroExit=False and the target exited 23, pre-reject truncation MUST confirm!
            rec_int = kernel.verify(
                "trunc-target",
                OracleId.NATIVE_INTEGRITY_BYPASS,
                b"TRUNCATE\n",
                repetitions=2,
                require_sandbox=False,
            )
            self.assertEqual(rec_int.status, VerdictStatus.CONFIRMED, rec_int.reason)
            run0 = rec_int.differential_matrix["witnessRuns"][0]
            self.assertEqual(run0["reason"], "mutated-before-reject")
            self.assertTrue(run0["details"]["mutatedBeforeReject"])
            self.assertIn("sentinel.txt", run0["details"]["truncatedToZeroFiles"])

            rec_esc = kernel.verify(
                "trunc-target",
                OracleId.NATIVE_PATH_ESCAPE,
                b"TRUNCATE\n",
                repetitions=2,
                require_sandbox=False,
            )
            self.assertEqual(rec_esc.status, VerdictStatus.CONFIRMED, rec_esc.reason)
            self.assertTrue(rec_esc.differential_matrix["witnessRuns"][0]["details"]["mutatedBeforeReject"])

    def test_upgrade4_browser_redirect_fragment_token_leak_oracle(self) -> None:
        # Neutral local OAuth-style redirect endpoint that concatenates token onto redirect_uri preserving #fragment!
        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/authorize":
                    redir = (qs.get("redirect_uri") or [""])[0]
                    tok = (qs.get("tok") or [""])[0]
                    # Buggy concatenation: appends ?code=<tok> after caller's #fragment -> browser preserves fragment!
                    loc = f"{redir}?code={tok}"
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.end_headers()
                    return
                if parsed.path == "/safe":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"safe")
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        origin = f"http://127.0.0.1:{srv.server_address[1]}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        try:
            # Neutral local browser simulator that follows 302 Location preserving #fragment and posts to OOB /collect
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args: Any) -> Any:
                    return None

            opener = urllib.request.build_opener(_NoRedirect())

            def _mock_redirect_browser(_principal: str, steps: list[dict[str, Any]], tokens: dict[str, str]) -> dict[str, Any]:
                for st in steps:
                    raw_path = str(st.get("path") or "/")
                    for k, v in tokens.items():
                        raw_path = raw_path.replace(k, v)
                    url = f"{origin}{raw_path}"
                    try:
                        opener.open(url, timeout=5)
                    except urllib.error.HTTPError as err:
                        if err.code in (301, 302, 303, 307, 308):
                            loc = err.headers.get("Location") or ""
                            sp = urllib.parse.urlsplit(loc)
                            # Browser requests OOB HTML page (stripping #fragment on wire) then JS posts location.hash to /collect!
                            base_oob = f"{sp.scheme}://{sp.netloc}"
                            urllib.request.urlopen(f"{base_oob}{sp.path}", timeout=5).read()
                            payload = json.dumps(
                                {
                                    "hash": f"#{sp.fragment}" if sp.fragment else "",
                                    "search": f"?{sp.query}" if sp.query else "",
                                    "href": loc,
                                    "referrer": url,
                                }
                            ).encode("utf-8")
                            req = urllib.request.Request(
                                f"{base_oob}/collect/{tokens.get('{nonce}', '')}",
                                data=payload,
                                headers={"Content-Type": "application/json"},
                                method="POST",
                            )
                            urllib.request.urlopen(req, timeout=5).read()
                return {"ran": True, "isolatedProfile": True, "stepsExecuted": len(steps)}

            vault = PrincipalVault({"victim": PrincipalCredentials("victim", "t1", headers={"X-User": "victim"})})
            with tempfile.TemporaryDirectory(prefix="krineon-v29-tok-") as tmp:
                kernel = ProofKernel(
                    Path(tmp) / "state",
                    drivers={TargetKind.WEB_CONTRACT: WebBrokerDriver(vault, browser_executor=_mock_redirect_browser)},
                )
                benign = json.dumps(
                    {
                        "tokenLeakCheck": {
                            "ownerPrincipal": "victim",
                            "victimBrowserSteps": [{"action": "goto", "path": "/safe"}],
                        }
                    }
                ).encode("utf-8")
                spec = TargetSpec(
                    spec_id="neutral-oauth",
                    kind=TargetKind.WEB_CONTRACT,
                    source_uri=origin,
                    revision="neutral-1",
                    ingress=IngressSpec(kind="http-steps"),
                    benign_baseline=benign,
                    metadata={
                        "webContract": {
                            "allowedOrigins": [origin],
                            "allowedMethods": ["GET"],
                            "allowedPathPrefixes": ["/"],
                            "maxRequestsPerRun": 16,
                        }
                    },
                )
                kernel.registry.register(spec)

                attack = json.dumps(
                    {
                        "tokenLeakCheck": {
                            "ownerPrincipal": "victim",
                            "victimBrowserSteps": [
                                {"action": "goto", "path": "/authorize?redirect_uri={oobUrl}%23frag&tok={verifierToken}"}
                            ],
                            "controlBrowserSteps": [{"action": "goto", "path": "/safe"}],
                        }
                    }
                ).encode("utf-8")

                rec = kernel.verify("neutral-oauth", OracleId.WEB_TOKEN_LEAK, attack, repetitions=2, require_sandbox=False)
                self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.reason)
                det = rec.differential_matrix["witnessRuns"][0]["details"]
                self.assertIn("hash", det["leakedVia"])
                self.assertTrue(det["controlChecked"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_upgrade5_ai_mental_model_contradiction_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v29-model-") as tmp:
            with CampaignStore(Path(tmp) / "camp") as store:
                # 1. Write-vs-Trust Inversion
                record_model_rule(
                    store,
                    category="field_policy",
                    subject="profile.role",
                    rule="writableBy=client; clientModify allowed on profile PATCH",
                )
                record_model_rule(
                    store,
                    category="trust_state",
                    subject="profile.role",
                    rule="trustedFor=role,jwt; embedded into signed auth token",
                )
                # 2. Parent-Child Policy Drop
                record_model_rule(
                    store,
                    category="endpoint_policy",
                    subject="/storypost",
                    rule="guards=readPrivacy,ownerCheck",
                )
                record_model_rule(
                    store,
                    category="endpoint_policy",
                    subject="/addcomment",
                    rule="parent=/storypost; guards=syntax",
                )
                # 3. Alternate Lifecycle Gate Bypass
                record_model_rule(
                    store,
                    category="lifecycle_transition",
                    subject="account",
                    rule="from=pending; to=active; via=signup; gates=approved",
                )
                record_model_rule(
                    store,
                    category="lifecycle_transition",
                    subject="account",
                    rule="from=pending; to=active; via=password-reset; gates=none",
                )

                # Zero source_root needed: 100% mechanical over AI-recorded model/notebook entries!
                found = check_model_contradictions(store, None)
                kinds = {c["kind"] for c in found}
                self.assertEqual(kinds, {"write-trust-inversion", "parent-child-policy-drop", "lifecycle-gate-bypass"})

    def test_upgrade6_offline_asar_unpacker_and_jadx_restoration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v29-art-") as tmp:
            root = Path(tmp)
            # 1. Pure-Python .asar indexing & bounded extraction
            asar_path = _build_asar(
                root / "app.asar",
                {
                    "main.js": b"console.log('main');\n",
                    "preload/bridge.ts": b"export const api = {};\n",
                },
            )
            idx = index_artifact(asar_path)
            self.assertEqual(idx["kind"], "asar")
            self.assertEqual(idx["memberCount"], 3)  # main.js, preload dir, preload/bridge.ts

            ext_dir = root / "extracted"
            ext = extract_artifact(asar_path, ext_dir)
            self.assertEqual(ext["kind"], "asar")
            self.assertEqual((ext_dir / "main.js").read_bytes(), b"console.log('main');\n")
            self.assertEqual((ext_dir / "preload" / "bridge.ts").read_bytes(), b"export const api = {};\n")

            # Symlink escape inside .asar MUST be rejected fail-closed!
            bad_asar = _build_asar(root / "evil.asar", {"ok.js": b"1"}, symlink_name="escape")
            with self.assertRaises(ArtifactError):
                extract_artifact(bad_asar, root / "extracted-bad")

            # 2. Offline bwrap --unshare-net jadx restoration for .apk / .dex / .jar
            dex_dir = root / "dex_in"
            dex_dir.mkdir()
            (dex_dir / "classes.dex").write_bytes(b"dex\n035\x00dummy")
            restored_out = root / "restored"

            def _fake_which(name: str) -> str | None:
                if name == "jadx":
                    return "/usr/bin/jadx"
                if name == "bwrap":
                    return "/usr/bin/bwrap"
                return None

            captured_cmds: list[list[str]] = []

            def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
                captured_cmds.append(list(cmd))
                out_d = Path(kwargs["cwd"])
                (out_d / "App.java").write_text("class App {}\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, b"", b"")

            with mock.patch("krineon.discovery.artifacts.shutil.which", side_effect=_fake_which), mock.patch(
                "krineon.discovery.artifacts.subprocess.run", side_effect=_fake_run
            ):
                cov = restore_sources(dex_dir, restored_out)
            self.assertEqual(cov["restoredCount"], 1)
            self.assertEqual(cov["restored"][0]["method"], "jadx")
            self.assertTrue(captured_cmds)
            self.assertIn("--unshare-net", captured_cmds[0])
            self.assertIn("/usr/bin/jadx", captured_cmds[0])


if __name__ == "__main__":
    unittest.main()
