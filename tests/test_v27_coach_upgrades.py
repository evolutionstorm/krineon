"""Neutral local regression tests for Krineon v2.7 Coach-First Upgrades (P0-1..P0-4, P1-1)."""

from __future__ import annotations

import http.server
import json
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from krineon.discovery.chains import plan_chains
from krineon.discovery.research_loop import (
    WEAPONIZATION_RUBRIC,
    add_notebook_entry,
    build_subsystem_challenge_packet,
    claim_tension,
    epoch_status,
    get_campaign_scope,
    list_research_primitives,
    push_tension,
    record_territory_map,
    set_campaign_scope,
    submit_subsystem_challenge,
    submit_tension,
)
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.kernel.drivers.http_lab import _eval_visible_assertions
from krineon.kernel.drivers.web_broker import PrincipalCredentials, PrincipalVault, WebBrokerDriver
from krineon.kernel.spec import KernelError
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


def _seed_reached_experiment(
    store: CampaignStore,
    exp_id: str,
    *,
    actor: str,
    file_path: str,
    lines: list[int],
    status: str = "COMPLETED",
    invariant_broken: bool = False,
) -> None:
    store.upsert_node(
        exp_id,
        "experiment",
        fingerprint=exp_id,
        payload={
            "actor": actor,
            "targetReached": True,
            "status": status,
            "invariantBroken": invariant_broken,
            "touchedFiles": [file_path],
            "executedLinesByFile": {file_path: lines},
        },
    )


class KrineonV27CoachUpgradesTests(unittest.TestCase):
    def test_p0_1_and_p0_2_confirmed_primitive_escalation_rubric_and_finish_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v27-prim-") as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "pkg").mkdir(parents=True)
            (src / "pkg" / "router.py").write_text(
                "def resolve_view(path, cache):\n"
                "    if path in cache:\n"
                "        return cache[path]\n"
                "    return {'view': path}\n",
                encoding="utf-8",
            )
            (src / "pkg" / "auth.py").write_text(
                "def check_acl(principal, resource):\n"
                "    return principal == resource.owner\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "camp") as store:
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="pkg/router.py",
                    start_line=1,
                    end_line=4,
                    actor="worker-a",
                    invariants="cache key must match active target path and principal scope",
                    state_flow="incoming path enters resolve_view and returns cached entry",
                )
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="pkg/auth.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="check_acl enforces principal equals resource owner before action",
                    state_flow="operation handler checks principal against resource owner",
                )
                add_notebook_entry(
                    store,
                    module="pkg",
                    category="trust_state",
                    subject="view_cache",
                    note="cached view objects may carry bound action handles across navigations",
                    site="pkg/router.py:2",
                    source_root=src,
                    actor="worker-a",
                )
                t = push_tension(
                    store,
                    title="Cache key desync across route transitions",
                    site="pkg/router.py:2",
                    second_site="pkg/auth.py:1",
                    module="pkg",
                    question="Can stale cache entry outlive route transition?",
                    source_root=src,
                    actor="worker-a",
                )
                tid = t["tensionId"]
                _seed_reached_experiment(
                    store,
                    "EXP-break01",
                    actor="worker-a",
                    file_path="pkg/router.py",
                    lines=[1, 2, 3],
                    invariant_broken=True,
                )

                # P0-1: Ban closing a real invariant/differential break as falsified-safe
                with self.assertRaises(ValueError) as cm:
                    submit_tension(
                        store,
                        tension_id=tid,
                        worker="worker-a",
                        resolution="falsified-safe",
                        evidence="EXP-break01",
                        guards=("pkg/auth.py:1-2",),
                        notes="reproducible desync observed but seemed self-only",
                        source_root=src,
                    )
                self.assertIn("confirmed-primitive", str(cm.exception))

                # P0-1: Record confirmed-primitive -> creates PRIM-* and auto-spawns high-priority TENSION-ESC-*
                sub = submit_tension(
                    store,
                    tension_id=tid,
                    worker="worker-a",
                    resolution="confirmed-primitive",
                    evidence="EXP-break01",
                    produces=("guard-bypass",),
                    apparent_limit="Observed desync only in a single-account local navigation test",
                    notes="cache key returns stale view descriptor after route change",
                    source_root=src,
                )
                prim_id = sub["primitiveId"]
                esc_id = sub["escalationTensionId"]
                self.assertTrue(prim_id.startswith("PRIM-"))
                self.assertTrue(esc_id.startswith("TENSION-ESC-"))

                # P0-2: Fresh worker claims TENSION-ESC-* and receives 3-Question Weaponization Rubric
                claimed = claim_tension(store, worker="worker-esc", tension_id=esc_id, source_root=src)
                self.assertTrue(claimed["claimed"])
                self.assertTrue(claimed["isEscalation"])
                self.assertEqual(claimed["weaponizationRubric"], WEAPONIZATION_RUBRIC)
                self.assertEqual(claimed["primitive"]["primitiveId"], prim_id)

                _seed_reached_experiment(
                    store,
                    "EXP-esc01",
                    actor="worker-esc",
                    file_path="pkg/router.py",
                    lines=[1, 2, 3],
                    invariant_broken=False,
                )

                # P0-2: Closing TENSION-ESC-* as falsified-safe WITHOUT all 3 rubric answers is refused
                with self.assertRaises(ValueError) as cm_rub:
                    submit_tension(
                        store,
                        tension_id=esc_id,
                        worker="worker-esc",
                        resolution="falsified-safe",
                        evidence="EXP-esc01",
                        guards=("pkg/auth.py:1-2",),
                        notes="could not escalate in quick check",
                        source_root=src,
                    )
                self.assertIn("Weaponization Rubric", str(cm_rub.exception))

                # Seed CPG consumer query + second reached experiment to satisfy v2.8 Exhaust-All-Consumers gate
                store.upsert_node(
                    "OBS-TOOL-CPG-test01",
                    "observation",
                    fingerprint="OBS-TOOL-CPG-test01",
                    payload={
                        "tool": "cpg",
                        "queryKind": "callers",
                        "target": "resolve_view",
                        "results": [
                            {"name": "render_phase", "filePath": "pkg/router.py", "startLine": 1},
                            {"name": "prefetch_phase", "filePath": "pkg/auth.py", "startLine": 1},
                        ],
                        "zeroCallers": False,
                    },
                )
                _seed_reached_experiment(
                    store,
                    "EXP-esc02",
                    actor="worker-esc",
                    file_path="pkg/auth.py",
                    lines=[1, 2],
                    invariant_broken=False,
                )

                # Closing WITH substantive answers to all 3 rubric axes + all CPG consumers closes TENSION-ESC-*...
                closed_esc = submit_tension(
                    store,
                    tension_id=esc_id,
                    worker="worker-esc",
                    resolution="falsified-safe",
                    evidence="EXP-esc01",
                    guards=("pkg/auth.py:1-2",),
                    rubric_authority="Tested bound closures and token descriptors; none are stored inside the cache entry.",
                    rubric_two_principal="Modeled isolated Account B inviting Account A; separate session keys prevent sharing.",
                    rubric_desync="Verified visible route and execution handler both read the canonical validated path.",
                    consumer_query="OBS-TOOL-CPG-test01",
                    consumers_tested=("render_phase|EXP-esc01", "prefetch_phase|EXP-esc02"),
                    notes="all 3 weaponization axes tested dynamically without boundary crossing",
                    source_root=src,
                )
                self.assertEqual(closed_esc["status"], "resolved")
                self.assertIn("weaponizationRubricAnswers", closed_esc)

                # ...yet finish/Epoch 3 STILL stays locked until PRIM-* is promoted to VRD-* OR Challenger-attested!
                ep = epoch_status(store, src)
                self.assertFalse(ep["finishUnlocked"])
                self.assertIn(prim_id, ep["unresolvedPrimitives"])
                self.assertTrue(any(prim_id in b for b in ep["finishBlockers"]))

    def test_p0_3_dual_browser_multi_principal_confused_deputy_and_authz_oracles(self) -> None:
        # Neutral local HTTP server with two isolated principals ("victim" owning Alpha, "attacker" owning Bravo).
        # Victim visiting /bravo sees "Workspace Bravo" (NOT "Workspace Alpha"), while clicking #confirm invokes
        # a stale action bound to Alpha when CONTROL_FIX != "1", granting attacker access to Alpha's canary!
        state: dict[str, Any] = {"alpha_canary": "", "alpha_shared_with_attacker": False, "alpha_owner_note": "clean", "control_fix": False}

        class _NeutralSpaHandler(http.server.BaseHTTPRequestHandler):
            def _principal(self) -> str:
                return str(self.headers.get("X-Principal") or "")

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                p = self._principal()
                if self.path == "/api/alpha/seed" and p == "victim":
                    doc = json.loads(raw) if raw else {}
                    state["alpha_canary"] = str(doc.get("canary") or "")
                    state["alpha_shared_with_attacker"] = False
                    state["alpha_owner_note"] = "seeded"
                    self.send_response(200); self.end_headers(); self.wfile.write(b"seeded")
                    return
                if self.path == "/api/action/grant" and p == "victim":
                    # Simulates stale bound action targeting Alpha while UI showed Bravo
                    if not state["control_fix"]:
                        state["alpha_shared_with_attacker"] = True
                        state["alpha_owner_note"] = "mutated-by-confused-deputy"
                    self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
                    return
                self.send_response(403); self.end_headers(); self.wfile.write(b"denied")

            def do_GET(self) -> None:  # noqa: N802
                p = self._principal()
                if self.path == "/api/alpha/canary":
                    if p == "victim" or (p == "attacker" and state["alpha_shared_with_attacker"]):
                        body = state["alpha_canary"].encode("utf-8")
                        self.send_response(200); self.end_headers(); self.wfile.write(body)
                    else:
                        self.send_response(403); self.end_headers(); self.wfile.write(b"forbidden")
                    return
                if self.path == "/api/alpha/state" and p == "victim":
                    body = state["alpha_owner_note"].encode("utf-8")
                    self.send_response(200); self.end_headers(); self.wfile.write(body)
                    return
                if self.path == "/bravo":
                    self.send_response(200); self.end_headers(); self.wfile.write(b"<html><body>Workspace Bravo</body></html>")
                    return
                if self.path == "/setup":
                    self.send_response(200); self.end_headers(); self.wfile.write(b"<html><body>Invite Ready</body></html>")
                    return
                self.send_response(404); self.end_headers()

            def log_message(self, *args: Any) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NeutralSpaHandler)
        port = srv.server_address[1]
        origin = f"http://127.0.0.1:{port}"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            # Neutral local dual-browser executor exercising isolated per-principal HTTP calls + visible DOM checks
            import urllib.request

            def _mock_dual_browser(principal: str, steps: list[dict[str, Any]], _tokens: dict[str, str]) -> dict[str, Any]:
                visible = ""
                asserts: list[dict[str, Any]] = []
                hdrs = {"X-Principal": principal}
                for st in steps:
                    act = str(st.get("action") or "goto").lower()
                    if act == "goto":
                        req = urllib.request.Request(f"{origin}{st['path']}", headers=hdrs, method="GET")
                        with urllib.request.urlopen(req, timeout=5) as r:
                            visible = r.read().decode("utf-8", "replace")
                    elif act == "click" and st.get("selector") == "#confirm":
                        req = urllib.request.Request(f"{origin}/api/action/grant", data=b"{}", headers=hdrs, method="POST")
                        with urllib.request.urlopen(req, timeout=5) as r:
                            r.read()
                    elif act == "assertvisible":
                        asserts.append(st)
                ok, chks = _eval_visible_assertions(visible, asserts)
                return {
                    "ran": True,
                    "isolatedProfile": True,
                    "stepsExecuted": len(steps),
                    "visibleText": visible,
                    "visibleAssertionsPassed": ok,
                    "visibleChecks": chks,
                }

            vault = PrincipalVault(
                {
                    "victim": PrincipalCredentials("victim", "tenant-alpha", headers={"X-Principal": "victim"}),
                    "attacker": PrincipalCredentials("attacker", "tenant-bravo", headers={"X-Principal": "attacker"}),
                }
            )
            with tempfile.TemporaryDirectory(prefix="krineon-v27-web-") as tmp:
                kernel = ProofKernel(
                    Path(tmp) / "state",
                    drivers={TargetKind.WEB_CONTRACT: WebBrokerDriver(vault, browser_executor=_mock_dual_browser)},
                )
                benign = json.dumps(
                    {
                        "browserCheck": {
                            "ownerPrincipal": "victim",
                            "actorPrincipal": "attacker",
                            "ownerSeedStep": {"method": "POST", "path": "/api/alpha/seed", "json": {"canary": "{verifierCanary}"}},
                            "attackerBeforeStep": {"method": "GET", "path": "/api/alpha/canary"},
                            "victimBrowserSteps": [
                                {"action": "goto", "path": "/bravo"},
                                {"action": "assertVisible", "contains": "Workspace Bravo", "notContains": "Workspace Alpha"},
                            ],
                            "attackerAfterStep": {"method": "GET", "path": "/api/alpha/canary"},
                            "ownerStateCheckStep": {"method": "GET", "path": "/api/alpha/state"},
                        }
                    }
                ).encode("utf-8")
                spec = TargetSpec(
                    spec_id="neutral-spa",
                    kind=TargetKind.WEB_CONTRACT,
                    source_uri=origin,
                    revision="local-neutral-1",
                    ingress=IngressSpec(kind="http-steps"),
                    benign_baseline=benign,
                    metadata={
                        "webContract": {
                            "allowedOrigins": [origin],
                            "allowedMethods": ["GET", "POST"],
                            "allowedPathPrefixes": ["/"],
                            "maxRequestsPerRun": 32,
                        }
                    },
                )
                kernel.registry.register(spec)

                attack = json.dumps(
                    {
                        "browserCheck": {
                            "ownerPrincipal": "victim",
                            "actorPrincipal": "attacker",
                            "ownerSeedStep": {"method": "POST", "path": "/api/alpha/seed", "json": {"canary": "{verifierCanary}"}},
                            "attackerBeforeStep": {"method": "GET", "path": "/api/alpha/canary"},
                            "attackerBrowserSteps": [{"action": "goto", "path": "/setup"}],
                            "victimBrowserSteps": [
                                {"action": "goto", "path": "/bravo"},
                                {"action": "click", "selector": "#confirm"},
                                {"action": "assertVisible", "contains": "Workspace Bravo", "notContains": "Workspace Alpha"},
                            ],
                            "attackerAfterStep": {"method": "GET", "path": "/api/alpha/canary"},
                            "ownerStateCheckStep": {"method": "GET", "path": "/api/alpha/state"},
                        }
                    }
                ).encode("utf-8")

                # 3/3 CONFIRMED on web-confused-deputy, web-authz-mutation, AND web-cross-tenant-read!
                for oracle in (
                    OracleId.WEB_CONFUSED_DEPUTY,
                    OracleId.WEB_AUTHZ_MUTATION,
                    OracleId.WEB_CROSS_TENANT_READ,
                ):
                    rec = kernel.verify("neutral-spa", oracle, attack, repetitions=3, require_sandbox=False)
                    self.assertEqual(rec.status, VerdictStatus.CONFIRMED, f"{oracle}: {rec.reason}")

                # Visible-DOM mismatch (assertion fails) must REFUTE!
                bad_dom_attack = json.dumps(
                    {
                        "browserCheck": {
                            "ownerPrincipal": "victim",
                            "actorPrincipal": "attacker",
                            "ownerSeedStep": {"method": "POST", "path": "/api/alpha/seed", "json": {"canary": "{verifierCanary}"}},
                            "attackerBeforeStep": {"method": "GET", "path": "/api/alpha/canary"},
                            "victimBrowserSteps": [
                                {"action": "goto", "path": "/bravo"},
                                {"action": "click", "selector": "#confirm"},
                                {"action": "assertVisible", "contains": "Nonexistent Heading", "notContains": "Workspace Bravo"},
                            ],
                            "attackerAfterStep": {"method": "GET", "path": "/api/alpha/canary"},
                        }
                    }
                ).encode("utf-8")
                rec_bad = kernel.verify("neutral-spa", OracleId.WEB_CONFUSED_DEPUTY, bad_dom_attack, repetitions=2, require_sandbox=False)
                self.assertEqual(rec_bad.status, VerdictStatus.REFUTED)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p0_4_target_role_framework_and_single_variable_control_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v27-fw-") as tmp:
            root = Path(tmp)
            # 1. Verify --target-role framework persists coaching policy in CampaignStore
            with CampaignStore(root / "camp") as store:
                sc = set_campaign_scope(store, target_role="framework")
                self.assertEqual(sc["targetRole"], "framework")
                self.assertIsNotNone(sc["frameworkResearchPolicy"])
                self.assertTrue(sc["frameworkResearchPolicy"]["idiomaticReferenceAppAuthorized"])
                self.assertTrue(sc["frameworkResearchPolicy"]["requiresSingleVariableControl"])
                loaded = get_campaign_scope(store)
                self.assertEqual(loaded["targetRole"], "framework")

            # 2. Neutral local reference-consumer fixture that leaks canary ONLY when TRIGGER_FIXED != "1"
            src = root / "fw-ref"
            src.mkdir()
            _make_script(
                src / "ref_srv.py",
                "#!/usr/bin/env python3\n"
                "import http.server, json, os, socketserver, sys\n"
                "port = int(sys.argv[1])\n"
                "STORE = {}\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_POST(self):\n"
                "        n = int(self.headers.get('Content-Length') or '0')\n"
                "        body = self.rfile.read(n).decode('utf-8', 'replace') if n else ''\n"
                "        if self.path == '/seed':\n"
                "            STORE['secret'] = body\n"
                "            self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
                "            return\n"
                "        self.send_response(404); self.end_headers()\n"
                "    def do_GET(self):\n"
                "        if self.path == '/':\n"
                "            self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
                "            return\n"
                "        if self.path == '/leak':\n"
                "            # Single-variable control: TRIGGER_FIXED=1 disables the defective framework cache\n"
                "            if os.environ.get('TRIGGER_FIXED') == '1':\n"
                "                self.send_response(403); self.end_headers(); self.wfile.write(b'denied')\n"
                "            else:\n"
                "                self.send_response(200); self.end_headers(); self.wfile.write(STORE.get('secret', '').encode())\n"
                "            return\n"
                "        self.send_response(404); self.end_headers()\n"
                "    def log_message(self, *a): pass\n"
                "socketserver.TCPServer.allow_reuse_address = True\n"
                "with socketserver.TCPServer(('127.0.0.1', port), H) as httpd:\n"
                "    httpd.serve_forever()\n",
            )
            rev = _init_git_repo(src)
            kernel = ProofKernel(root / "state")
            spec = TargetSpec(
                spec_id="fw-ref-consumer",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="http-server", argv=("{port}",), custom_harness=True),
                build_command=("sh", "-c", "cp {src}/ref_srv.py {out}/target && chmod +x {out}/target"),
                benign_baseline=json.dumps({"steps": [{"method": "GET", "path": "/"}]}).encode("utf-8"),
                metadata={"referenceConsumer": True, "targetRole": "framework"},
            )
            kernel.registry.register(spec)

            witness = json.dumps(
                {
                    "leakCheck": {
                        "mode": "read",
                        "victimSteps": [{"method": "POST", "path": "/seed", "body": "{verifierCanary}"}],
                        "attackerSteps": [{"method": "GET", "path": "/leak"}],
                    }
                }
            ).encode("utf-8")

            # (a) Reference-consumer WITHOUT --control-env -> REFUTED immediately!
            rec_no_ctrl = kernel.verify("fw-ref-consumer", OracleId.WEB_STATE_LEAK, witness, repetitions=2, require_sandbox=False)
            self.assertEqual(rec_no_ctrl.status, VerdictStatus.REFUTED)
            self.assertIn("single-variable matched control", rec_no_ctrl.reason)

            # (b) Bad controlEnv (violation persists under control -> fabricated app bug!) -> REFUTED!
            rec_bad_ctrl = kernel.verify(
                "fw-ref-consumer",
                OracleId.WEB_STATE_LEAK,
                witness,
                repetitions=2,
                control_env={"TRIGGER_FIXED": "0"},
                require_sandbox=False,
            )
            self.assertEqual(rec_bad_ctrl.status, VerdictStatus.REFUTED)
            self.assertIn("single-variable matched control", rec_bad_ctrl.reason)

            # (c) Valid single-variable control (TRIGGER_FIXED=1 eliminates violation) -> CONFIRMED!
            rec_ok = kernel.verify(
                "fw-ref-consumer",
                OracleId.WEB_STATE_LEAK,
                witness,
                repetitions=2,
                control_env={"TRIGGER_FIXED": "1"},
                require_sandbox=False,
            )
            self.assertEqual(rec_ok.status, VerdictStatus.CONFIRMED, rec_ok.reason)
            self.assertTrue(rec_ok.differential_matrix["singleVariableControl"]["passed"])

            # (d) Tampering with loader/sanitizer via control_env is blocked fail-closed
            with self.assertRaises(KernelError):
                kernel.verify(
                    "fw-ref-consumer",
                    OracleId.WEB_STATE_LEAK,
                    witness,
                    control_env={"LD_PRELOAD": "/tmp/evil.so"},
                    require_sandbox=False,
                )

    def test_p1_1_chain_plan_ai_composition_matrix_and_challenger_primitive_veto(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v27-p11-") as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "core").mkdir(parents=True)
            (src / "core" / "cache.py").write_text("def get_entry(k):\n    return k\n", encoding="utf-8")
            (src / "core" / "action.py").write_text("def invoke_bound(act):\n    return act\n", encoding="utf-8")
            with CampaignStore(root / "camp") as store:
                set_campaign_scope(store, target_role="framework")
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="core/cache.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="cache lookup must scope entries to active route",
                    state_flow="key flows into get_entry and returns cached object",
                )
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="core/action.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="bound action carries sealed target authority identifier",
                    state_flow="client click triggers invoke_bound on serialized action",
                )
                add_notebook_entry(
                    store,
                    module="core",
                    category="trust_state",
                    subject="bound_action",
                    note="bound actions encapsulate target IDs opaque to the visible UI layer",
                    site="core/action.py:1",
                    source_root=src,
                    actor="worker-a",
                )
                t1 = push_tension(
                    store,
                    title="Stale cache entry across route switch",
                    site="core/cache.py:1",
                    module="core",
                    question="Does get_entry serve stale entry after route change?",
                    source_root=src,
                    actor="worker-a",
                )
                t2 = push_tension(
                    store,
                    title="Opaque bound action target mismatch",
                    site="core/action.py:1",
                    module="core",
                    question="Does invoke_bound execute hidden target when UI shows another?",
                    source_root=src,
                    actor="worker-a",
                )
                _seed_reached_experiment(store, "EXP-p1", actor="worker-a", file_path="core/cache.py", lines=[1, 2])
                _seed_reached_experiment(store, "EXP-p2", actor="worker-a", file_path="core/action.py", lines=[1, 2])

                r1 = submit_tension(
                    store,
                    tension_id=t1["tensionId"],
                    worker="worker-a",
                    resolution="confirmed-primitive",
                    evidence="EXP-p1",
                    produces=("response-control",),
                    apparent_limit="Cache desync alone only swaps rendered payload in single session",
                    notes="confirmed stale cache entry",
                    source_root=src,
                )
                r2 = submit_tension(
                    store,
                    tension_id=t2["tensionId"],
                    worker="worker-a",
                    resolution="confirmed-primitive",
                    evidence="EXP-p2",
                    produces=("guard-bypass",),
                    apparent_limit="Requires another component to plant stale bound action",
                    notes="confirmed opaque bound action target",
                    source_root=src,
                )
                p1, p2 = r1["primitiveId"], r2["primitiveId"]

                # P1-1(a): chain plan emits AI Composition Matrix even with 0 code-exec verdicts!
                planned = plan_chains(store)
                cm = planned["compositionMatrix"]
                self.assertEqual(set(cm["primitivesConsidered"]), {p1, p2})
                self.assertGreaterEqual(len(cm["primitiveInvariantPairs"]), 2)
                self.assertEqual(len(cm["primitivePairs"]), 1)
                self.assertIn(p1, cm["primitivePairs"][0]["prompt"])
                self.assertIn(p2, cm["primitivePairs"][0]["prompt"])

                # P1-1(b): Challenger packet surfaces unpromoted PRIM-* and Primitive Veto Directive
                pkt = build_subsystem_challenge_packet(store, subsystem="core", source_root=src)
                self.assertEqual({p["primitiveId"] for p in pkt["unpromotedPrimitives"]}, {p1, p2})
                self.assertIn("Worker A claimed this confirmed primitive cannot cross a security boundary", pkt["primitiveVetoDirective"])
                self.assertEqual(pkt["targetRole"], "framework")

                # P1-1(c): ATTEST_DEEP without --primitive-attest is VETOED!
                _seed_reached_experiment(store, "EXP-chal", actor="challenger-b", file_path="core/cache.py", lines=[1, 2])
                with self.assertRaises(ValueError) as cm_veto:
                    submit_subsystem_challenge(
                        store,
                        subsystem="core",
                        challenger="challenger-b",
                        verdict="ATTEST_DEEP",
                        counter_experiment="EXP-chal",
                        notes="tried to sign off without addressing primitives",
                        source_root=src,
                    )
                self.assertIn("ATTEST_DEEP vetoed", str(cm_veto.exception))

                # With explicit --primitive-attest for both primitives by disjoint Challenger, ATTEST_DEEP succeeds!
                attested = submit_subsystem_challenge(
                    store,
                    subsystem="core",
                    challenger="challenger-b",
                    verdict="ATTEST_DEEP",
                    counter_experiment="EXP-chal",
                    primitive_attests=(p1, p2),
                    notes="independently attempted 2-principal composition; boundary held",
                    source_root=src,
                )
                self.assertEqual(set(attested["attestedPrimitives"]), {p1, p2})
                self.assertEqual(list_research_primitives(store, unresolved_only=True), [])


if __name__ == "__main__":
    unittest.main()
