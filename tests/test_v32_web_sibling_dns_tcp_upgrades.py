"""Neutral local regression tests for Krineon v3.2.0 (6 field-inspired upgrades)."""

from __future__ import annotations

import http.server
import json
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from krineon.discovery.interfaces import inventory_interfaces
from krineon.discovery.probe import run_probe
from krineon.discovery.research_loop import (
    build_subsystem_challenge_packet,
    claim_tension,
    list_tensions,
    push_tension,
    record_territory_map,
    spawn_post_verdict_sibling_tension,
    submit_tension,
)
from krineon.kernel import (
    ExecutionRequest,
    IngressSpec,
    OracleId,
    ProofKernel,
    RawTelemetry,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    evaluate_oracle,
)
from krineon.kernel.drivers.base import LoopbackDNSResponder
from krineon.kernel.drivers.web_broker import PrincipalCredentials, PrincipalVault, WebBrokerDriver
from krineon.store import CampaignStore


def _build_dns_query(qname: str, qtype: int = 1, txid: bytes = b"\x12\x34") -> bytes:
    header = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q = bytearray()
    for lbl in qname.strip(".").split("."):
        b = lbl.encode("ascii")
        q.append(len(b))
        q.extend(b)
    q.append(0)
    q.extend(qtype.to_bytes(2, "big"))
    q.extend((1).to_bytes(2, "big"))
    return header + bytes(q)


def _parse_dns_a_answers(resp: bytes) -> list[str]:
    ancount = int.from_bytes(resp[6:8], "big")
    pos = 12
    while pos < len(resp) and resp[pos] != 0:
        pos += 1 + resp[pos]
    pos += 5  # null label + qtype + qclass
    ips: list[str] = []
    for _ in range(ancount):
        if resp[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(resp) and resp[pos] != 0:
                pos += 1 + resp[pos]
            pos += 1
        rtype = int.from_bytes(resp[pos : pos + 2], "big")
        rdlen = int.from_bytes(resp[pos + 8 : pos + 10], "big")
        rdata = resp[pos + 10 : pos + 10 + rdlen]
        pos += 10 + rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
    return ips


class TestV32WebSiblingDnsTcpUpgrades(unittest.TestCase):
    """Verify all 6 Krineon v3.2.0 upgrades strictly offline and locally."""

    def test_1_web_cross_tenant_read_and_state_leak_4xx_5xx_error_bodies_and_probe_note(self) -> None:
        stored: dict[str, str] = {}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(ln).decode("utf-8", "replace")
                if self.headers.get("Authorization") == "Bearer owner-tok":
                    stored["secret"] = body
                    out = b'{"ok":true}'
                    self.send_response(201)
                else:
                    out = b'{"error":"forbidden"}'
                    self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self) -> None:  # noqa: N802
                # Simulates HTTP 422 "You do not have access" that STILL leaks private report in context.subject
                payload = json.dumps(
                    {
                        "error": "You do not have access",
                        "context": {"subject": stored.get("secret", "")},
                    }
                ).encode("utf-8")
                self.send_response(422)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{srv.server_address[1]}"
            vault = PrincipalVault(
                {
                    "alice": PrincipalCredentials(principal_id="alice", tenant="alpha", headers={"Authorization": "Bearer owner-tok"}),
                    "bob": PrincipalCredentials(principal_id="bob", tenant="beta", headers={"Authorization": "Bearer actor-tok"}),
                }
            )
            driver = WebBrokerDriver(vault)
            spec = TargetSpec(
                spec_id="err-leak-app",
                kind=TargetKind.WEB_CONTRACT,
                source_uri=origin,
                revision="0" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=b'{"ownerPrincipal":"alice","actorPrincipal":"bob","actorSteps":[{"method":"GET","path":"/api/health"}]}',
                metadata={
                    "webContract": {
                        "allowedOrigins": [origin],
                        "allowedMethods": ["GET", "POST"],
                        "allowedPathPrefixes": ["/api/"],
                        "maxRequestsPerRun": 8,
                    }
                },
            )
            witness = json.dumps(
                {
                    "ownerPrincipal": "alice",
                    "actorPrincipal": "bob",
                    "ownerSeedStep": {"method": "POST", "path": "/api/reports", "body": "{verifierCanary}"},
                    "actorSteps": [{"method": "GET", "path": "/api/reports/1/reference.json"}],
                }
            ).encode("utf-8")
            with tempfile.TemporaryDirectory() as tmp:
                tel = driver.execute(
                    ExecutionRequest(
                        target_spec=spec,
                        work_dir=Path(tmp),
                        binary_path=None,
                        witness_bytes=witness,
                        nonce_hex="a1b2c3d4e5f60708",
                        timeout_seconds=10.0,
                    )
                )
            ev = evaluate_oracle(OracleId.WEB_CROSS_TENANT_READ, tel)
            self.assertTrue(ev.violated, ev.reason)
            self.assertEqual(ev.details.get("actorHttpStatus"), 422)
            self.assertTrue(ev.details.get("leakedViaErrorStatus"))

            # Verify web-state-leak also confirms 422 error-body leak when controlLeaked is False
            tel_state = RawTelemetry(
                exit_code=0,
                signal_name=None,
                target_pid=0,
                timed_out=False,
                sandbox_kind="local",
                web_observations={
                    "brokerOwned": True,
                    "serverSession": True,
                    "leakCheck": {"mode": "read", "canaryLeaked": True, "attackerStatus": 422, "controlLeaked": False},
                },
            )
            ev_state = evaluate_oracle(OracleId.WEB_STATE_LEAK, tel_state)
            self.assertTrue(ev_state.violated, ev_state.reason)
            self.assertTrue(ev_state.details.get("leakedViaErrorStatus"))

            # Verify probe records errorBodyInspectionNote on HTTP 422 error response via http-server Mode A
            with tempfile.TemporaryDirectory() as tmp:
                troot = Path(tmp)
                hrepo = troot / "hrepo"
                hrepo.mkdir()
                hsrv = hrepo / "srv.py"
                hsrv.write_text(
                    f"#!{sys.executable}\n"
                    "import http.server, sys\n"
                    "port = int(sys.argv[1])\n"
                    "class H(http.server.BaseHTTPRequestHandler):\n"
                    "    def log_message(self, *a): return\n"
                    "    def do_GET(self):\n"
                    "        if self.path == '/healthz':\n"
                    "            self.send_response(200); self.send_header('Content-Length', '2'); self.end_headers(); self.wfile.write(b'ok'); return\n"
                    "        body = b'{\"error\":\"denied\",\"context\":{\"subject\":\"leaked-secret\"}}'\n"
                    "        self.send_response(422); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
                    "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()\n",
                    encoding="utf-8",
                )
                hsrv.chmod(hsrv.stat().st_mode | stat.S_IXUSR)
                subprocess.run(["git", "init", "-q"], cwd=hrepo, check=True)
                subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=hrepo, check=True)
                subprocess.run(["git", "config", "user.name", "Test"], cwd=hrepo, check=True)
                subprocess.run(["git", "add", "."], cwd=hrepo, check=True)
                subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=hrepo, check=True)
                hrev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hrepo, text=True).strip()
                hk = ProofKernel(troot / "kernel")
                hk.registry.register(
                    TargetSpec(
                        spec_id="err-http-lab",
                        kind=TargetKind.GIT_BUILD,
                        source_uri=str(hrepo),
                        revision=hrev,
                        build_command=("sh", "-c", "cp srv.py {out}/target && chmod +x {out}/target"),
                        ingress=IngressSpec(kind="http-server", argv=["{port}"]),
                        benign_baseline=b'{"steps":[{"method":"GET","path":"/healthz"}]}',
                        metadata={"http": {"readyPath": "/healthz", "startupSeconds": 5.0}},
                    )
                )
                with CampaignStore(troot / "campaign") as store:
                    prb = run_probe(
                        store,
                        hk,
                        spec_id="err-http-lab",
                        input_bytes=b'{"method":"GET","path":"/api/reports/1/reference.json"}',
                        actor="worker-a",
                    )
                    self.assertEqual(prb.get("httpStatus"), 422)
                    self.assertIn("NEVER discard 4xx/5xx", str(prb.get("errorBodyInspectionNote") or ""))
                    self.assertIn("leaked-secret", str(prb.get("stdoutTail") or ""))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_2_post_verdict_sibling_tension_auto_spawned_with_three_axes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with CampaignStore(Path(tmp) / "campaign") as store:
                sib = spawn_post_verdict_sibling_tension(
                    store,
                    verdict_id="VRD-1234567890abcdef",
                    spec_id="workflow-api",
                    oracle_id="web-server-rce",
                    file_path="src/workflow/validate.py",
                    start_line=42,
                    siblings=(
                        {"filePath": "src/workflow/save.py", "line": 88, "symbol": "save_workflow"},
                        {"filePath": "src/workflow/exec.py", "line": 120, "symbol": "notify_task_result"},
                    ),
                    patch_sha="a" * 64,
                )
                tid = sib["tensionId"]
                self.assertTrue(tid.startswith("TENSION-SIBLING-"))
                self.assertTrue(sib["isSiblingSweep"])
                self.assertEqual(len(sib["candidateSites"]), 2)
                self.assertIn("siblingRoutesAndOverrides", sib["siblingSweepChecklist"])
                self.assertIn("splitStepWritePaths", sib["siblingSweepChecklist"])
                self.assertIn("parentCheckedChildUnbound", sib["siblingSweepChecklist"])

                opens = list_tensions(store, status="open")
                self.assertEqual([t["tensionId"] for t in opens], [tid])

                claimed = claim_tension(store, worker="worker-sib", tension_id=tid)
                self.assertTrue(claimed["isSiblingSweep"])
                self.assertIn("siblingSweepChecklist", claimed)
                self.assertIn("X-Http-Method-Override", str(claimed["siblingSweepChecklist"]))

    def test_3_loopback_dns_responder_mixed_and_rebinding_plus_challenger_guard_questions(self) -> None:
        # Part A: Direct RFC 1035 mixed A records + sequential DNS rebinding
        with LoopbackDNSResponder(
            records={"mixed.test": ["127.0.0.1", "169.254.169.254"]},
            rebinding={"rebind.test": [["127.0.0.1"], ["169.254.169.254"]]},
        ) as dns:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            try:
                sock.sendto(_build_dns_query("mixed.test"), ("127.0.0.1", dns.port))
                r_mix, _ = sock.recvfrom(4096)
                self.assertEqual(_parse_dns_a_answers(r_mix), ["127.0.0.1", "169.254.169.254"])

                sock.sendto(_build_dns_query("rebind.test"), ("127.0.0.1", dns.port))
                r_reb1, _ = sock.recvfrom(4096)
                self.assertEqual(_parse_dns_a_answers(r_reb1), ["127.0.0.1"])

                sock.sendto(_build_dns_query("rebind.test"), ("127.0.0.1", dns.port))
                r_reb2, _ = sock.recvfrom(4096)
                self.assertEqual(_parse_dns_a_answers(r_reb2), ["169.254.169.254"])
            finally:
                sock.close()
            self.assertEqual(len(dns.queries), 3)

        # Part B: WebBrokerDriver injects {dnsAddr}/{dnsPort} and captures dnsQueries
        class _DnsClientApp(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length") or "0")
                doc = json.loads(self.rfile.read(ln).decode("utf-8"))
                host, port_s = str(doc["dns"]).split(":", 1)
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(2.0)
                try:
                    s.sendto(_build_dns_query("mixed.test"), (host, int(port_s)))
                    resp, _ = s.recvfrom(4096)
                    ips = _parse_dns_a_answers(resp)
                finally:
                    s.close()
                out = json.dumps({"resolved": ips}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DnsClientApp)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{srv.server_address[1]}"
            driver = WebBrokerDriver(PrincipalVault())
            spec = TargetSpec(
                spec_id="dns-ssrf-app",
                kind=TargetKind.WEB_CONTRACT,
                source_uri=origin,
                revision="1" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=b'{"actorSteps":[{"method":"POST","path":"/api/fetch","json":{"dns":"{dnsAddr}"}}]}',
                metadata={
                    "webContract": {
                        "allowedOrigins": [origin],
                        "allowedMethods": ["POST"],
                        "allowedPathPrefixes": ["/api/"],
                        "maxRequestsPerRun": 4,
                    }
                },
            )
            witness = json.dumps(
                {
                    "dnsResponder": {"records": {"mixed.test": ["127.0.0.1", "{oobHost}"]}},
                    "actorSteps": [{"method": "POST", "path": "/api/fetch", "json": {"dns": "{dnsAddr}"}}],
                }
            ).encode("utf-8")
            with tempfile.TemporaryDirectory() as tmp:
                tel = driver.execute(
                    ExecutionRequest(
                        target_spec=spec,
                        work_dir=Path(tmp),
                        binary_path=None,
                        witness_bytes=witness,
                        nonce_hex="1122334455667788",
                        timeout_seconds=10.0,
                    )
                )
            self.assertEqual(len(tel.web_observations.get("dnsQueries") or []), 1)
            self.assertEqual(tel.web_observations["dnsQueries"][0]["answers"], ["127.0.0.1", "127.0.0.1"])
        finally:
            srv.shutdown()
            srv.server_close()

        # Part C: 3 Challenger guard-audit questions in challenge packet
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "net").mkdir(parents=True)
            (src / "net" / "guard.py").write_text("def check_ips(ips):\n    return any(ip == '127.0.0.1' for ip in ips)\n", encoding="utf-8")
            with CampaignStore(root / "campaign") as store:
                pkt = build_subsystem_challenge_packet(store, subsystem="net", source_root=src)
                gq = pkt["guardChallengeQuestions"]
                self.assertIn("existentialVsUniversal", gq)
                self.assertIn("cachedMetadataMutableBacking", gq)
                self.assertIn("flattenThenParse", gq)
                self.assertIn("guardChallengeQuestions", pkt["adversarialDirective"])

    def test_4_self_bug_session_swap_and_downstream_reprocessor_rubric(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "web").mkdir(parents=True)
            (src / "web" / "iframe.js").write_text(
                "function onMsg(ev) {\n"
                "  if (ev.data) renderSelfPreview(ev.data);\n"
                "}\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "campaign") as store:
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="web/iframe.js",
                    start_line=1,
                    end_line=3,
                    actor="worker-a",
                    invariants="postMessage handler only renders preview for current logged-in session",
                    state_flow="iframe postMessage flows into DOM sink inside current account session",
                )
                t = push_tension(
                    store,
                    title="Payment iframe postMessage self-XSS inside current user session",
                    site="web/iframe.js:2",
                    question="Can self-XSS in payment iframe be escalated across accounts?",
                    source_root=src,
                    actor="worker-a",
                )
                for eid in ("EXP-self-1", "EXP-cons-1", "EXP-cons-2"):
                    store.upsert_node(
                        eid,
                        "experiment",
                        fingerprint=eid,
                        payload={"targetReached": True, "actor": "worker-a", "touchedFiles": ["web/iframe.js"]},
                    )
                prim_res = submit_tension(
                    store,
                    tension_id=t["tensionId"],
                    worker="worker-a",
                    resolution="confirmed-primitive",
                    evidence="EXP-self-1",
                    produces=("dom-script-exec",),
                    apparent_limit="Only fires as self-XSS in the currently logged-in account session",
                    notes="Confirmed postMessage DOM execution on current session",
                    source_root=src,
                )
                esc_id = prim_res["escalationTensionId"]
                cq_id = "OBS-TOOL-CPG-self01"
                store.upsert_node(
                    cq_id,
                    "tool_observation",
                    fingerprint=cq_id,
                    payload={
                        "tool": "cpg",
                        "queryKind": "paired-consumers",
                        "target": "renderSelfPreview",
                        "results": [
                            {"function": "paymentIframe", "filePath": "web/iframe.js"},
                            {"function": "exportReportPdf", "filePath": "web/iframe.js"},
                        ],
                    },
                )

                # Closing TENSION-ESC-* with only the original 3 rubric flags MUST be rejected for self-XSS!
                with self.assertRaisesRegex(ValueError, "Self-Bug / Stored-Input Escalation Rubric"):
                    submit_tension(
                        store,
                        tension_id=esc_id,
                        worker="worker-b",
                        resolution="condition-blocked",
                        evidence="EXP-cons-1",
                        guards=("web/iframe.js:1-3",),
                        rubric_authority="Checked authority carriers bound inside iframe state and found no delegated token",
                        rubric_two_principal="Tested cross-user link sharing and Account A could not load Account B's preview directly",
                        rubric_desync="Checked URL bar and origin validator parity across navigation states without desync",
                        consumer_query=cq_id,
                        consumers_tested=("paymentIframe|EXP-cons-1", "exportReportPdf|EXP-cons-2"),
                        notes="Appears limited to self-XSS",
                        source_root=src,
                    )

                # Providing --rubric-session-swap AND --rubric-downstream-readers unblocks closure cleanly
                closed = submit_tension(
                    store,
                    tension_id=esc_id,
                    worker="worker-b",
                    resolution="condition-blocked",
                    evidence="EXP-cons-1",
                    guards=("web/iframe.js:1-3",),
                    rubric_authority="Checked authority carriers bound inside iframe state and found no delegated token",
                    rubric_two_principal="Tested cross-user link sharing and Account A could not load Account B's preview directly",
                    rubric_desync="Checked URL bar and origin validator parity across navigation states without desync",
                    rubric_session_swap="Verified login endpoint enforces strict SameSite+CSRF nonce and device-code flow binds client_id",
                    rubric_downstream_readers="Traced PDF/Colab exporters and scheduled digest SQL jobs; all sanitize or parameterize stored field",
                    consumer_query=cq_id,
                    consumers_tested=("paymentIframe|EXP-cons-1", "exportReportPdf|EXP-cons-2"),
                    notes="Exhausted session-swap and downstream reprocessor escalation paths",
                    source_root=src,
                )
                self.assertEqual(closed["status"], "resolved")
                self.assertIn("sessionFlowSwap", closed["weaponizationRubricAnswers"])
                self.assertIn("downstreamReprocessors", closed["weaponizationRubricAnswers"])

    def test_5_inventory_interfaces_server_vs_client_ui_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "proto").mkdir()
            (repo / "graphql").mkdir()
            (repo / "openapi").mkdir()
            (repo / "ui").mkdir()

            (repo / "proto" / "tasks.proto").write_text(
                "syntax = \"proto3\";\n"
                "enum TaskType {\n"
                "  TASK_TYPE_UNSPECIFIED = 0;\n"
                "  PUBLIC_BUILD_TASK = 1;\n"
                "  GENERIC_STUBBY_TYPED_TASK_V2 = 2;\n"
                "}\n"
                "service TaskService {\n"
                "  rpc ListTasks(Req) returns (Resp);\n"
                "  rpc NotifyTaskExecutionResult(Req) returns (Resp);\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "graphql" / "schema.graphql").write_text(
                "type Query {\n"
                "  viewerProfile: String\n"
                "}\n"
                "type Mutation {\n"
                "  debugResetTenantKey(id: ID!): Boolean\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "openapi" / "spec.json").write_text(
                json.dumps(
                    {
                        "openapi": "3.0.0",
                        "paths": {
                            "/api/v1/tasks": {"get": {}},
                            "/api/v1/internal/override-save": {"post": {}},
                        },
                    }
                ),
                encoding="utf-8",
            )
            # Client UI only references the public subset!
            (repo / "ui" / "Dashboard.tsx").write_text(
                "export function load() {\n"
                "  fetch('/api/v1/tasks');\n"
                "  client.ListTasks({ type: 'PUBLIC_BUILD_TASK' });\n"
                "  gql`query { viewerProfile }`;\n"
                "}\n",
                encoding="utf-8",
            )

            inv = inventory_interfaces(repo)
            diff = inv["uiCoverageDiff"]
            self.assertEqual(diff["clientFilesScanned"], 1)
            unref_vals = {item["value"] for item in diff["unreferencedServerOperations"]}
            self.assertEqual(
                unref_vals,
                {
                    "NotifyTaskExecutionResult",
                    "GENERIC_STUBBY_TYPED_TASK_V2",
                    "debugResetTenantKey",
                    "/api/v1/internal/override-save",
                },
            )
            self.assertEqual(diff["referencedCount"], 4)
            self.assertEqual(
                set(diff["epoch1MapPriorityFiles"]),
                {"proto/tasks.proto", "graphql/schema.graphql", "openapi/spec.json"},
            )

    def test_6_tcp_server_cost_check_and_dos_check_stalled_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            # Part A: Binary tcp-server costCheck (partial-key collision slow path) -> web-cost-amplification
            cost_srv_py = repo / "cost_tcp.py"
            cost_srv_py.write_text(
                f"#!{sys.executable}\n"
                "import socket, sys, time\n"
                "port = int(sys.argv[1])\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                "s.bind(('127.0.0.1', port))\n"
                "s.listen(8)\n"
                "while True:\n"
                "    conn, _ = s.accept()\n"
                "    data = conn.recv(4096)\n"
                "    if data.startswith(b'COLLIDE:'):\n"
                "        time.sleep(0.35)\n"
                "    conn.sendall(b'OK\\n')\n"
                "    conn.close()\n",
                encoding="utf-8",
            )
            cost_srv_py.chmod(cost_srv_py.stat().st_mode | stat.S_IXUSR)

            # Part B: Binary tcp-server dosCheck (single-worker stalled-read exhaustion) -> web-dos
            dos_srv_py = repo / "dos_tcp.py"
            dos_srv_py.write_text(
                f"#!{sys.executable}\n"
                "import socket, sys\n"
                "port = int(sys.argv[1])\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                "s.bind(('127.0.0.1', port))\n"
                "s.listen(8)\n"
                "while True:\n"
                "    conn, _ = s.accept()\n"
                "    data = conn.recv(4096)\n"
                "    if data.startswith(b'STALL'):\n"
                "        # Simulate unbounded-write / stalled-read worker lockup until client closes\n"
                "        conn.recv(4096)\n"
                "    else:\n"
                "        conn.sendall(b'PONG\\n')\n"
                "    conn.close()\n",
                encoding="utf-8",
            )
            dos_srv_py.chmod(dos_srv_py.stat().st_mode | stat.S_IXUSR)

            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            kernel = ProofKernel(root / "kernel")
            cost_spec = TargetSpec(
                spec_id="tcp-cost-daemon",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision=rev,
                build_command=("sh", "-c", "cp cost_tcp.py {out}/target && chmod +x {out}/target"),
                ingress=IngressSpec(kind="tcp-server", argv=["{port}"]),
                benign_baseline=b"PING\n",
                metadata={"tcp": {"startupSeconds": 5.0}},
            )
            dos_spec = TargetSpec(
                spec_id="tcp-dos-daemon",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(repo),
                revision=rev,
                build_command=("sh", "-c", "cp dos_tcp.py {out}/target && chmod +x {out}/target"),
                ingress=IngressSpec(kind="tcp-server", argv=["{port}"]),
                benign_baseline=b"PING\n",
                metadata={"tcp": {"startupSeconds": 5.0}},
            )
            kernel.registry.register(cost_spec)
            kernel.registry.register(dos_spec)

            cost_witness = json.dumps(
                {
                    "costCheck": {
                        "benignPayload": "NORMAL:1",
                        "attackPayload": "COLLIDE:00000000",
                        "minRatio": 8.0,
                        "minAttackSeconds": 0.25,
                    }
                }
            ).encode("utf-8")
            rec_cost = kernel.verify(
                "tcp-cost-daemon",
                OracleId.WEB_COST_AMPLIFICATION,
                cost_witness,
                repetitions=2,
                require_sandbox=False,
            )
            self.assertEqual(rec_cost.status, VerdictStatus.CONFIRMED, rec_cost.to_dict())
            self.assertEqual(rec_cost.differential_matrix["witnessRuns"][0]["details"]["source"], "tcp-server-latency")

            dos_witness = json.dumps(
                {
                    "dosCheck": {
                        "healthPayload": "PING\n",
                        "healthTimeoutSeconds": 0.4,
                        "observeSeconds": 0.9,
                        "attackConnections": [{"payload": "STALL\n", "stalledRead": True}],
                    }
                }
            ).encode("utf-8")
            rec_dos = kernel.verify(
                "tcp-dos-daemon",
                OracleId.WEB_DOS,
                dos_witness,
                repetitions=2,
                require_sandbox=False,
            )
            self.assertEqual(rec_dos.status, VerdictStatus.CONFIRMED, rec_dos.to_dict())
            self.assertEqual(rec_dos.differential_matrix["witnessRuns"][0]["details"]["source"], "tcp-server-health")
            self.assertEqual(rec_dos.differential_matrix["witnessRuns"][0]["details"]["stalledConnections"], 1)


if __name__ == "__main__":
    unittest.main()
