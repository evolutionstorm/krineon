"""Comprehensive tests for Krineon v1.4 fixes and deep-discovery capabilities."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.budgeted_hunt import solve_guard_seeds
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.go_fuzz import prepare_go_targets
from krineon.discovery.harness_gen import (
    generate_library_targets,
    read_api,
    write_graph_harness,
    write_sequence_harness,
)
from krineon.discovery.odd_inputs import odd_variants
from krineon.discovery.rust_fuzz import _deep_objects, parse_miri_ub, prepare_rust_targets
from krineon.discovery.semantic import run_differential
from krineon.discovery.variants import run_variants, scan_multiline_semantics
from krineon.discovery.websocket import (
    H2_CLIENT_PREFACE,
    decode_h2_frame,
    decode_ws_frame,
    encode_h2_continuation_split,
    encode_h2_frame,
    encode_ws_frame,
    encode_ws_fragments,
    exchange_concurrent_frames,
    read_frame,
)
from krineon.kernel import (
    ExecutionRequest,
    IngressSpec,
    OracleId,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    WebScopeContract,
)
from krineon.kernel.captures import expand_bytes, resolve_tokens
from krineon.kernel.drivers.session import SharedSession
from krineon.kernel.drivers.container import ContainerDriver
from krineon.store import CampaignStore


class V14CapabilitiesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v14-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _register_py_server(self, kernel: ProofKernel, spec_id: str, code: str, *argv: str) -> str:
        src = self.root / f"srv-{spec_id}"
        src.mkdir(parents=True, exist_ok=True)
        (src / "server.py").write_text(code, encoding="utf-8")
        kernel.registry.register(
            TargetSpec(
                spec_id=spec_id,
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="4" * 40,
                ingress=IngressSpec(kind="http-server", argv=(*argv, "{port}")),
                build_command=("install", "-m", "755", "{src}/server.py", "{out}/target"),
                benign_baseline=b'{"steps":[{"path":"/"}]}',
            )
        )
        return spec_id

    # 1. sendBase64 binary token resolution & ContainerDriver interactive session
    def test_send_base64_binary_token_resolution(self) -> None:
        raw_payload = b"HDR:" + b"{leak.ptr+0x40:p64}" + b":END"
        witness = json.dumps({"turns": [{"sendBase64": base64.b64encode(raw_payload).decode("ascii")}]}).encode("utf-8")
        tokens = resolve_tokens(witness, {("leak", "ptr"): b"0x7fff00001000"})
        expected_ptr = struct.pack("<Q", 0x7FFF00001040)
        self.assertEqual(tokens.get("{leak.ptr+0x40:p64}"), expected_ptr)
        doc = json.loads(witness.decode("utf-8"))
        expanded = expand_bytes(base64.b64decode(doc["turns"][0]["sendBase64"]), tokens)
        self.assertEqual(expanded, b"HDR:" + expected_ptr + b":END")

    def test_container_interactive_preserves_process_across_steps(self) -> None:
        script = self.root / "echo_state.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "n = 0\n"
            "for line in sys.stdin:\n"
            "    n += 1\n"
            "    print(f'pid={os.getpid()} n={n} msg={line.strip()}', flush=True)\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        spec = TargetSpec(
            spec_id="ctr-interactive-test",
            kind=TargetKind.OCI_IMAGE,
            source_uri="demo:latest",
            revision="demo@sha256:" + "a" * 64,
            ingress=IngressSpec(kind="interactive", argv=("/app/target",)),
            benign_baseline=b'{"turns":[{"sendLine":"ping"}]}',
        )
        driver = ContainerDriver(backend="docker", which_fn=lambda name: "/usr/bin/docker" if name == "docker" else None)
        with mock.patch.object(driver, "_build_docker_command", return_value=[sys.executable, str(script)]):
            sroot = self.root / "shared-sess"
            sroot.mkdir()
            session = SharedSession(sroot, nonce_hex="1" * 16, boundary_cfg={})
            try:
                req1 = ExecutionRequest(
                    target_spec=spec,
                    work_dir=self.root,
                    binary_path=None,
                    witness_bytes=json.dumps({"turns": [{"sendLine": "alpha", "recvUntil": "alpha"}]}).encode("utf-8"),
                    nonce_hex="1" * 16,
                    timeout_seconds=5.0,
                    session=session,
                )
                req2 = ExecutionRequest(
                    target_spec=spec,
                    work_dir=self.root,
                    binary_path=None,
                    witness_bytes=json.dumps({"turns": [{"sendLine": "beta", "recvUntil": "beta"}]}).encode("utf-8"),
                    nonce_hex="1" * 16,
                    timeout_seconds=5.0,
                    session=session,
                )
                t1 = driver.execute(req1)
                t2 = driver.execute(req2)
            finally:
                session.close()
        out1 = t1.stdout.decode("utf-8")
        out2 = t2.stdout.decode("utf-8")
        self.assertIn("n=1 msg=alpha", out1)
        self.assertIn("n=2 msg=beta", out2)
        # Same persistent PID across both chain steps!
        pid1 = out1.split("pid=")[1].split()[0]
        pid2 = out2.split("pid=")[1].split()[0]
        self.assertEqual(pid1, pid2)

    # 2. Auto-emitted flows.py leakCheck witnesses confirm BOTH read & write IDORs via ProofKernel
    def test_auto_emitted_leak_witness_confirms_read_and_write_idor_end_to_end(self) -> None:
        server_code = r"""#!/usr/bin/env python3
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
notes, seq = {}, [100]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, body, cookie=None):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(raw)
    def user(self):
        c = self.headers.get("Cookie") or ""
        return c.split("u=", 1)[1].split(";", 1)[0] if "u=" in c else ""
    def do_GET(self):
        if self.path == "/": return self.out(200, {"ok": True})
        if not self.user(): return self.out(401, {"error": "login"})
        if self.path.startswith("/notes/"):
            nid = self.path.split("/", 2)[2]
            if nid not in notes: return self.out(404, {"error": "missing"})
            return self.out(200, {"id": nid, "secret": notes[nid]})
        self.out(404, {})
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/login":
            u = str(data.get("user") or "anon")
            return self.out(200, {"user": u}, cookie=f"u={u}; Path=/")
        if not self.user(): return self.out(401, {"error": "login"})
        if self.path == "/notes":
            seq[0] += 1
            nid = str(seq[0])
            notes[nid] = str(data.get("secret") or "")
            return self.out(200, {"id": nid})
        self.out(404, {})
    def do_PATCH(self):
        if not self.user(): return self.out(401, {"error": "login"})
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path.startswith("/notes/"):
            nid = self.path.split("/", 2)[2]
            if nid not in notes: return self.out(404, {"error": "missing"})
            notes[nid] = str(data.get("secret") or "wiped")
            return self.out(200, {"updated": nid})
        self.out(404, {})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "idor-kernel")
        spec_id = self._register_py_server(kernel, "v14-idor-srv", server_code)
        read_flow = {
            "steps": [
                {"name": "login", "method": "POST", "path": "/login", "json": {"user": "{phase}"}},
                {"name": "create", "method": "POST", "path": "/notes", "json": {"secret": "sec-{phase}"}, "capture": {"id": r'"id": "(\d+)"'}},
                {"name": "read", "method": "GET", "path": "/notes/{id}"},
            ]
        }
        write_flow = {
            "steps": [
                {"name": "login", "method": "POST", "path": "/login", "json": {"user": "{phase}"}},
                {"name": "create", "method": "POST", "path": "/notes", "json": {"secret": "sec-{phase}"}, "capture": {"id": r'"id": "(\d+)"'}},
                {"name": "read", "method": "GET", "path": "/notes/{id}"},
                {"name": "update", "method": "PATCH", "path": "/notes/{id}", "json": {"secret": "edited"}},
            ]
        }
        with CampaignStore(self.root / "idor-camp") as store:
            res_r = explore_flow(store, kernel, spec_id, read_flow, max_variants=16)
            res_w = explore_flow(store, kernel, spec_id, write_flow, max_variants=16)
        read_hits = [f for f in res_r["findings"] if f["ruleId"] == "foreign-object-read" and f.get("witness")]
        write_hits = [f for f in res_w["findings"] if f["ruleId"] == "foreign-object-write" and f.get("witness")]
        self.assertTrue(read_hits, res_r["findings"])
        self.assertTrue(write_hits, res_w["findings"])
        # Ensure `create` (which only embeds {phase} in its JSON body, not an object ID) was NOT misclassified as a write IDOR.
        self.assertTrue(all("update" in f["summary"] for f in write_hits), write_hits)
        r_read = kernel.verify(spec_id, OracleId.WEB_STATE_LEAK, json.dumps(read_hits[0]["witness"]).encode("utf-8"), repetitions=2)
        self.assertEqual(r_read.status, VerdictStatus.CONFIRMED, r_read.to_dict())
        r_write = kernel.verify(spec_id, OracleId.WEB_STATE_LEAK, json.dumps(write_hits[0]["witness"]).encode("utf-8"), repetitions=2)
        self.assertEqual(r_write.status, VerdictStatus.CONFIRMED, r_write.to_dict())

    # 3. _interference_check tolerates dynamic timestamps & checks all 3! serial permutations
    def test_interference_oracle_timestamps_and_3_step_permutations(self) -> None:
        server_code = r"""#!/usr/bin/env python3
import json, secrets, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = sys.argv[1]
lock, buckets = threading.Lock(), {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        body["ts"] = time.time_ns()
        body["reqId"] = secrets.token_hex(6)
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/": return self.out(200, ok=True)
        if self.path.startswith("/state/"):
            k = self.path.split("/", 2)[2]
            return self.out(200, val=buckets.get(k, 0))
        self.out(404)
    def do_POST(self):
        parts = self.path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "init":
            buckets[parts[1]] = 10
            return self.out(200, init=True)
        if len(parts) == 3 and parts[0] == "op":
            op, k = parts[1], parts[2]
            if MODE == "racy":
                v = buckets.get(k, 10); time.sleep(0.03)
                buckets[k] = (v + 5) if op == "add" else (v * 2) if op == "mul" else (v - 1)
            else:
                with lock:
                    v = buckets.get(k, 10)
                    buckets[k] = (v + 5) if op == "add" else (v * 2) if op == "mul" else (v - 1)
            return self.out(200, op=op)
        self.out(404)
class S(ThreadingHTTPServer): request_queue_size = 64
S(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "interf-kernel")
        racy = self._register_py_server(kernel, "v14-interf-racy", server_code, "racy")
        safe = self._register_py_server(kernel, "v14-interf-safe", server_code, "safe")
        witness = json.dumps({
            "interferenceCheck": {
                "setupSteps": [{"method": "POST", "path": "/init/{phase}"}],
                "concurrentSteps": [
                    {"method": "POST", "path": "/op/add/{phase}"},
                    {"method": "POST", "path": "/op/mul/{phase}"},
                    {"method": "POST", "path": "/op/sub/{phase}"},
                ],
                "observeSteps": [{"path": "/state/{phase}"}],
            }
        }).encode("utf-8")
        r_safe = kernel.verify(safe, OracleId.WEB_INTERFERENCE, witness, repetitions=2)
        self.assertEqual(r_safe.status, VerdictStatus.REFUTED, r_safe.to_dict())
        r_racy = kernel.verify(racy, OracleId.WEB_INTERFERENCE, witness, repetitions=2)
        self.assertEqual(r_racy.status, VerdictStatus.CONFIRMED, r_racy.to_dict())

    # 4. Stateful live http-server differential restarts fresh servers for confirmation
    def test_live_http_differential_stateful_confirmation(self) -> None:
        srv_tpl = r"""#!/usr/bin/env python3
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = "@MODE@"
counter = [0]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        counter[0] += 1
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        try:
            if MODE == "first":
                obj = json.loads(raw, object_pairs_hook=lambda pairs: dict(reversed(pairs)))
            else:
                obj = json.loads(raw)
            body = json.dumps({"n": counter[0], "role": obj.get("role", "")}).encode()
            code = 200
        except Exception:
            body, code = b"bad", 400
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "http-diff-kernel")
        a = self._register_py_server(kernel, "v14-diff-a", srv_tpl.replace("@MODE@", "last"))
        b = self._register_py_server(kernel, "v14-diff-b", srv_tpl.replace("@MODE@", "first"))
        with CampaignStore(self.root / "http-diff-camp") as store:
            res = run_differential(store, kernel, [a, b], seconds=4.0, seeds=[b'{"role":"user"}'])
        self.assertGreaterEqual(len(res["disagreements"]), 1, res)

    # 5. compare_objects v1.4 fixes: passed-but-ignored parent, HOF callback, DTO wrapping, middleware, CPG edges
    def test_compare_objects_all_v14_fixes_and_cpg_edges(self) -> None:
        # 5a. Passed-but-ignored parent ID + HOF callback (buggy vs fixed)
        for mode, repo_body, expect_hit in (
            ("buggy", "return db.deleteRecord(docId);", True),
            ("fixed", "const d = db.load(docId); if (d.workspaceId !== workspaceId) return; return db.deleteRecord(docId);", False),
        ):
            src = self.root / f"obj-hof-{mode}"
            src.mkdir()
            (src / "app.ts").write_text(
                "function handleDelete(req, res) {\n"
                "  requireWorkspaceAccess(req.params.workspaceId);\n"
                "  withTx(purgeRecord, req.params.docId, req.params.workspaceId);\n"
                "}\n"
                "function withTx(cb, a, b) { return cb(a, b); }\n"
                f"function purgeRecord(docId, workspaceId) {{ {repo_body} }}\n",
                encoding="utf-8",
            )
            with CampaignStore(self.root / f"obj-hof-camp-{mode}") as store:
                res = run_variants(store, src)
            hits = [l for l in res["otherObject"]["leads"] if l["function"] == "handleDelete"]
            self.assertEqual(bool(hits), expect_hit, f"{mode}: {res['otherObject']}")

        # 5b. DTO wrapping + router.use middleware check
        src_dto = self.root / "obj-dto-mw"
        src_dto.mkdir()
        (src_dto / "routes.ts").write_text(
            "router.use('/ws/:workspaceId', requireWorkspaceAccess);\n"
            "function removeDoc(req, res) {\n"
            "  const cmd = { docId: req.params.docId };\n"
            "  dispatchRemove(cmd);\n"
            "}\n"
            "function dispatchRemove(cmd) {\n"
            "  return db.deleteRecord(cmd.docId);\n"
            "}\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "obj-dto-camp") as store:
            res_dto = run_variants(store, src_dto)
        self.assertTrue(
            any(l["function"] == "removeDoc" for l in res_dto["otherObject"]["leads"]),
            res_dto["otherObject"],
        )

        # 5c. External CPG edges stored as campaign observation feed compare_objects!
        src_cpg = self.root / "obj-cpg"
        src_cpg.mkdir()
        (src_cpg / "svc.ts").write_text(
            "function apiDelete(req, res) {\n"
            "  requireWorkspaceAccess(req.params.workspaceId);\n"
            "  bus.emit('delete', req.params.docId);\n"
            "}\n"
            "function hiddenWorker(docId) {\n"
            "  return db.deleteRecord(docId);\n"
            "}\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "obj-cpg-camp") as store:
            store.upsert_node(
                "OBS-CPG-1",
                "observation",
                fingerprint="cpg-edge-1",
                payload={"category": "cpg_evidence", "edges": [{"caller": "apiDelete", "callee": "hiddenWorker"}]},
            )
            res_cpg = run_variants(store, src_cpg)
        self.assertTrue(
            any(l["function"] == "apiDelete" for l in res_cpg["otherObject"]["leads"]),
            res_cpg["otherObject"],
        )

    # 6. Multi-line semantic checks (SQL precedence, SAML XSW, OAuth PKCE, ledger float, AEAD/CBC crypto)
    def test_multiline_semantic_checks_positive_and_negative(self) -> None:
        buggy = self.root / "sem-buggy"
        buggy.mkdir()
        (buggy / "queries.ts").write_text(
            "const q = `\n"
            "  SELECT * FROM invoices\n"
            "  WHERE id = $1 OR slug = $2\n"
            "    AND tenant_id = $3\n"
            "`;\n",
            encoding="utf-8",
        )
        (buggy / "saml.py").write_text("nodes = doc.xpath('//Assertion/AttributeStatement')\n", encoding="utf-8")
        (buggy / "oauth.py").write_text("params = {'code_challenge_method': 'plain'}\n", encoding="utf-8")
        (buggy / "ledger.js").write_text(
            "function transfer(req) {\n  const amt = parseFloat(req.body.amount);\n  account.balance += amt;\n}\n",
            encoding="utf-8",
        )
        (buggy / "crypto_bad.py").write_text(
            "def enc(key, msg):\n"
            "    c = AESGCM(key)\n"
            "    nonce = b'\\x00' * 12\n"
            "    return c.encrypt(nonce, msg, None)\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "sem-buggy-camp") as store:
            hits = run_variants(store, buggy)["semanticChecks"]["leads"]
        rules = {h["ruleId"] for h in hits}
        self.assertEqual(
            rules,
            {
                "sql-or-precedence-bypass",
                "saml-xsw-unanchored-xpath",
                "oauth-pkce-downgrade",
                "ledger-precision-or-rounding",
                "crypto-nonce-reuse-or-padding",
            },
            hits,
        )

        clean = self.root / "sem-clean"
        clean.mkdir()
        (clean / "queries.ts").write_text(
            "const q = `SELECT * FROM invoices WHERE (id = $1 OR slug = $2) AND tenant_id = $3`;\n",
            encoding="utf-8",
        )
        (clean / "saml.py").write_text("nodes = doc.xpath('/Response/Assertion/AttributeStatement')\n", encoding="utf-8")
        (clean / "oauth.py").write_text("params = {'code_challenge_method': 'S256'}\n", encoding="utf-8")
        (clean / "ledger.js").write_text("function transfer(cents) { account.balanceCents += BigInt(cents); }\n", encoding="utf-8")
        (clean / "crypto_ok.py").write_text(
            "def enc(key, msg):\n    c = AESGCM(key)\n    nonce = os.urandom(12)\n    return c.encrypt(nonce, msg, None)\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "sem-clean-camp") as store:
            self.assertEqual(run_variants(store, clean).get("semanticChecks", {}).get("leads", []), [])

    # 7. Go struct Write/Delete mutators & constructor-fed zero-arg steppers
    def test_go_struct_mutators_and_constructor_stepper(self) -> None:
        go_src = self.root / "go-mut"
        go_src.mkdir()
        (go_src / "go.mod").write_text("module example.com/mut\n\ngo 1.22\n", encoding="utf-8")
        (go_src / "buf.go").write_text(
            "package mut\n"
            "type Buffer struct { data []byte }\n"
            "func NewBuffer() *Buffer { return &Buffer{} }\n"
            "func (b *Buffer) Write(p []byte) int { b.data = append(b.data, p...); return len(p) }\n"
            "func (b *Buffer) Delete(n int) { if n < len(b.data) { b.data = b.data[n:] } }\n"
            "type Scanner struct { src []byte; pos int }\n"
            "func NewScanner(src []byte) *Scanner { return &Scanner{src: src} }\n"
            "func (s *Scanner) Next() bool { s.pos++; return s.pos < len(s.src) }\n",
            encoding="utf-8",
        )
        targets = prepare_go_targets(go_src)
        fns = {t.function for t in targets}
        self.assertIn("FuzzKrineonBufferMethods", fns)
        self.assertIn("FuzzKrineonScannerMethods", fns)
        gen = (go_src / "krineon_generated_fuzz_test.go").read_text(encoding="utf-8")
        self.assertIn(".Write(", gen)
        self.assertIn(".Delete(", gen)
        self.assertIn("NewScanner(", gen)
        self.assertIn(".Next()", gen)

    # 8. Rust cross-file Parent->Child, clean vs catch_unwind panics, and Miri parser
    def test_rust_cross_file_child_split_and_miri_parser(self) -> None:
        crate = self.root / "rs-crate"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('[package]\nname = "cross"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (crate / "src" / "lib.rs").write_text("pub mod arena;\npub mod view;\n", encoding="utf-8")
        (crate / "src" / "view.rs").write_text(
            "pub struct View { len: usize }\n"
            "impl View {\n"
            "    pub fn size(&self) -> usize { self.len }\n"
            "}\n",
            encoding="utf-8",
        )
        (crate / "src" / "arena.rs").write_text(
            "use crate::view::View;\n"
            "pub struct Arena { buf: Vec<u8> }\n"
            "impl Arena {\n"
            "    pub fn new() -> Self { Self { buf: Vec::new() } }\n"
            "    pub fn feed(&mut self, data: &[u8]) { self.buf.extend_from_slice(data); }\n"
            "    pub fn snapshot(&self) -> View { View { len: self.buf.len() } }\n"
            "    /// # Panics\n"
            "    pub fn byte_at(&self, i: usize) -> u8 { self.buf[i] }\n"
            "}\n",
            encoding="utf-8",
        )
        targets = prepare_rust_targets(crate)
        clean_t = next((t for t in targets if t.name.endswith("arena_deep_methods")), None)
        panic_t = next((t for t in targets if t.name.endswith("arena_deep_methods_panics")), None)
        self.assertIsNotNone(clean_t, targets)
        self.assertIsNotNone(panic_t, targets)
        self.assertFalse(clean_t.may_panic)
        self.assertTrue(panic_t.may_panic)
        clean_rs = (crate / clean_t.fuzz_dir / "fuzz_targets" / f"{clean_t.name}.rs").read_text(encoding="utf-8")
        panic_rs = (crate / panic_t.fuzz_dir / "fuzz_targets" / f"{panic_t.name}.rs").read_text(encoding="utf-8")
        self.assertIn("cross::view::View", clean_rs)
        self.assertIn("child_0", clean_rs)
        self.assertNotIn("byte_at", clean_rs)
        self.assertIn("catch_unwind", panic_rs)
        self.assertIn("byte_at", panic_rs)

        miri_log = (
            "error: Undefined Behavior: trying to retag from <2412> for SharedReadOnly permission\n"
            "   --> src/arena.rs:42:18\n"
            "    |\n"
        )
        parsed = parse_miri_ub(miri_log, crate)
        self.assertEqual(len(parsed), 1)
        self.assertIn("Undefined Behavior", parsed[0][0])
        self.assertEqual(parsed[0][1], "src/arena.rs")
        self.assertEqual(parsed[0][2], 42)

    # 9. C graph parent-free safety (0 FP), 3-tier graph, re-entrant callbacks, OOM fault-inject, C++ class harness
    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_c_graph_zero_fp_3tier_callbacks_fault_inject_and_cpp_class(self) -> None:
        # 9a. 3-tier Parent -> Child -> Grandchild + re-entrant callback + zero FP on borrowed-view parent free
        src3 = self.root / "c3tier"
        src3.mkdir()
        (src3 / "api.h").write_text(
            "#ifndef API_H\n#define API_H\n#include <stddef.h>\n"
            "typedef struct Ctx Ctx;\ntypedef struct Sess Sess;\ntypedef struct Slice Slice;\n"
            "Ctx *ctx_new(void);\nvoid ctx_free(Ctx *c);\n"
            "int ctx_feed(Ctx *c, const char *p, size_t n);\n"
            "int ctx_walk(Ctx *c, void (*cb)(int));\n"
            "Sess *ctx_open(Ctx *c);\nvoid sess_free(Sess *s);\n"
            "int sess_ping(const Sess *s);\n"
            "Slice *sess_slice(Sess *s);\nvoid slice_free(Slice *sl);\n"
            "int slice_read(const Slice *sl);\n#endif\n",
            encoding="utf-8",
        )
        api = read_api(src3 / "api.h", [])
        seq_h = write_sequence_harness(api, "Ctx *", "api.h", wide=False)
        self.assertIn("kr_cb_0", seq_h.source)
        self.assertIn("kr_cb_depth < 2", seq_h.source)
        self.assertIn("kr_free_all()", seq_h.source)
        facts = [(fn, is_out) for fn, child, is_out in api.child_factories("Ctx *") if child == "Sess *"]
        graph_h = write_graph_harness(api, "Ctx *", "Sess *", facts, "api.h")
        self.assertIn("cowner[SLOTS]", graph_h.source)
        self.assertIn("gc[SLOTS]", graph_h.source)
        self.assertIn("gcowner[SLOTS]", graph_h.source)
        self.assertIn("Ctx * -> Sess * -> Slice *", graph_h.function)

        # 9b. Borrowed view valid while parent alive -> parent free retires child -> ZERO false positive!
        safe_view = self.root / "c-safe-view"
        safe_view.mkdir()
        (safe_view / "v.h").write_text(
            "#ifndef V_H\n#define V_H\n#include <stddef.h>\n"
            "typedef struct Box Box;\ntypedef struct View View;\n"
            "Box *box_new(void);\nvoid box_free(Box *b);\n"
            "int box_nop(Box *b, const char *p, size_t n);\n"
            "View *box_view(Box *b);\nint view_get(const View *v);\nvoid view_free(View *v);\n#endif\n",
            encoding="utf-8",
        )
        (safe_view / "v.c").write_text(
            '#include "v.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "struct Box { char *buf; };\nstruct View { const char *ptr; };\n"
            "Box *box_new(void) { Box *b = calloc(1, sizeof *b); b->buf = calloc(1, 8); return b; }\n"
            "void box_free(Box *b) { if (!b) return; free(b->buf); free(b); }\n"
            "int box_nop(Box *b, const char *p, size_t n) { (void)b; (void)p; (void)n; return 0; }\n"
            "View *box_view(Box *b) { View *v = calloc(1, sizeof *v); v->ptr = b->buf; return v; }\n"
            "int view_get(const View *v) { return v && v->ptr ? (unsigned char)v->ptr[0] : 0; }\n"
            "void view_free(View *v) { free(v); }\n",
            encoding="utf-8",
        )
        k_safe = ProofKernel(self.root / "k-safe-view")
        gen_safe = generate_library_targets(k_safe, safe_view, revision="1" * 40, header="v.h")
        g_spec = next(t["specId"] for t in gen_safe["registered"] if t["function"].startswith("graph-"))
        # Send sequence that spawns view, frees parent (case 1), then tries view_get across all slots
        probe = bytes([2, 0, 1, 0, 4, 0, 4, 1, 4, 2, 4, 3]) * 4
        rec_safe = k_safe.verify(g_spec, OracleId.ASAN_FAULT, probe, repetitions=1, require_sandbox=False)
        self.assertEqual(rec_safe.status, VerdictStatus.REFUTED, rec_safe.to_dict())

        # 9c. Deterministic OOM fault injection (--wrap=malloc) catches unchecked NULL deref!
        oom_dir = self.root / "c-oom"
        oom_dir.mkdir()
        (oom_dir / "oom.h").write_text(
            "#ifndef OOM_H\n#define OOM_H\n#include <stddef.h>\n"
            "typedef struct Buf Buf;\nBuf *buf_new(void);\nvoid buf_free(Buf *b);\n"
            "int buf_grow(Buf *b, const char *p, size_t n);\nint buf_len(const Buf *b);\n#endif\n",
            encoding="utf-8",
        )
        (oom_dir / "oom.c").write_text(
            '#include "oom.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "struct Buf { char *p; size_t n; };\n"
            "Buf *buf_new(void) { return calloc(1, sizeof(Buf)); }\n"
            "void buf_free(Buf *b) { if (!b) return; free(b->p); free(b); }\n"
            "int buf_grow(Buf *b, const char *d, size_t n) {\n"
            "  char *q = malloc(n + 16);\n"
            "  q[0] = d && n ? d[0] : 1; /* unchecked NULL deref on OOM! */\n"
            "  free(b->p); b->p = q; b->n = n; return 0;\n"
            "}\n"
            "int buf_len(const Buf *b) { return b ? (int)b->n : 0; }\n",
            encoding="utf-8",
        )
        k_oom = ProofKernel(self.root / "k-oom")
        gen_oom = generate_library_targets(k_oom, oom_dir, revision="2" * 40, header="oom.h", fault_inject=True)
        fault_spec = next((t["specId"] for t in gen_oom["registered"] if t["function"].endswith("-fault")), None)
        self.assertIsNotNone(fault_spec, gen_oom)
        # Byte 0 = 2 (fail 2nd library alloc: 1st is buf_new's calloc, 2nd is buf_grow's malloc!), op=2 (buf_grow), s=0
        oom_input = bytes([2, 2, 0, 1, ord("A"), 3, 0, 1, ord("B")])
        rec_oom = k_oom.verify(fault_spec, OracleId.UBSAN_FAULT, oom_input, repetitions=1, require_sandbox=False)
        self.assertEqual(rec_oom.status, VerdictStatus.CONFIRMED, rec_oom.to_dict())

        # 9d. C++ class harness generation & compilation
        if shutil.which("clang++"):
            cpp_dir = self.root / "cpp-cls"
            cpp_dir.mkdir()
            (cpp_dir / "parser.hpp").write_text(
                "#pragma once\n#include <string>\n"
                "namespace demo {\n"
                "class Parser {\n"
                "public:\n"
                "  Parser() : count_(0) {}\n"
                "  int feed(const std::string &s) { count_ += (int)s.size(); return count_; }\n"
                "  int total() const { return count_; }\n"
                "private:\n"
                "  int count_;\n"
                "};\n"
                "}\n",
                encoding="utf-8",
            )
            k_cpp = ProofKernel(self.root / "k-cpp")
            gen_cpp = generate_library_targets(k_cpp, cpp_dir, revision="3" * 40, header="parser.hpp")
            cpp_reg = [t for t in gen_cpp["registered"] if t["function"].startswith("cpp-")]
            self.assertEqual(len(cpp_reg), 1, gen_cpp)
            self.assertIn("demo-Parser", cpp_reg[0]["function"])

    # 10. Closed-loop SMT / constraint solver solves compound byte, arithmetic, and CRC32 guards
    def test_concolic_solve_guard_seeds_compound_arith_and_crc32(self) -> None:
        src = self.root / "guard-src"
        src.mkdir()
        (src / "frame.c").write_text(
            "int parse(const unsigned char *buf, size_t len) {\n"
            "    if (len < 12) return -1;\n"
            "    if (buf[0] != 'K' || buf[1] != 'R') return -1;\n"
            "    if ((buf[2] + buf[3]) != 0x55) return -1;\n"
            "    if ((buf[4] ^ buf[5]) != 0x33) return -1;\n"
            "    unsigned int want = crc32(buf, len - 4);\n"
            "    return want;\n"
            "}\n",
            encoding="utf-8",
        )
        seeds = solve_guard_seeds(src)
        self.assertTrue(seeds)
        matched_crc = False
        for s in seeds:
            if len(s) >= 12 and s[0:2] == b"KR" and ((s[2] + s[3]) & 0xFF) == 0x55 and (s[4] ^ s[5]) == 0x33:
                body, tail = s[:-4], s[-4:]
                csum = zlib.crc32(body) & 0xFFFFFFFF
                if tail in {struct.pack(">I", csum), struct.pack("<I", csum)}:
                    matched_crc = True
                    break
        self.assertTrue(matched_crc, f"no seed matched compound guards + CRC32: {seeds!r}")

    # 11. Multi-depth Russian-doll codecs, Protobuf, ASN.1 DER/BER, CBOR, PNG/ZIP CRC32, GraphQL
    def test_odd_inputs_multidepth_russian_doll_and_binary_schemas(self) -> None:
        # 11a. 2-layer gzip(JSON({token: JWT})) -> peels gzip -> JSON -> JWT -> duplicate key inside JWT!
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(b'{"role":"user","sub":"u1"}').decode().rstrip("=")
        jwt = f"{hdr}.{pay}.sig"
        gz_seed = gzip.compress(json.dumps({"token": jwt}).encode("utf-8"), mtime=0)
        gz_vars = list(odd_variants(gz_seed))
        found_inner_jwt_dup = False
        for v in gz_vars:
            if v.startswith(b"\x1f\x8b") and v != gz_seed + b"\x00":
                try:
                    inner_obj = json.loads(gzip.decompress(v).decode("utf-8"))
                    tok = str(inner_obj.get("token") or "")
                    if tok != jwt and len(tok.split(".")) == 3:
                        pseg = tok.split(".")[1]
                        pdec = base64.urlsafe_b64decode((pseg + "=" * ((4 - len(pseg) % 4) % 4)).encode()).decode()
                        if pdec.count('"role"') >= 2 or "krineon" in pdec:
                            found_inner_jwt_dup = True
                            break
                except Exception:
                    continue
        self.assertTrue(found_inner_jwt_dup, "gzip(JSON(JWT)) did not peel depth-2 JWT payload")

        # 11b. URL-encoded Base64 JSON (with '=' -> '%3D')
        b64_json = base64.b64encode(b'{"role":"user1"}').decode()
        url_seed = ("data=" + urllib.parse.quote(b64_json, safe="")).encode("utf-8")
        url_vars = [v.decode("utf-8", "replace") for v in odd_variants(url_seed)]
        self.assertTrue(any(v != url_seed.decode() and "%25" in v for v in url_vars))
        self.assertTrue(any(b64_json[:6] not in v and "data=" in v for v in url_vars))

        # 11c. Protobuf wire message
        pb_seed = b"\x08\x01\x12\x04user"
        pb_vars = list(odd_variants(pb_seed))
        self.assertTrue(any(v.count(b"\x12") >= 2 and b"krineon" in v for v in pb_vars), pb_vars)

        # 11d. ASN.1 DER SEQUENCE -> BER indefinite length + non-minimal long length
        der_seed = b"\x30\x06\x02\x01\x01\x02\x01\x02"
        der_vars = list(odd_variants(der_seed))
        self.assertIn(b"\x30\x80\x02\x01\x01\x02\x01\x02\x00\x00", der_vars)
        self.assertIn(b"\x30\x82\x00\x06\x02\x01\x01\x02\x01\x02", der_vars)

        # 11e. CBOR map {"a": 1} -> duplicate key & indefinite map
        cbor_seed = b"\xa1\x61a\x01"
        cbor_vars = list(odd_variants(cbor_seed))
        self.assertTrue(any(v.startswith(b"\xa2") and b"krineon" in v for v in cbor_vars), cbor_vars)
        self.assertIn(b"\xbf\x61a\x01\xff", cbor_vars)

        # 11f. PNG CRC32-preserving mutator
        def _png_chunk(ct: bytes, pl: bytes) -> bytes:
            return struct.pack(">I", len(pl)) + ct + pl + struct.pack(">I", zlib.crc32(ct + pl) & 0xFFFFFFFF)

        png_seed = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", b"\x00" * 13) + _png_chunk(b"IEND", b"")
        png_vars = list(odd_variants(png_seed))
        text_png = next((v for v in png_vars if b"tEXt" in v), None)
        self.assertIsNotNone(text_png)
        # Verify CRC32 of every chunk in mutated PNG
        pos = 8
        while pos + 12 <= len(text_png):
            ln = struct.unpack(">I", text_png[pos : pos + 4])[0]
            ct = text_png[pos + 4 : pos + 8]
            pl = text_png[pos + 8 : pos + 8 + ln]
            crc = struct.unpack(">I", text_png[pos + 8 + ln : pos + 12 + ln])[0]
            self.assertEqual(crc, zlib.crc32(ct + pl) & 0xFFFFFFFF)
            pos += 12 + ln

        # 11g. ZIP CRC32-preserving mutator (Zip-Slip & duplicate filename)
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("hello.txt", b'{"role":"user"}')
        zip_vars = list(odd_variants(zbuf.getvalue()))
        has_slip = has_dup = False
        for zv in zip_vars:
            if not zv.startswith(b"PK\x03\x04"):
                continue
            with zipfile.ZipFile(io.BytesIO(zv), "r") as zf:
                names = zf.namelist()
                self.assertIsNone(zf.testzip())  # CRC32 valid!
                if "../../krineon.txt" in names:
                    has_slip = True
                if names.count("hello.txt") >= 2:
                    has_dup = True
        self.assertTrue(has_slip and has_dup)

        # 11h. GraphQL JSON array batching & alias duplication
        gql_vars = [v.decode() for v in odd_variants(b'{"query":"query { user { id } }"}')]
        self.assertTrue(any(v.startswith("[{") for v in gql_vars), gql_vars)
        self.assertTrue(any("kr_a:" in v for v in gql_vars), gql_vars)

    # 12. Auto-flow synthesis, second-order stored-payload flows, and WS/H2 framing
    def test_auto_flow_synthesis_second_order_and_ws_h2_framing(self) -> None:
        # 12a. synthesize_flows from OpenAPI YAML + Express routes
        api_src = self.root / "api-routes"
        api_src.mkdir()
        (api_src / "openapi.yaml").write_text(
            "openapi: 3.0.0\npaths:\n"
            "  /auth/login:\n    post:\n      summary: login\n"
            "  /items:\n    post:\n      summary: create\n    get:\n      summary: list\n"
            "  /items/{id}:\n    get:\n      summary: read\n    delete:\n      summary: delete\n"
            "  /jobs/run:\n    post:\n      summary: trigger\n"
            "  /export/report:\n    get:\n      summary: export\n",
            encoding="utf-8",
        )
        flows = synthesize_flows(api_src)
        self.assertTrue(flows)
        item_flow = next((f for f in flows if "/items" in f["name"]), None)
        self.assertIsNotNone(item_flow, flows)
        self.assertEqual([s["method"] for s in item_flow["steps"]], ["POST", "POST", "GET", "DELETE"])
        self.assertTrue(item_flow.get("triggers"))
        self.assertTrue(item_flow.get("consumers"))

        # 12b. Second-order stored payload: Surface A -> trigger -> Surface B export leaks Victim 1's canary!
        so_server = r"""#!/usr/bin/env python3
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
pending, exported = [], []
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, body, cookie=None):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/": return self.out(200, {"ok": True})
        if self.path == "/profile": return self.out(200, {"ok": True})
        if self.path == "/export/report": return self.out(200, {"entries": exported})
        self.out(404, {})
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/login":
            u = str(data.get("user") or "anon")
            return self.out(200, {"user": u}, cookie=f"u={u}; Path=/")
        if self.path == "/items":
            pending.append(str(data.get("note") or ""))
            return self.out(200, {"saved": True})
        if self.path == "/jobs/run":
            exported.extend(pending); pending.clear()
            return self.out(200, {"flushed": len(exported)})
        self.out(404, {})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "so-kernel")
        spec_id = self._register_py_server(kernel, "v14-second-order", so_server)
        so_flow = {
            "steps": [
                {"name": "login", "method": "POST", "path": "/login", "json": {"user": "{phase}"}},
                {"name": "plant", "method": "POST", "path": "/items", "json": {"note": "stored-{phase}"}},
                {"name": "profile", "method": "GET", "path": "/profile"},
            ],
            "triggers": [{"name": "flush job", "method": "POST", "path": "/jobs/run"}],
            "consumers": [{"name": "public export", "method": "GET", "path": "/export/report"}],
        }
        with CampaignStore(self.root / "so-camp") as store:
            so_res = explore_flow(store, kernel, spec_id, so_flow, max_variants=16)
        self.assertEqual(so_res["secondOrderChecked"], 1)
        so_hits = [f for f in so_res["findings"] if f["ruleId"] == "second-order-leak" and f.get("witness")]
        self.assertTrue(so_hits, so_res["findings"])
        rec_so = kernel.verify(spec_id, OracleId.WEB_STATE_LEAK, json.dumps(so_hits[0]["witness"]).encode("utf-8"), repetitions=2)
        self.assertEqual(rec_so.status, VerdictStatus.CONFIRMED, rec_so.to_dict())

        # 12c. WebSocket fragmentation + HTTP/2 CONTINUATION framing + live concurrent WS race
        frags = encode_ws_fragments(b"hello-world", chunk_size=4, mask=b"\x01\x02\x03\x04", rsv=0x4, interleave_ping=b"pi")
        self.assertEqual(len(frags), 4)  # FIN=0 text, PING, FIN=0 cont, FIN=1 cont
        self.assertEqual(frags[0][0], 0x41)  # FIN=0, RSV1=1, opcode=1
        self.assertEqual(frags[1][0], 0x89)  # FIN=1, PING=9
        self.assertEqual(frags[-1][0], 0x80)  # FIN=1, continuation=0

        h2_stream = H2_CLIENT_PREFACE + encode_h2_continuation_split(b"0123456789abcdef", stream_id=3, chunk_size=6)
        self.assertTrue(h2_stream.startswith(H2_CLIENT_PREFACE))
        f1 = decode_h2_frame(h2_stream[len(H2_CLIENT_PREFACE) :])
        self.assertEqual((f1["type"], f1["streamId"], f1["flags"], f1["payload"]), (0x01, 3, 0x01, b"012345"))
        f2_off = len(H2_CLIENT_PREFACE) + 9 + f1["length"]
        f2 = decode_h2_frame(h2_stream[f2_off:])
        self.assertEqual((f2["type"], f2["streamId"], f2["flags"], f2["payload"]), (0x09, 3, 0x00, b"6789ab"))
        f3_off = f2_off + 9 + f2["length"]
        f3 = decode_h2_frame(h2_stream[f3_off:])
        self.assertEqual((f3["type"], f3["streamId"], f3["flags"], f3["payload"]), (0x09, 3, 0x04, b"cdef"))

        # Live concurrent WebSocket echo server
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(8)
        stop = threading.Event()

        def _handle(conn: socket.socket) -> None:
            try:
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    req += chunk
                key = next(line.split(":", 1)[1].strip() for line in req.decode().splitlines() if line.lower().startswith("sec-websocket-key:"))
                accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
                frame = decode_ws_frame(read_frame(conn, 4096))
                conn.sendall(encode_ws_frame(b"echo:" + frame["payload"]))
            finally:
                conn.close()

        def _accept_loop() -> None:
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except (socket.timeout, OSError):
                    continue
                threading.Thread(target=_handle, args=(c,), daemon=True).start()

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        try:
            scope = WebScopeContract(
                allowed_origins=(f"http://127.0.0.1:{port}",),
                allowed_methods=("GET",),
                allowed_path_prefixes=("/ws",),
                max_requests_per_run=16,
            )
            ws_res = exchange_concurrent_frames(url=f"ws://127.0.0.1:{port}/ws", scope=scope, frames=[b"race"], connections=3)
            self.assertEqual(ws_res["connections"], 3)
            self.assertEqual([r["replies"] for r in ws_res["results"]], [["echo:race"]] * 3)
        finally:
            stop.set()
            srv.close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
