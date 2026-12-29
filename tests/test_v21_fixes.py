"""Regression & verification tests for all 6 v2.0.1 fixes:
1. _checksum_transparent_pass triage_crash signature + strict oracle_id matching (rejects non-crashing candidates).
2. N-tier Handle DAG 3-tier coverage (>= 3) + sound transitive bottom-up descendant retirement (0 FP UAFs).
3. Rust Auto-Loom std::sync -> loom::sync disposable crate rewriting + parameterized &self/ctor method support.
4. dag_solver _backward_chain_search strict earlier-step requirement checking (multi-req fan-in + no downstream
   self-satisfaction) + middleware-aware / stacked-decorator route handler extraction.
5. traffic_tap chunked Transfer-Encoding request body decoding, multi-flow trace splitting, and pre-seeded Cookie preservation.
6. topology.py cross-tenant asyncWorker isolation (0 FP on isolated queues), zero-config auto-check synthesis, and
   multi-service ChainDerivation verification via dag_solver -> ProofKernel.verify_chain() subset ablation.
"""

from __future__ import annotations

import base64
import http.server
import json
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.budgeted_hunt import _checksum_transparent_pass, _prepare_target
from krineon.discovery.dag_solver import (
    _backward_chain_search,
    _extract_route_handlers_from_text,
    solve_and_promote_dag,
)
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.rust_fuzz import (
    build_loom_model_tests,
    prepare_loom_crate_copy,
    rewrite_source_for_loom,
)
from krineon.discovery.topology import probe_topology_consistency, synthesize_topology_checks
from krineon.discovery.traffic_tap import LoopbackTrafficTap, RecordedExchange, lift_trace_to_flows
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore
from krineon.store.chains import Capability


class V201FixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _register_py_server(self, kernel: ProofKernel, spec_id: str, code: str) -> str:
        src = self.root / f"src-{spec_id}"
        src.mkdir(parents=True, exist_ok=True)
        script = src / "srv.py"
        script.write_text(code, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        spec = TargetSpec(
            spec_id=spec_id,
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="a" * 40,
            ingress=IngressSpec(kind="http-server", argv=("{port}",)),
            build_command=("sh", "-c", "cp {src}/srv.py {out}/target && chmod +x {out}/target"),
            benign_baseline=b'{"steps":[{"method":"GET","path":"/"}]}',
        )
        kernel.registry.register(spec)
        return spec_id

    # Fix 1: _checksum_transparent_pass calls triage_crash with 3 positional args and checks sig.kind == oracle_id.value
    @unittest.skipUnless(shutil.which("clang") and shutil.which("clang++"), "clang/clang++ required")
    def test_fix1_checksum_transparent_pass_triage_and_oracle_matching(self) -> None:
        src = self.root / "crc-direct"
        src.mkdir()
        (src / "main.c").write_text(
            "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
            "static uint32_t calc_crc32(const unsigned char *buf, size_t len) {\n"
            "    uint32_t crc = 0xFFFFFFFFu;\n"
            "    for (size_t i = 0; i < len; i++) {\n"
            "        crc ^= buf[i];\n"
            "        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int)(crc & 1)));\n"
            "    }\n"
            "    return ~crc;\n"
            "}\n"
            "int main(void) {\n"
            "    unsigned char buf[64];\n"
            "    size_t n = fread(buf, 1, sizeof(buf), stdin);\n"
            "    if (n < 10) return 0;\n"
            "    uint32_t expected_crc = 0;\n"
            "    memcpy(&expected_crc, buf + n - 4, 4);\n"
            "    uint32_t actual_crc = calc_crc32(buf, n - 4);\n"
            "    if (actual_crc != expected_crc) return 0;\n"
            "    if (buf[0] == 'K' && buf[1] == 'R' && ((buf[2] ^ buf[3]) == 0x55) && buf[4] == 0x2A && buf[5] == 0x7F) {\n"
            "        char *p = (char *)malloc(4); free(p); return p[0];\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-fix1")
        spec = TargetSpec(
            spec_id="v201-crc",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="1" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
            benign_baseline=b"hello\x00\x00\x00\x00\x00",
        )
        kernel.registry.register(spec)
        with CampaignStore(self.root / "camp-fix1") as store:
            state = _prepare_target(store, kernel, spec, OracleId.ASAN_FAULT, self.root / "work-fix1", "libfuzzer")
            self.assertIsNotNone(state.fuzz.binary, state.fuzz.reasons)
            # Directly exercise _checksum_transparent_pass: relaxed binary finds crash with bogus trailing bytes,
            # triage_crash rejects non-crashing raw/BE candidates and accepts only the repaired LE CRC32 witness!
            repaired_wits, repaired_seeds = _checksum_transparent_pass(
                state, kernel, OracleId.ASAN_FAULT, seconds=6
            )
            self.assertTrue(repaired_wits, "expected repaired CRC32 witness from _checksum_transparent_pass")
            self.assertTrue(repaired_seeds)
            # Confirm the relaxed crash artifact had a broken checksum that was repaired (not accepted blindly as raw!)
            raw_crashes = list((state.work_dir / "checksum-crashes").glob("crash-*"))
            self.assertTrue(raw_crashes)
            wit_bytes, sig_key = repaired_wits[0]
            self.assertTrue(sig_key)
            rec = kernel.verify("v201-crc", OracleId.ASAN_FAULT, wit_bytes, repetitions=2, require_sandbox=False)
            self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.to_dict())

    # Fix 2: 3-tier handle chains (>= 3) AND sound transitive bottom-up retirement (zero false-positive UAFs)
    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_fix2_ntier_3tier_coverage_and_sound_transitive_retirement(self) -> None:
        kernel = ProofKernel(self.root / "k-fix2")

        # 2a. 3-tier C hierarchy (Env -> Conn -> Stmt) must be covered by ntier-*
        lib3 = self.root / "tier3-lib"
        lib3.mkdir()
        (lib3 / "db3.h").write_text(
            "#pragma once\n"
            "typedef struct Env Env; typedef struct Conn Conn; typedef struct Stmt Stmt;\n"
            "Env *env_new(void); void env_free(Env *e);\n"
            "Conn *env_connect(Env *e); void conn_free(Conn *c);\n"
            "Stmt *conn_prepare(Conn *c); void stmt_free(Stmt *s);\n"
            "int stmt_step(Stmt *s);\n",
            encoding="utf-8",
        )
        (lib3 / "db3.c").write_text(
            '#include "db3.h"\n#include <stdlib.h>\n'
            "struct Env { int magic; };\n"
            "struct Conn { Env *env; };\n"
            "struct Stmt { Conn *conn; };\n"
            "Env *env_new(void) { Env *e = (Env *)calloc(1, sizeof(*e)); if (e) e->magic = 7; return e; }\n"
            "void env_free(Env *e) { free(e); }\n"
            "Conn *env_connect(Env *e) { if (!e) return NULL; Conn *c = (Conn *)calloc(1, sizeof(*c)); if (c) c->env = e; return c; }\n"
            "void conn_free(Conn *c) { free(c); }\n"
            "Stmt *conn_prepare(Conn *c) { if (!c) return NULL; Stmt *s = (Stmt *)calloc(1, sizeof(*s)); if (s) s->conn = c; return s; }\n"
            "void stmt_free(Stmt *s) { free(s); }\n"
            "int stmt_step(Stmt *s) { return s ? s->conn->env->magic : 0; }\n",
            encoding="utf-8",
        )
        gen3 = generate_library_targets(kernel, lib3, revision="2" * 40, header="db3.h")
        fns3 = {t["function"]: t["specId"] for t in gen3["registered"]}
        self.assertIn("ntier-Env-to-Stmt", fns3, gen3)

        # 2b. Sound 4-tier C hierarchy where child holds raw pointer to parent -> parent free MUST retire all descendants bottom-up!
        lib4 = self.root / "tier4-sound"
        lib4.mkdir()
        (lib4 / "stack4_sound.h").write_text(
            "#pragma once\n"
            "typedef struct Ctx Ctx; typedef struct Conn Conn; typedef struct Sess Sess; typedef struct Stream Stream;\n"
            "Ctx *ctx_new(void); void ctx_free(Ctx *c);\n"
            "Conn *ctx_open_conn(Ctx *c); void conn_free(Conn *cn);\n"
            "Sess *conn_open_sess(Conn *cn); void sess_free(Sess *s);\n"
            "Stream *sess_open_stream(Sess *s); void stream_free(Stream *st);\n"
            "int stream_ping(Stream *st);\n",
            encoding="utf-8",
        )
        (lib4 / "stack4_sound.c").write_text(
            '#include "stack4_sound.h"\n#include <stdlib.h>\n'
            "struct Ctx { int magic; };\n"
            "struct Conn { Ctx *ctx; };\n"
            "struct Sess { Conn *conn; };\n"
            "struct Stream { Sess *sess; };\n"
            "Ctx *ctx_new(void) { Ctx *c = (Ctx *)calloc(1, sizeof(*c)); if (c) c->magic = 42; return c; }\n"
            "void ctx_free(Ctx *c) { free(c); }\n"
            "Conn *ctx_open_conn(Ctx *c) { if (!c) return NULL; Conn *cn = (Conn *)calloc(1, sizeof(*cn)); if (cn) cn->ctx = c; return cn; }\n"
            "void conn_free(Conn *cn) { free(cn); }\n"
            "Sess *conn_open_sess(Conn *cn) { if (!cn) return NULL; Sess *s = (Sess *)calloc(1, sizeof(*s)); if (s) s->conn = cn; return s; }\n"
            "void sess_free(Sess *s) { free(s); }\n"
            "Stream *sess_open_stream(Sess *s) { if (!s) return NULL; Stream *st = (Stream *)calloc(1, sizeof(*st)); if (st) st->sess = s; return st; }\n"
            "void stream_free(Stream *st) { free(st); }\n"
            "int stream_ping(Stream *st) { return st ? st->sess->conn->ctx->magic : 0; }\n",
            encoding="utf-8",
        )
        gen4 = generate_library_targets(kernel, lib4, revision="2" * 40, header="stack4_sound.h")
        fns4 = {t["function"]: t["specId"] for t in gen4["registered"]}
        self.assertIn("ntier-Ctx-to-Stream", fns4, gen4)
        spec4 = kernel.registry.get(fns4["ntier-Ctx-to-Stream"])
        # Inspect generated harness source to assert sound nested immediate-parent ownership checks
        harness_src = base64.b64decode(spec4.build_command[4]).decode("utf-8")
        self.assertIn("own1[j1] == s0", harness_src)
        self.assertIn("own2[j2] == j1", harness_src)
        self.assertIn("own3[j3] == j2", harness_src)
        self.assertNotIn("own3[j3] == s0", harness_src)
        self.assertNotIn("own2[j2] == s0", harness_src)

        # Build the harness binary and hammer it with cross-slot create -> mid-tier destroy -> root destroy -> ping sequences
        src_dir, out_dir = self.root / "b4-src", self.root / "b4-out"
        kernel._materialize_source(spec4, src_dir)
        bin4 = kernel._run_build(spec4, src_dir, out_dir)
        # Adversarial slot combinations: s0=0, s1=1, s2=0, s3=1 (sel = 0b01010 = 0x0A)
        # Try every op sequence mixing creates, overwrites, conn_free, sess_free, ctx_free, and stream_ping!
        payloads = [
            bytes([5, 0x0A, 6, 0x0A, 7, 0x0A, 2, 0x0A, 8, 0x0A]),  # create h0[0]->h1[1]->h2[0]->h3[1], conn_free(h1[1]), ping(h3[1])
            bytes([5, 0x0A, 6, 0x0A, 7, 0x0A, 1, 0x0A, 8, 0x0A]),  # create chain across mismatched slots, ctx_free(h0[0]), ping(h3[1])
            bytes([5, 0x0A, 6, 0x0A, 7, 0x0A, 5, 0x0A, 8, 0x0A]),  # overwrite live h1[1] via factory while h2/h3 live, then ping
            bytes([i % 9 for i in range(200)]),
        ]
        for idx, data in enumerate(payloads):
            proc = subprocess.run([str(bin4)], input=data, capture_output=True, check=False, timeout=10)
            self.assertEqual(proc.returncode, 0, f"payload {idx} triggered false-positive crash: {proc.stderr.decode('utf-8', 'replace')}")

    # Fix 3: Rust Auto-Loom rewrites std::sync -> loom::sync in a disposable copy & supports parameterized methods
    def test_fix3_rust_loom_rewrites_std_sync_and_parameterized_methods(self) -> None:
        raw_rs = (
            "use std::sync::{Arc, Mutex, mpsc};\n"
            "use std::sync::atomic::{AtomicUsize, Ordering};\n"
            "pub struct SharedLedger {\n"
            "    total: AtomicUsize,\n"
            "    lock: std::sync::RwLock<u32>,\n"
            "}\n"
            "impl SharedLedger {\n"
            "    pub fn with_seed(seed: u32) -> Self {\n"
            "        Self { total: AtomicUsize::new(seed as usize), lock: std::sync::RwLock::new(seed) }\n"
            "    }\n"
            "    pub fn add(&self, delta: usize) -> usize {\n"
            "        std::thread::yield_now();\n"
            "        self.total.fetch_add(delta, Ordering::SeqCst)\n"
            "    }\n"
            "    pub fn get(&self) -> usize { self.total.load(Ordering::SeqCst) }\n"
            "}\n"
        )
        rewritten, count = rewrite_source_for_loom(raw_rs)
        self.assertGreaterEqual(count, 5)
        self.assertIn("use loom::sync::{Arc, Mutex};", rewritten)
        self.assertIn("use std::sync::{mpsc};", rewritten)
        self.assertIn("use loom::sync::atomic::{AtomicUsize, Ordering};", rewritten)
        self.assertIn("loom::sync::RwLock", rewritten)
        self.assertIn("loom::thread::yield_now()", rewritten)
        # Idempotent when #[cfg(loom)] is already present
        already = "#[cfg(loom)]\nuse loom::sync::Arc;\n"
        self.assertEqual(rewrite_source_for_loom(already), (already, 0))

        # Parameterized ctor + parameterized &self method must synthesize a valid loom::model test!
        tests = build_loom_model_tests("shared_ledger", raw_rs, "shared_ledger")
        self.assertEqual(len(tests), 1, tests)
        _, test_code = tests[0]
        self.assertIn("SharedLedger::with_seed(1_u32)", test_code)
        self.assertIn(".add(1_usize)", test_code)

        # Disposable crate copy rewrites src/ and injects offline loom path dep without touching original crate
        orig = self.root / "orig-rs-crate"
        (orig / "src").mkdir(parents=True)
        (orig / "Cargo.toml").write_text('[package]\nname = "shared_ledger"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (orig / "src" / "lib.rs").write_text(raw_rs, encoding="utf-8")

        fake_loom = self.root / "fake-loom"
        (fake_loom / "src").mkdir(parents=True)
        (fake_loom / "Cargo.toml").write_text('[package]\nname = "loom"\nversion = "0.7.0"\nedition = "2021"\n', encoding="utf-8")
        (fake_loom / "src" / "lib.rs").write_text("pub use std::sync; pub use std::thread; pub fn model<F: Fn()>(f: F) { f(); }\n", encoding="utf-8")

        copy_dst = self.root / "loom-copy"
        prep = prepare_loom_crate_copy(orig, copy_dst, loom_path=fake_loom)
        self.assertTrue(prep["ok"], prep)
        self.assertEqual(prep["rewrittenFiles"], 1)
        self.assertIn("use loom::sync::atomic", (copy_dst / "src" / "lib.rs").read_text(encoding="utf-8"))
        self.assertIn("loom = { path =", (copy_dst / "Cargo.toml").read_text(encoding="utf-8"))
        # Original crate must remain untouched
        self.assertNotIn("loom::sync", (orig / "src" / "lib.rs").read_text(encoding="utf-8"))
        self.assertNotIn("loom", (orig / "Cargo.toml").read_text(encoding="utf-8"))

    # Fix 4: Strict backward-chain requirement satisfaction & middleware / stacked-decorator route extraction
    def test_fix4_dag_solver_strict_backward_chaining_and_route_handlers(self) -> None:
        def _mk(lid: str, reqs: list[str], prods: list[str]) -> dict:
            return {
                "id": lid,
                "requires": [Capability.parse(c) for c in reqs],
                "produces": [Capability.parse(c) for c in prods],
                "function": "",
            }

        # 4a. Multi-requirement fan-in: sink needs BOTH guard-bypass AND file-write:/stage
        links_fanin = [
            _mk("A", [], ["file-write:/stage"]),
            _mk("B", [], ["guard-bypass"]),
            _mk("SINK", ["guard-bypass", "file-write:/stage"], ["code-exec"]),
        ]
        found = _backward_chain_search(links_fanin, {}, max_depth=4, max_candidates=6)
        self.assertTrue(found, found)
        for path in found:
            ids = [x["id"] for x in path]
            self.assertEqual(ids[-1], "SINK")
            self.assertEqual(len(ids), 3, f"must satisfy BOTH sink requirements, got partial path: {ids}")
            self.assertEqual(set(ids[:2]), {"A", "B"})

        # 4b. Downstream step CANNOT satisfy head's requirement (no self/circular false emission!)
        links_cycle = [
            _mk("MID", ["session:x"], ["secret:y"]),
            _mk("SINK", ["secret:y"], ["session:x", "code-exec"]),
        ]
        self.assertEqual(_backward_chain_search(links_cycle, {}, max_depth=4, max_candidates=6), [])

        # 4c. 3-hop linear chain: L1 -> L2 -> L3 (highest-priority terminal code-exec chain comes first)
        links_3hop = [
            _mk("L1", [], ["session:a"]),
            _mk("L2", ["session:a"], ["secret:b"]),
            _mk("L3", ["secret:b"], ["code-exec"]),
        ]
        found3 = _backward_chain_search(links_3hop, {}, max_depth=4, max_candidates=6)
        found3_ids = [[x["id"] for x in p] for p in found3]
        self.assertEqual(found3_ids[0], ["L1", "L2", "L3"], found3_ids)

        # 4d. Express middleware chains & stacked Python route decorators
        js_routes = (
            "app.post('/upload', authMiddleware, rateLimit(10), validateDto, ctrl.handleUpload);\n"
            "router.delete('/docs/:id', [requireAuth, checkTenant], deleteDoc);\n"
        )
        js_map = _extract_route_handlers_from_text(js_routes, ".js")
        self.assertEqual(js_map.get("handleUpload"), ("POST", "/upload"), js_map)
        self.assertNotIn("authMiddleware", js_map)
        self.assertEqual(js_map.get("deleteDoc"), ("DELETE", "/docs/:id"), js_map)

        py_routes = (
            "@app.post('/crash')\n"
            "@require_auth\n"
            "@rate_limit(10)\n"
            "async def handle_crash(req):\n"
            "    return 'ok'\n"
            "@bp.route('/jobs', methods=['POST'])\n"
            "@login_required\n"
            "def create_job():\n"
            "    return 'ok'\n"
        )
        py_map = _extract_route_handlers_from_text(py_routes, ".py")
        self.assertEqual(py_map.get("handle_crash"), ("POST", "/crash"), py_map)
        self.assertEqual(py_map.get("create_job"), ("POST", "/jobs"), py_map)

    # Fix 5: traffic_tap chunked Transfer-Encoding, multi-flow splitting, and pre-seeded Cookie preservation
    def test_fix5_traffic_tap_chunked_splitting_and_preseeded_cookies(self) -> None:
        # 5a. Chunked Transfer-Encoding request body through LoopbackTrafficTap
        received_bodies: list[bytes] = []

        class _Echo(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(n)
                received_bodies.append(body)
                out = json.dumps({"echo": body.decode("utf-8", "replace")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args: object) -> None:
                pass

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
        t = threading.Thread(target=upstream.serve_forever, daemon=True)
        t.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)
        up_url = f"http://127.0.0.1:{upstream.server_address[1]}"

        with LoopbackTrafficTap(up_url) as tap:
            tap_port = int(tap.base_url.rsplit(":", 1)[1])
            chunk1 = b'{"msg":'
            chunk2 = b'"chunked-ok"}'
            raw_req = (
                b"POST /ingest HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                + f"{len(chunk1):x}\r\n".encode("ascii")
                + chunk1
                + b"\r\n"
                + f"{len(chunk2):x}\r\n".encode("ascii")
                + chunk2
                + b"\r\n0\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", tap_port), timeout=5.0) as sock:
                sock.sendall(raw_req)
                resp = b""
                while part := sock.recv(4096):
                    resp += part
            self.assertIn(b"chunked-ok", resp)
            self.assertEqual(received_bodies, [b'{"msg":"chunked-ok"}'])
            self.assertEqual(len(tap.records), 1)
            self.assertEqual(tap.records[0].request_body, b'{"msg":"chunked-ok"}')

        # 5b. Multi-flow splitting across separate test cases + pre-seeded Cookie preservation
        def _ex(m: str, p: str, req_h: dict[str, str], req_b: dict | None, resp_b: dict, resp_h: dict[str, str] | None = None) -> RecordedExchange:
            return RecordedExchange(
                method=m,
                path=p,
                request_headers=req_h,
                request_body=(json.dumps(req_b).encode() if req_b is not None else b""),
                response_status=200,
                response_headers=resp_h or {"Content-Type": "application/json"},
                response_body=json.dumps(resp_b).encode(),
            )

        trace = [
            # Test 1: login sets dynamic cookie `sid`, plus client sends pre-seeded `tenant=acme`
            _ex("POST", "/login", {"Cookie": "tenant=acme"}, {"user": "alice"}, {"token": "t1"}, {"Set-Cookie": "sid=dyn1; Path=/"}),
            _ex("POST", "/orders", {"Authorization": "Bearer t1", "Cookie": "sid=dyn1; tenant=acme"}, {"title": "a"}, {"order_id": "o1"}),
            _ex("GET", "/orders/o1", {"Authorization": "Bearer t1", "Cookie": "sid=dyn1; tenant=acme"}, None, {"order_id": "o1"}),
            _ex("DELETE", "/orders/o1", {"Authorization": "Bearer t1", "Cookie": "sid=dyn1; tenant=acme"}, None, {"ok": True}),
            # Test 2: independent auth flow for invoices (must split into a second flow!)
            _ex("POST", "/login", {}, {"user": "bob"}, {"token": "t2"}),
            _ex("POST", "/invoices", {"Authorization": "Bearer t2", "Cookie": "preseeded=yes"}, {"title": "inv"}, {"invoice_id": "inv1"}),
            _ex("GET", "/invoices/inv1", {"Authorization": "Bearer t2", "Cookie": "preseeded=yes"}, None, {"invoice_id": "inv1"}),
        ]
        flows = lift_trace_to_flows(trace, max_steps=10)
        self.assertEqual(len(flows), 2, flows)
        # Flow 1: orders; dynamic `sid` stripped after Set-Cookie, pre-seeded `tenant=acme` preserved!
        f1_orders = next(s for s in flows[0]["steps"] if s["path"] == "/orders")
        self.assertEqual(f1_orders["headers"].get("Cookie"), "tenant=acme", f1_orders)
        self.assertTrue(flows[0].get("rivals"), flows[0])
        # Flow 2: invoices with pre-seeded `preseeded=yes` preserved!
        f2_inv = next(s for s in flows[1]["steps"] if s["path"] == "/invoices")
        self.assertEqual(f2_inv["headers"].get("Cookie"), "preseeded=yes", f2_inv)
        self.assertTrue(any("{invoice_id}" in s["path"] for s in flows[1]["steps"]), flows[1])

    # Fix 6: Cross-tenant asyncWorker isolation (0 FP), zero-config auto-checks, & multi-service verify_chain()
    def test_fix6_topology_cross_tenant_auto_checks_and_verify_chain(self) -> None:
        kernel = ProofKernel(self.root / "k-fix6")

        # 6a. Properly tenant-isolated async job queue MUST NOT trigger false-positive topology-second-order-worker!
        iso_db = r"""#!/usr/bin/env python3
import http.server, json, sys
JOBS = []
DONE = []
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        out = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        if self.path == "/jobs": self._send(200, {"jobs": list(JOBS)})
        elif self.path.startswith("/done/"):
            tenant = self.path.split("/")[2]
            self._send(200, {"items": [x["payload"] for x in DONE if x["tenant"] == tenant]})
        else: self._send(200, {"ok": True})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/jobs": JOBS.append(body); self._send(200, {"ok": True})
        elif self.path == "/done": DONE.append(body); self._send(200, {"ok": True})
        else: self._send(200, {"ok": True})
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        iso_worker = r"""#!/usr/bin/env python3
import http.server, json, os, sys, threading, time, urllib.request
DB = os.environ["SERVICE_DB_URL"]
SEEN = set()
def poll():
    while True:
        try:
            with urllib.request.urlopen(DB + "/jobs") as r:
                jobs = json.loads(r.read().decode()).get("jobs", [])
            for idx, j in enumerate(jobs):
                if idx not in SEEN:
                    SEEN.add(idx)
                    req = urllib.request.Request(DB + "/done", data=json.dumps(j).encode(), headers={"Content-Type": "application/json"}, method="POST")
                    urllib.request.urlopen(req).read()
        except Exception: pass
        time.sleep(0.05)
threading.Thread(target=poll, daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        iso_app = r"""#!/usr/bin/env python3
import http.server, json, os, sys, urllib.request
DB = os.environ["SERVICE_DB_URL"]
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, raw):
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        tenant = self.headers.get("X-Tenant-Id", "")
        if self.path == "/api/my-jobs" and tenant:
            req = urllib.request.Request(DB + "/jobs", data=json.dumps({"tenant": tenant, "payload": body.get("payload", "")}).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as r: self._send(r.status, r.read())
        else: self._send(403, b'{"err":"auth"}')
    def do_GET(self):
        tenant = self.headers.get("X-Tenant-Id", "")
        if self.path == "/api/my-jobs" and tenant:
            with urllib.request.urlopen(DB + "/done/" + tenant) as r: self._send(r.status, r.read())
        else: self._send(200, b'{"ok":true}')
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        s_idb = self._register_py_server(kernel, "v201-iso-db", iso_db)
        s_iwk = self._register_py_server(kernel, "v201-iso-wk", iso_worker)
        s_iapp = self._register_py_server(kernel, "v201-iso-app", iso_app)
        with CampaignStore(self.root / "camp-iso") as iso_store:
            iso_res = probe_topology_consistency(
                iso_store,
                kernel,
                {
                    "services": [
                        {"name": "db", "specId": s_idb},
                        {"name": "worker", "specId": s_iwk, "dependsOn": ["db"]},
                        {"name": "app", "specId": s_iapp, "dependsOn": ["db", "worker"]},
                    ],
                    "checks": {
                        "asyncWorker": {
                            "writeService": "app",
                            "consumeService": "app",
                            "writeStep": {"method": "POST", "path": "/api/my-jobs", "headers": {"X-Tenant-Id": "alice"}, "json": {"payload": "{canary}"}},
                            "consumeStep": {"method": "GET", "path": "/api/my-jobs", "headers": {"X-Tenant-Id": "alice"}},
                        }
                    },
                },
            )
            self.assertEqual(iso_res["findings"], [], f"isolated job queue must have 0 FPs, got: {iso_res}")

        # 6b. Zero-config auto-check synthesis + multi-service ChainDerivation confirmed via dag_solver -> verify_chain()!
        vuln_db = r"""#!/usr/bin/env python3
import http.server, json, sys, unicodedata
USERS = {"alice": {"active": True, "secret": "vault-alpha"}}
JOBS = []
PROCESSED = []
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        out = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        if self.path == "/entitlement/alice":
            u = USERS["alice"]
            if u["active"]: self._send(200, {"user": "alice", "secret": u["secret"]})
            else: self._send(403, {"error": "revoked"})
        elif self.path == "/jobs": self._send(200, {"jobs": list(JOBS)})
        elif self.path == "/exports": self._send(200, {"items": list(PROCESSED)})
        else: self._send(200, {"ok": True})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/revoke/alice":
            USERS["alice"]["active"] = False; self._send(200, {"revoked": True})
        elif self.path == "/users":
            norm = unicodedata.normalize("NFKC", str(body.get("username", ""))).strip().lower()
            self._send(200, {"resolvedUser": norm})
        elif self.path == "/jobs":
            JOBS.append(body.get("payload", "")); self._send(200, {"queued": True})
        elif self.path == "/processed":
            PROCESSED.append(body.get("payload", "")); self._send(200, {"stored": True})
        else: self._send(200, {"ok": True})
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        vuln_cache = r"""#!/usr/bin/env python3
import http.server, os, sys, urllib.error, urllib.request
DB = os.environ["SERVICE_DB_URL"]
CACHE = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/entitlement/"):
            if self.path not in CACHE:
                try:
                    with urllib.request.urlopen(DB + self.path) as r:
                        CACHE[self.path] = (r.status, r.read())
                except urllib.error.HTTPError as e:
                    raw = e.read()
                    self.send_response(e.code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
                    return
            code, raw = CACHE[self.path]
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        else:
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        vuln_worker = r"""#!/usr/bin/env python3
import http.server, json, os, sys, threading, time, urllib.request
DB = os.environ["SERVICE_DB_URL"]
SEEN = set()
def poll():
    while True:
        try:
            with urllib.request.urlopen(DB + "/jobs") as r:
                jobs = json.loads(r.read().decode()).get("jobs", [])
            for j in jobs:
                if j not in SEEN:
                    SEEN.add(j)
                    req = urllib.request.Request(DB + "/processed", data=json.dumps({"payload": j}).encode(), headers={"Content-Type": "application/json"}, method="POST")
                    urllib.request.urlopen(req).read()
        except Exception: pass
        time.sleep(0.05)
threading.Thread(target=poll, daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        vuln_app = r"""#!/usr/bin/env python3
import http.server, json, os, sys, urllib.error, urllib.request
DB = os.environ["SERVICE_DB_URL"]
CACHE = os.environ["SERVICE_CACHE_URL"]
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, raw):
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/api/entitlement":
            try:
                with urllib.request.urlopen(CACHE + "/entitlement/alice") as r: self._send(r.status, r.read())
            except urllib.error.HTTPError as e: self._send(e.code, e.read())
        elif self.path == "/admin/export":
            with urllib.request.urlopen(DB + "/exports") as r: self._send(r.status, r.read())
        else: self._send(200, b'{"ok":true}')
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/api/register":
            if body.get("username") == "admin": self._send(403, b'{"error":"reserved"}'); return
            req = urllib.request.Request(DB + "/users", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as r: self._send(r.status, r.read())
        elif self.path == "/api/submit":
            req = urllib.request.Request(DB + "/jobs", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as r: self._send(r.status, r.read())
        else: self._send(200, b'{"ok":true}')
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        s_db = self._register_py_server(kernel, "v201-vdb", vuln_db)
        s_cache = self._register_py_server(kernel, "v201-vcache", vuln_cache)
        s_worker = self._register_py_server(kernel, "v201-vworker", vuln_worker)
        s_app = self._register_py_server(kernel, "v201-vapp", vuln_app)

        services = [
            {"name": "db", "specId": s_db},
            {"name": "cache", "specId": s_cache, "dependsOn": ["db"]},
            {"name": "worker", "specId": s_worker, "dependsOn": ["db"]},
            {"name": "app", "specId": s_app, "dependsOn": ["db", "cache", "worker"]},
        ]
        auto_checks = synthesize_topology_checks(kernel, services)
        self.assertIn("staleCache", auto_checks, auto_checks)
        self.assertIn("normalization", auto_checks, auto_checks)
        self.assertIn("asyncWorker", auto_checks, auto_checks)

        # Run probe_topology_consistency WITHOUT hand-written checks, then confirm emitted chains via dag_solver!
        with CampaignStore(self.root / "camp-vchain") as store:
            res = probe_topology_consistency(store, kernel, {"services": services})
            self.assertTrue(res["checksAutoSynthesized"], res)
            by_rule = {f["ruleId"]: f for f in res["findings"]}
            self.assertIn("topology-stale-cache-authz", by_rule, res)
            self.assertIn("topology-normalization-drift", by_rule, res)
            self.assertIn("topology-second-order-worker", by_rule, res)
            self.assertIn("chainDerivation", by_rule["topology-stale-cache-authz"])
            self.assertIn("chainDerivation", by_rule["topology-second-order-worker"])

            solved = solve_and_promote_dag(store, kernel, repetitions=2, require_sandbox=False)
            confirmed_rules = {c.get("ruleId") for c in solved["confirmedChains"]}
            self.assertIn("topology-stale-cache-authz", confirmed_rules, solved)
            self.assertIn("topology-second-order-worker", confirmed_rules, solved)

    # Fix 7: C/C++ library repos containing go.mod / Cargo.toml must NOT be misclassified as Go or Rust
    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_fix7_c_library_with_gomod_or_cargotoml_not_misclassified(self) -> None:
        from krineon.discovery.budgeted_hunt import run_budgeted_hunt
        from krineon.discovery.go_fuzz import is_go_target
        from krineon.discovery.rust_fuzz import is_rust_target

        clib = self.root / "c-lib-with-gomod"
        clib.mkdir()
        (clib / "go.mod").write_text("module example.com/cbindings\n\ngo 1.22\n", encoding="utf-8")
        (clib / "binding.go").write_text("package cbindings\nfunc Helper(b []byte) int { return len(b) }\n", encoding="utf-8")
        (clib / "Cargo.toml").write_text('[package]\nname = "cbindings"\nversion = "0.1.0"\n', encoding="utf-8")
        (clib / "Makefile").write_text("all:\n\t$(CC) -O1 -c parser.c\n", encoding="utf-8")
        (clib / "parser.h").write_text("#pragma once\n#include <stddef.h>\nint parse_buf(const unsigned char *buf, size_t len);\n", encoding="utf-8")
        (clib / "parser.c").write_text(
            '#include "parser.h"\n#include <stdlib.h>\n'
            "int parse_buf(const unsigned char *buf, size_t len) {\n"
            "    if (len >= 4 && buf[0] == 'C' && buf[1] == 'B' && buf[2] == 'U' && buf[3] == 'G') {\n"
            "        char *p = (char *)malloc(2); free(p); return p[0];\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        # Various C/C++ build commands must NEVER be classified as Go or Rust despite go.mod & Cargo.toml
        for idx, bcmd in enumerate(
            [
                ("clang", "-O1", "-fsanitize=address", "{src}/parser.c", "-o", "{out}/target"),
                ("cmake", "-B", "build", "{src}"),
                ("make", "-C", "{src}"),
                ("sh", "-c", "./configure && make"),
            ]
        ):
            sp = TargetSpec(
                spec_id=f"c-poly-{idx}",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(clib),
                revision="7" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=bcmd,
                benign_baseline=b"ok",
            )
            self.assertFalse(is_go_target(sp), f"misclassified C build as Go: {bcmd}")
            self.assertFalse(is_rust_target(sp), f"misclassified C build as Rust: {bcmd}")

        # Genuine Rust build alongside go.mod -> Rust (not Go)
        rust_sp = TargetSpec(
            spec_id="rust-poly",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(clib),
            revision="7" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("cargo", "build", "--release"),
            benign_baseline=b"ok",
        )
        self.assertFalse(is_go_target(rust_sp))
        self.assertTrue(is_rust_target(rust_sp))

        # Genuine Go build -> Go (not Rust), when `go` is installed
        if shutil.which("go"):
            go_sp = TargetSpec(
                spec_id="go-poly",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(clib),
                revision="7" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("go", "build", "-o", "{out}/target", "."),
                benign_baseline=b"ok",
            )
            self.assertTrue(is_go_target(go_sp))
            self.assertFalse(is_rust_target(go_sp))

        # Generated krineon harness on C library with go.mod + Cargo.toml must run libFuzzer (NOT GoHunt/RustHunt) and confirm ASan!
        kernel = ProofKernel(self.root / "k-fix7")
        gen = generate_library_targets(kernel, clib, revision="7" * 40, header="parser.h")
        sid = next(t["specId"] for t in gen["registered"] if t["function"] == "parse_buf")
        harness_spec = kernel.registry.get(sid)
        self.assertFalse(is_go_target(harness_spec))
        self.assertFalse(is_rust_target(harness_spec))
        with CampaignStore(self.root / "camp-fix7") as store:
            hunt = run_budgeted_hunt(
                store,
                kernel,
                [sid],
                oracle_id=OracleId.ASAN_FAULT,
                budget_minutes=0.15,
                max_rounds=1,
                require_sandbox=False,
                engine="libfuzzer",
                auto_solve=False,
            )
        self.assertEqual(hunt["rounds"][0]["driverMode"], "libfuzzer", hunt)
        self.assertTrue(hunt["confirmedVerdicts"], hunt)

    # Fix 8: `krineon compose` with prepass-cpg.json / .krineon-cpg.json must not crash on missing json import
    def test_fix8_compose_cli_with_prepass_cpg_json(self) -> None:
        import contextlib
        import io
        from krineon.cli import main as cli_main
        from krineon.discovery.prepass import run_prepass

        app_src = self.root / "compose-app"
        app_src.mkdir()
        (app_src / "app.py").write_text(
            "import subprocess\n"
            "@app.post('/run')\n"
            "def run_job(req):\n"
            "    return subprocess.run(['curl', req.args['url']], check=False)\n",
            encoding="utf-8",
        )
        (app_src / ".krineon-cpg.json").write_text(
            json.dumps({"edges": [["run_job", "curl"]], "dataflowSlices": []}),
            encoding="utf-8",
        )
        camp_dir = self.root / "camp-fix8"
        with CampaignStore(camp_dir) as store:
            run_prepass(store, app_src)
            self.assertTrue((store.root / "cpg" / "prepass-cpg.json").is_file())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["--compact", "--campaign", str(camp_dir), "compose", "--source", str(app_src)])
        self.assertEqual(rc, 0, buf.getvalue())
        out = json.loads(buf.getvalue())
        self.assertEqual(out.get("stage"), "compose", out)
        self.assertGreaterEqual(out.get("counts", {}).get("ingresses", 0), 1, out)


if __name__ == "__main__":
    unittest.main()
