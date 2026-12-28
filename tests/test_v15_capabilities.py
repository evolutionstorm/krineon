"""Comprehensive tests for Krineon v1.5 fixes and deep-discovery upgrades."""

from __future__ import annotations

import base64
import gzip
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.budgeted_hunt import run_budgeted_hunt, solve_guard_seeds
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.harness_gen import (
    generate_library_targets,
    read_api,
    write_cpp_class_harness,
    write_graph_harness,
)
from krineon.discovery.odd_inputs import odd_variants
from krineon.discovery.variants import run_variants
from krineon.discovery.websocket import probe_protocol_differentials
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore


class V15CapabilitiesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v15-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _register_py_server(self, kernel: ProofKernel, spec_id: str, code: str, ingress_kind: str, *argv: str) -> str:
        src = self.root / f"srv-{spec_id}"
        src.mkdir(parents=True, exist_ok=True)
        (src / "server.py").write_text(code, encoding="utf-8")
        kernel.registry.register(
            TargetSpec(
                spec_id=spec_id,
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="5" * 40,
                ingress=IngressSpec(kind=ingress_kind, argv=(*argv, "{port}")),
                build_command=("install", "-m", "755", "{src}/server.py", "{out}/target"),
                benign_baseline=b'{"steps":[{"path":"/"}]}',
            )
        )
        return spec_id

    # 1. Persistent libFuzzer OOM fault injection catches ASan rollback UAF & resets kr_alloc_seq per run
    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_fault_inject_persistent_hunt_catches_asan_rollback_uaf(self) -> None:
        src = self.root / "rb-src"
        src.mkdir()
        (src / "tx.h").write_text(
            "#ifndef TX_H\n#define TX_H\n#include <stddef.h>\n"
            "typedef struct Tx Tx;\nTx *tx_new(void);\n"
            "int tx_stage(Tx *t, const char *p, size_t n);\n"
            "int tx_len(const Tx *t);\nvoid tx_free(Tx *t);\n#endif\n",
            encoding="utf-8",
        )
        (src / "tx.c").write_text(
            '#include "tx.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "struct Tx { char *a; char *b; size_t len; };\n"
            "Tx *tx_new(void) { return calloc(1, sizeof(Tx)); }\n"
            "int tx_stage(Tx *t, const char *p, size_t n) {\n"
            "  if (!t || !p || n == 0 || n > 64) return -1;\n"
            "  char *p1 = malloc(n + 1); if (!p1) return -1;\n"
            "  memcpy(p1, p, n); p1[n] = 0;\n"
            "  char *p2 = malloc(n + 1);\n"
            "  if (!p2) { free(p1); return (unsigned char)p1[0]; /* rollback UAF! */ }\n"
            "  memcpy(p2, p, n); p2[n] = 0;\n"
            "  free(t->a); free(t->b); t->a = p1; t->b = p2; t->len = n; return 0;\n"
            "}\n"
            "int tx_len(const Tx *t) { return t ? (int)t->len : 0; }\n"
            "void tx_free(Tx *t) { if (!t) return; free(t->a); free(t->b); free(t); }\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "rb-kernel")
        gen = generate_library_targets(kernel, src, revision="1" * 40, header="tx.h", fault_inject=True)
        fault_specs = [t["specId"] for t in gen["registered"] if t["function"].endswith("-fault")]
        self.assertTrue(fault_specs, gen)
        with CampaignStore(self.root / "rb-camp") as store:
            hunt = run_budgeted_hunt(
                store,
                kernel,
                fault_specs,
                oracle_id=OracleId.ASAN_FAULT,
                budget_minutes=0.1,
                max_rounds=1,
                require_sandbox=False,
            )
        self.assertGreaterEqual(len(hunt["confirmedVerdicts"]), 1, hunt)

    # 2. 3-tier Child-destroy op, fuzzer-driven callbacks across tiers, and C++ static factory + inheritance + views
    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_3tier_child_destroy_callbacks_and_cpp_factory_inheritance_views(self) -> None:
        src = self.root / "tier3"
        src.mkdir()
        (src / "api.h").write_text(
            "#ifndef API_H\n#define API_H\n#include <stddef.h>\n"
            "typedef struct Ctx Ctx;\ntypedef struct Sess Sess;\ntypedef struct Slice Slice;\n"
            "Ctx *ctx_new(void);\nvoid ctx_free(Ctx *c);\n"
            "int ctx_feed(Ctx *c, const char *p, size_t n);\n"
            "int ctx_walk(Ctx *c, void (*cb)(int));\n"
            "Sess *ctx_open(Ctx *c);\nvoid sess_free(Sess *s);\n"
            "int sess_mutate(Sess *s, int x);\n"
            "int sess_walk(Sess *s, void (*cb)(int));\n"
            "Slice *sess_slice(Sess *s);\nvoid slice_free(Slice *sl);\n"
            "int slice_read(const Slice *sl);\n#endif\n",
            encoding="utf-8",
        )
        api = read_api(src / "api.h", [])
        facts = [(fn, is_out) for fn, child, is_out in api.child_factories("Ctx *") if child == "Sess *"]
        gh = write_graph_harness(api, "Ctx *", "Sess *", facts, "api.h")
        # Explicit Tier-2 destroy case exists independently of case 1 (parent destroy)
        self.assertIn("case 2: if (clive[cs])", gh.source)
        # Fuzzer-driven callback switch + Tier-2 callback support!
        self.assertIn("kr_cb_curp", gh.source)
        self.assertIn("kr_cb_c_0", gh.source)
        self.assertIn("kr_cb_c_handle", gh.source)

        if shutil.which("clang++"):
            cpp_dir = self.root / "cpp-adv"
            cpp_dir.mkdir()
            (cpp_dir / "engine.hpp").write_text(
                "#pragma once\n#include <memory>\n#include <string>\n#include <string_view>\n"
                "namespace core {\n"
                "class Base {\n"
                "public:\n"
                "  void reset_buf(const std::string &s) { buf_ = s; }\n"
                "protected:\n"
                "  std::string buf_;\n"
                "};\n"
                "class Engine : public Base {\n"
                "  Engine() { buf_ = \"init\"; }\n"
                "public:\n"
                "  static std::unique_ptr<Engine> Create() { return std::unique_ptr<Engine>(new Engine()); }\n"
                "  std::string_view view() const { return std::string_view(buf_); }\n"
                "};\n"
                "}\n",
                encoding="utf-8",
            )
            cpp_api = read_api(cpp_dir / "engine.hpp", [])
            self.assertIn("core::Engine", cpp_api.cpp_classes)
            eng_cls = cpp_api.cpp_classes["core::Engine"]
            self.assertTrue(eng_cls.static_factories)
            self.assertTrue(any(m.name == "reset_buf" for m in eng_cls.methods))  # inherited from Base!
            ch = write_cpp_class_harness(cpp_api, eng_cls, "engine.hpp")
            self.assertIn("core::Engine::Create()", ch.source)
            self.assertIn("reset_buf", ch.source)
            self.assertIn("kr_sv =", ch.source)
            # Also confirm it compiles & passes baseline preflight
            k_cpp = ProofKernel(self.root / "cpp-adv-k")
            reg = generate_library_targets(k_cpp, cpp_dir, revision="2" * 40, header="engine.hpp")
            self.assertTrue(any("core-Engine" in t["function"] for t in reg["registered"]), reg)

    # 3. Per-function guard solver scoping & multi-byte endian integer casts
    def test_guard_solver_per_function_scoping_and_multibyte_casts(self) -> None:
        src = self.root / "guards"
        src.mkdir()
        (src / "multi.c").write_text(
            "#include <stdint.h>\n#include <stddef.h>\n"
            "int parse_v1(const uint8_t *buf, size_t len) {\n"
            "  if (len < 8) return -1;\n"
            "  if (buf[0] != 'A' || buf[1] != '1') return -1;\n"
            "  if (ntohl(*(const uint32_t *)(buf + 2)) != 0xCAFEBABE) return -1;\n"
            "  return 0;\n"
            "}\n"
            "int parse_v2(const uint8_t *buf, size_t len) {\n"
            "  if (len < 6) return -1;\n"
            "  if (buf[0] != 'B' || buf[1] != '2') return -1;\n"
            "  if (((buf[2] << 8) | buf[3]) != 0x1337) return -1;\n"
            "  return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        seeds = solve_guard_seeds(src)
        has_v1 = any(len(s) >= 8 and s[0:2] == b"A1" and s[2:6] == b"\xca\xfe\xba\xbe" for s in seeds)
        has_v2 = any(len(s) >= 6 and s[0:2] == b"B2" and s[2:4] == b"\x13\x37" for s in seeds)
        self.assertTrue(has_v1, f"missing parse_v1 seed in {seeds!r}")
        self.assertTrue(has_v2, f"missing parse_v2 seed in {seeds!r}")

    # 4. Tight _callee_ties_parent, upward return-value taint, Python/ctor DTOs, cross-file mounts, CPG file & ORM injection
    def test_interproc_v15_fixes_and_orm_injection(self) -> None:
        # 4a. Incidental read + presence check MUST NOT silence real IDOR!
        src_inc = self.root / "incidental"
        src_inc.mkdir()
        (src_inc / "svc.ts").write_text(
            "function handleDelete(req, res) {\n"
            "  requireWorkspaceAccess(req.params.workspaceId);\n"
            "  doDelete(req.params.docId, req.params.workspaceId);\n"
            "}\n"
            "function doDelete(docId, workspaceId) {\n"
            "  if (docId !== '' && workspaceId !== '') {\n"
            "    logger.getContext(docId, workspaceId);\n"
            "    return db.deleteRecord(docId);\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "inc-camp") as store:
            res_inc = run_variants(store, src_inc)
        self.assertTrue(any(l["function"] == "handleDelete" for l in res_inc["otherObject"]["leads"]), res_inc["otherObject"])

        # 4b. Cross-file router mount + upward return-value taint (buggy vs fixed) + prefix isolation for /public
        for mode, loader_body, call_expr, expect_hit in (
            ("buggy", "const row = db.findRecord(docId); return row;", "const doc = loadDoc(req.params.docId);", True),
            (
                "fixed",
                "const row = db.findRecord(docId); if (row.workspaceId !== workspaceId) return null; return row;",
                "const doc = loadDoc(req.params.docId, req.params.workspaceId);",
                False,
            ),
        ):
            src_m = self.root / f"mount-{mode}"
            src_m.mkdir()
            (src_m / "app.ts").write_text(
                "import docsRouter from './docs_router';\n"
                "app.use('/ws/:workspaceId', requireWorkspaceAccess, docsRouter);\n",
                encoding="utf-8",
            )
            (src_m / "docs_router.ts").write_text(
                f"function loadDoc(docId: string, workspaceId?: string) {{ {loader_body} }}\n"
                "export function removeHandler(req: any, res: any) {\n"
                f"  {call_expr}\n"
                "  return db.deleteRecord(doc);\n"
                "}\n",
                encoding="utf-8",
            )
            with CampaignStore(self.root / f"mount-camp-{mode}") as store:
                res_m = run_variants(store, src_m)
            hits = [l for l in res_m["otherObject"]["leads"] if l["function"] == "removeHandler"]
            self.assertEqual(bool(hits), expect_hit, f"{mode}: {res_m['otherObject']}")

        # 4c. Python dict DTO + .krineon-cpg.json auto-ingestion + ORM filter-object injection
        src_py = self.root / "py-dto-orm"
        src_py.mkdir()
        (src_py / ".krineon-cpg.json").write_text(
            json.dumps({"edges": [{"caller": "api_remove", "callee": "worker_purge"}]}),
            encoding="utf-8",
        )
        (src_py / "views.py").write_text(
            "def api_remove(request):\n"
            "    require_workspace_access(request.args['workspace_id'])\n"
            "    cmd = {'doc_id': request.args['doc_id']}\n"
            "    queue.emit(cmd)\n"
            "\n"
            "def worker_purge(cmd):\n"
            "    return repo.delete_record(cmd.doc_id)\n"
            "\n"
            "def search_items(request):\n"
            "    return Item.objects.filter(**request.json)\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "py-camp") as store:
            res_py = run_variants(store, src_py)
        self.assertTrue(any(l["function"] == "api_remove" for l in res_py["otherObject"]["leads"]), res_py["otherObject"])
        sem_rules = {l["ruleId"] for l in res_py.get("semanticChecks", {}).get("leads", [])}
        self.assertIn("orm-filter-object-injection", sem_rules)

    # 5. synthesize_flows Bearer auth, OpenAPI requestBody schema, and parameterized second-order consumers
    def test_synthesize_flows_bearer_openapi_and_param_consumers(self) -> None:
        api_dir = self.root / "oa-bearer"
        api_dir.mkdir()
        (api_dir / "openapi.json").write_text(
            json.dumps({
                "openapi": "3.0.0",
                "components": {
                    "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
                    "schemas": {
                        "TicketIn": {
                            "type": "object",
                            "properties": {"subject": {"type": "string"}, "priority": {"type": "integer"}},
                        }
                    },
                },
                "paths": {
                    "/login": {"post": {"summary": "login"}},
                    "/tickets": {
                        "post": {
                            "requestBody": {
                                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/TicketIn"}}}
                            }
                        }
                    },
                    "/tickets/{ticketId}": {"get": {}, "delete": {}},
                    "/tickets/{ticketId}/export": {"get": {}},
                },
            }),
            encoding="utf-8",
        )
        flows = synthesize_flows(api_dir)
        tf = next((f for f in flows if "/tickets" in f["name"]), None)
        self.assertIsNotNone(tf, flows)
        create_step = tf["steps"][1]
        self.assertEqual(create_step["headers"], {"Authorization": "Bearer {token}"})
        self.assertEqual(create_step["json"], {"subject": "{phase}", "priority": 10})
        self.assertTrue(any(c["path"] == "/tickets/{ticketId}/export" for c in tf.get("consumers", [])), tf)

        # Verify synthesized Bearer flow executes cleanly end-to-end against a Bearer-only HTTP server!
        bearer_srv = r"""#!/usr/bin/env python3
import json, secrets, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
tokens, tickets, seq = {}, {}, [10]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def authed(self):
        auth = self.headers.get("Authorization") or ""
        return tokens.get(auth[7:]) if auth.startswith("Bearer ") else None
    def do_GET(self):
        if self.path == "/": return self.out(200, {"ok": True})
        if self.path.endswith("/export"):
            tid = self.path.split("/")[2]
            return self.out(200, {"export": tickets.get(tid, {})})
        if not self.authed(): return self.out(401, {"error": "bearer required"})
        if self.path.startswith("/tickets/"):
            tid = self.path.split("/")[2]
            return self.out(200, tickets[tid]) if tid in tickets else self.out(404, {})
        self.out(404, {})
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/login":
            tok = secrets.token_hex(8)
            tokens[tok] = data.get("user") or "u"
            return self.out(200, {"token": tok})
        if not self.authed(): return self.out(401, {"error": "bearer required"})
        if self.path == "/tickets":
            if "subject" not in data or not isinstance(data.get("priority"), int):
                return self.out(400, {"error": "schema mismatch"})
            seq[0] += 1; tid = str(seq[0])
            tickets[tid] = {"ticketId": tid, "subject": data["subject"], "priority": data["priority"]}
            return self.out(200, {"ticketId": tid})
        self.out(404, {})
    def do_DELETE(self):
        if not self.authed(): return self.out(401, {"error": "bearer required"})
        if self.path.startswith("/tickets/"):
            tid = self.path.split("/")[2]
            if tid in tickets:
                return self.out(200, {"deleted": tid})
        self.out(404, {})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "bearer-k")
        sid = self._register_py_server(kernel, "v15-bearer-srv", bearer_srv, "http-server")
        with CampaignStore(self.root / "bearer-camp") as store:
            res = explore_flow(store, kernel, sid, tf, max_variants=16)
        rules = {f["ruleId"] for f in res["findings"]}
        self.assertIn("foreign-object-read", rules, res["findings"])
        self.assertIn("second-order-leak", rules, res["findings"])

    # 6. Async delayed second-order consumer + cross-step balance conservation invariant
    def test_async_second_order_backoff_and_conservation_invariant(self) -> None:
        srv_code = r"""#!/usr/bin/env python3
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
exported, ledgers = [], {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/": return self.out(200, {"ok": True})
        if self.path == "/export": return self.out(200, {"rows": exported})
        if self.path.startswith("/bal/"):
            parts = self.path.strip("/").split("/")
            return self.out(200, {"balance": ledgers.get(parts[1], {}).get(parts[2], 0)})
        self.out(404, {})
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/init":
            p = data["phase"]
            ledgers[p] = {"a": 100, "b": 100}
            # Async worker publishes planted note 90ms after request returns!
            threading.Timer(0.09, lambda: exported.append(f"async-{p}")).start()
            return self.out(200, {"ok": True})
        if self.path == "/transfer":
            p = data["phase"]
            # Racy debit/credit loses an update and breaks total conservation (200 -> != 200)!
            bal_a = ledgers[p]["a"]
            bal_b = ledgers[p]["b"]
            time.sleep(0.03)
            ledgers[p]["a"] = bal_a - 25
            ledgers[p]["b"] = bal_b + 50  # non-conserved under race when debit overwrites!
            return self.out(200, {"ok": True})
        self.out(404, {})
class S(ThreadingHTTPServer): request_queue_size = 64
S(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "inv-k")
        sid = self._register_py_server(kernel, "v15-async-inv", srv_code, "http-server")
        flow = {
            "steps": [
                {"name": "init", "method": "POST", "path": "/init", "json": {"phase": "{phase}"}},
                {"name": "check a", "method": "GET", "path": "/bal/{phase}/a"},
            ],
            "consumers": [{"name": "async export", "method": "GET", "path": "/export"}],
            "invariants": [
                {
                    "name": "ledger-total",
                    "mode": "conserved",
                    "concurrent": [
                        {"method": "POST", "path": "/transfer", "json": {"phase": "{phase}"}},
                        {"method": "POST", "path": "/transfer", "json": {"phase": "{phase}"}},
                    ],
                    "reads": [
                        {"method": "GET", "path": "/bal/{phase}/a"},
                        {"method": "GET", "path": "/bal/{phase}/b"},
                    ],
                }
            ],
        }
        with CampaignStore(self.root / "inv-camp") as store:
            res = explore_flow(store, kernel, sid, flow, max_variants=12)
        rules = {f["ruleId"] for f in res["findings"]}
        self.assertIn("second-order-leak", rules, res["findings"])
        self.assertIn("invariant-violated", rules, res["findings"])

    # 7. Unpadded Base64url binary payloads & CBOR >23-key maps + arrays in odd_inputs
    def test_odd_inputs_unpadded_b64url_binary_and_cbor_extensions(self) -> None:
        # Unpadded base64url gzip(JSON) whose length mod 4 != 0 and does NOT start with "eyJ"!
        gz = gzip.compress(b'{"role":"user"}', mtime=0)
        tok = base64.urlsafe_b64encode(gz).decode("ascii").rstrip("=")
        self.assertFalse(tok.startswith("eyJ"))
        envelope = f"blob={tok}".encode("ascii")
        vars_b64 = [v.decode("ascii", "replace") for v in odd_variants(envelope)]
        peeled = False
        for cand in vars_b64:
            if cand.startswith("blob=") and cand != envelope.decode():
                seg = cand[5:]
                try:
                    raw = base64.urlsafe_b64decode((seg + "=" * ((4 - len(seg) % 4) % 4)).encode("ascii"))
                    if raw.startswith(b"\x1f\x8b") and raw != gz + b"\x00":
                        inner = gzip.decompress(raw).decode("utf-8")
                        if inner.count('"role"') >= 2 or "krineon" in inner:
                            peeled = True
                            break
                except Exception:
                    continue
        self.assertTrue(peeled, "unpadded Base64url gzip payload was not peeled")

        # CBOR 24-entry map (0xB8 0x18 ...)
        cbor_big_map = bytes([0xB8, 24]) + b"".join(bytes([0x62, 0x61 + (i % 26), 0x30 + (i // 26), 0x01]) for i in range(24))
        big_vars = list(odd_variants(cbor_big_map))
        self.assertTrue(any(v.startswith(bytes([0xB8, 25])) and b"krineon" in v for v in big_vars), big_vars)
        self.assertTrue(any(v.startswith(b"\xbf") and v.endswith(b"\xff") for v in big_vars), big_vars)

        # CBOR array [1, 2]
        cbor_arr = b"\x82\x01\x02"
        arr_vars = list(odd_variants(cbor_arr))
        self.assertIn(b"\x83\x01\x02\x01", arr_vars)
        self.assertIn(b"\x9f\x01\x02\xff", arr_vars)

    # 8. Active WebSocket & HTTP/2 protocol frame-smuggling differentials
    def test_ws_and_h2_protocol_differentials(self) -> None:
        h2_srv = r"""#!/usr/bin/env python3
import socket, struct, sys, threading
STRICT = sys.argv[1] == "strict"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[2])))
srv.listen(16)
def h2_frame(ft, payload, flags=0, sid=0):
    ln = len(payload)
    return bytes([(ln >> 16) & 255, (ln >> 8) & 255, ln & 255, ft, flags]) + struct.pack(">I", sid) + payload
def handle(c):
    try:
        c.settimeout(1.0)
        data = b""
        while len(data) < 24:
            ch = c.recv(4096)
            if not ch: return
            data += ch
        if not data.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
            return
        rest = bytearray(data[24:])
        while len(rest) < 18:
            try:
                ch = c.recv(4096)
                if not ch: break
                rest.extend(ch)
            except socket.timeout:
                break
        # Parse incoming frames after SETTINGS
        off, bad_stream0, unclosed = 0, False, False
        saw_hdr = False
        while off + 9 <= len(rest):
            ln = (rest[off] << 16) | (rest[off+1] << 8) | rest[off+2]
            ft, fl = rest[off+3], rest[off+4]
            sid = struct.unpack(">I", rest[off+5:off+9])[0] & 0x7FFFFFFF
            off += 9 + ln
            if ft == 0x1:
                saw_hdr = True
                if sid == 0: bad_stream0 = True
                unclosed = not bool(fl & 0x4)
            elif ft == 0x9:
                unclosed = not bool(fl & 0x4)
        c.sendall(h2_frame(0x4, b""))
        if STRICT and (bad_stream0 or unclosed or not saw_hdr):
            c.sendall(h2_frame(0x7, struct.pack(">II", 0, 1)))  # GOAWAY PROTOCOL_ERROR
        else:
            c.sendall(h2_frame(0x1, b"\x88", flags=0x5, sid=1))  # 200 OK HEADERS
    finally:
        c.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"""
        kernel = ProofKernel(self.root / "h2-k")
        s_strict = self._register_py_server(kernel, "v15-h2-strict", h2_srv, "tcp-server", "strict")
        s_lenient = self._register_py_server(kernel, "v15-h2-lenient", h2_srv, "tcp-server", "lenient")
        with CampaignStore(self.root / "h2-camp") as store:
            diff_bug = probe_protocol_differentials(store, kernel, [s_strict, s_lenient], protocol="h2")
            diff_ok = probe_protocol_differentials(store, kernel, [s_strict, s_strict], protocol="h2")
        self.assertGreaterEqual(len(diff_bug["disagreements"]), 1, diff_bug)
        self.assertEqual(diff_bug["disagreements"][0]["ruleId"], "h2-frame-differential")
        self.assertEqual(diff_ok["disagreements"], [])


if __name__ == "__main__":
    unittest.main()
