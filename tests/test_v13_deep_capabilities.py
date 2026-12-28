"""Comprehensive v1.3 unit tests for deep discovery, nested codecs, new kernel oracles, and chain modes."""

from __future__ import annotations

import base64
import gzip
import json
import shutil
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.benchmarks.logic_cases import (
    run_deep_hierarchy_case,
    run_nested_encoding_case,
    run_parent_child_uaf_case,
)
from krineon.discovery import (
    explore_flow,
    generate_library_targets,
    run_differential,
    run_opt_differential,
    run_variants,
)
from krineon.discovery.afl import _COMMON_FLAGS
from krineon.discovery.budgeted_hunt import extract_barrier_seeds
from krineon.discovery.costly import CostlyInputs, _NO_MEMORY, _scale_ordinary
from krineon.discovery.go_fuzz import prepare_go_targets
from krineon.discovery.harness_gen import read_api, write_graph_harness
from krineon.discovery.odd_inputs import odd_variants
from krineon.discovery.rust_fuzz import _deep_objects
from krineon.discovery.source_graph import CallGraph, source_functions
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore


class V13BaseCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.kernel = ProofKernel(self.root / "kernel")
        self.store = CampaignStore(self.root / "campaign")
        self.store.__enter__()
        self.addCleanup(self.store.__exit__, None, None, None)

    def register_script(
        self,
        spec_id: str,
        code: str,
        ingress: IngressSpec,
        *,
        baseline: bytes = b"ok\n",
    ) -> str:
        src = self.root / f"src-{spec_id}"
        src.mkdir(parents=True, exist_ok=True)
        (src / "app.py").write_text(code, encoding="utf-8")
        self.kernel.registry.register(
            TargetSpec(
                spec_id=spec_id,
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="a" * 40,
                ingress=ingress,
                build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
                benign_baseline=baseline,
            )
        )
        return spec_id


class FlowDeepTests(V13BaseCase):
    def test_cross_visitor_write_idor_and_header_carried_id(self) -> None:
        server_code = r"""#!/usr/bin/env python3
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = sys.argv[1]
docs, users = {}, {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, code, data, cookie=None):
        raw = json.dumps(data).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(raw)
    def who(self):
        c = self.headers.get("Cookie") or ""
        return c.split("u=", 1)[1].split(";", 1)[0] if "u=" in c else ""
    def do_GET(self):
        if self.path == "/": return self.send_json(200, {"ok": True})
        if self.path == "/doc":
            tid = self.headers.get("X-Tenant-Id") or ""
            item = docs.get(tid)
            if not item: return self.send_json(404, {"err": "missing"})
            if MODE == "fixed" and item["owner"] != self.who(): return self.send_json(403, {"err": "denied"})
            return self.send_json(200, item)
        self.send_json(404, {"err": "nope"})
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/login":
            u = body["user"]; users[u] = True
            return self.send_json(200, {"user": u}, cookie=f"u={u}; Path=/")
        if not self.who(): return self.send_json(401, {"err": "auth"})
        if self.path == "/create":
            tid = f"ten-{body['tag']}"
            docs[tid] = {"owner": self.who(), "val": body["tag"]}
            return self.send_json(200, {"tid": tid})
        if self.path == "/wipe":
            tid = self.headers.get("X-Tenant-Id") or ""
            item = docs.get(tid)
            if not item: return self.send_json(404, {"err": "missing"})
            if MODE == "fixed" and item["owner"] != self.who(): return self.send_json(403, {"err": "denied"})
            docs[tid]["val"] = "wiped"
            return self.send_json(200, {"wiped": True})
        self.send_json(404, {"err": "nope"})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
        flow = {
            "steps": [
                {"name": "login", "method": "POST", "path": "/login", "json": {"user": "{phase}"}},
                {"name": "create", "method": "POST", "path": "/create", "json": {"tag": "{phase}"}, "capture": {"tid": r'"tid": "(ten-[^"]+)"'}},
                {"name": "read", "method": "GET", "path": "/doc", "headers": {"X-Tenant-Id": "{tid}"}},
                {"name": "wipe", "method": "POST", "path": "/wipe", "headers": {"X-Tenant-Id": "{tid}"}, "json": {}},
            ]
        }
        buggy = self.register_script("hdr-buggy", server_code, IngressSpec(kind="http-server", argv=("buggy", "{port}")), baseline=b"")
        fixed = self.register_script("hdr-fixed", server_code, IngressSpec(kind="http-server", argv=("fixed", "{port}")), baseline=b"")
        res_b = explore_flow(self.store, self.kernel, buggy, flow, max_variants=24)
        rules_b = {f["ruleId"] for f in res_b["findings"]}
        self.assertIn("foreign-object-read", rules_b, res_b)
        self.assertIn("foreign-object-write", rules_b, res_b)
        write_hit = next(f for f in res_b["findings"] if f["ruleId"] == "foreign-object-write")
        self.assertEqual(write_hit.get("oracleId"), "web-state-leak")
        self.assertIn("leakCheck", write_hit.get("witness") or {})

        res_f = explore_flow(self.store, self.kernel, fixed, flow, max_variants=24)
        rules_f = {f["ruleId"] for f in res_f["findings"]}
        self.assertNotIn("foreign-object-read", rules_f, res_f)
        self.assertNotIn("foreign-object-write", rules_f, res_f)

    def test_silent_concurrent_cross_visitor_state_corruption(self) -> None:
        server_code = r"""#!/usr/bin/env python3
import json, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = sys.argv[1]
state = {"cur_role": "guest", "users": {}}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, data, cookie=None):
        raw = json.dumps(data).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(raw)
    def who(self):
        c = self.headers.get("Cookie") or ""
        return c.split("u=", 1)[1].split(";", 1)[0] if "u=" in c else ""
    def do_GET(self):
        if self.path == "/": return self.out(200, {"ok": True})
        u = self.who()
        if not u: return self.out(401, {"err": "auth"})
        return self.out(200, {"balance": state["users"].get(u, 0)})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/login":
            u = body["user"]
            state["users"][u] = 100
            return self.out(200, {"ok": True}, cookie=f"u={u}; Path=/")
        u = self.who()
        if not u: return self.out(401, {"err": "auth"})
        if self.path == "/apply":
            if MODE == "buggy":
                # Shared global accumulator silently corrupted by concurrent visitors (no token echoed!)
                state["active"] = u
                time.sleep(0.03)
                target = state["active"]
                state["users"][target] = state["users"].get(target, 0) + 50
            else:
                state["users"][u] = state["users"].get(u, 0) + 50
            return self.out(200, {"done": True})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
        flow = {
            "steps": [
                {"name": "login", "method": "POST", "path": "/login", "json": {"user": "{phase}"}},
                {"name": "apply", "method": "POST", "path": "/apply", "json": {}},
                {"name": "balance", "method": "GET", "path": "/balance"},
            ]
        }
        buggy = self.register_script("corrupt-b", server_code, IngressSpec(kind="http-server", argv=("buggy", "{port}")), baseline=b"")
        res = explore_flow(self.store, self.kernel, buggy, flow, max_variants=20)
        self.assertIn("concurrent-visitor-corruption", {f["ruleId"] for f in res["findings"]}, res)


class InterproceduralAndGraphTests(V13BaseCase):
    def test_cfg_dominance_and_tightened_parent_of(self) -> None:
        src = self.root / "cfg_src"
        src.mkdir()
        # Unrelated comparison (`if (cfg.workspace != null)`) must NOT silence real parent/child IDOR
        (src / "api.js").write_text(
            "export function deleteDoc(req) {\n"
            "  requireWorkspaceAccess(req.params.workspaceId);\n"
            "  if (cfg.workspace != null) { log(1); }\n"
            "  return db.deleteRecord(req.params.docId);\n"
            "}\n"
            "export function safeDeleteDoc(req) {\n"
            "  requireWorkspaceAccess(req.params.workspaceId);\n"
            "  const doc = db.findRecord(req.params.docId);\n"
            "  if (doc.workspaceId !== req.params.workspaceId) return 403;\n"
            "  return db.deleteRecord(doc);\n"
            "}\n",
            encoding="utf-8",
        )
        res = run_variants(self.store, src)
        fns = [lead["function"] for lead in res["otherObject"]["leads"]]
        self.assertIn("deleteDoc", fns, res)
        self.assertNotIn("safeDeleteDoc", fns, res)

    def test_interface_and_callback_edges_in_call_graph(self) -> None:
        files = [
            ("iface.ts", "export interface Store { purge(id: string): void; }\n"),
            ("impl.ts", "export class SqlStore implements Store { purge(id: string) { db.delete(id); } }\n"),
            ("svc.ts", "export function run(store: Store, id: string) { store.purge(id); }\n"
                       "export function wrapped(id: string) { withTx(run); }\n"),
        ]
        parsed = [(rel, text, source_functions(rel, text)) for rel, text in files]
        cg = CallGraph(parsed)
        run_fn = next(fn for fn in cg.functions if fn.name == "run")
        purge_fn = next(fn for fn in cg.functions if fn.name == "purge")
        wrapped_fn = next(fn for fn in cg.functions if fn.name == "wrapped")
        self.assertIn(purge_fn, cg.extra_callees[id(run_fn)])
        self.assertIn(run_fn, cg.extra_callees[id(wrapped_fn)])
        self.assertIn(id(wrapped_fn), cg.reaching(purge_fn))


class CostlyAndFuzzUnitTests(V13BaseCase):
    def test_costly_scales_json_xml_structurally_and_rejects_no_memory(self) -> None:
        scaled_json = _scale_ordinary(b'{"a":1}', 400)
        self.assertGreaterEqual(len(scaled_json), 350)
        parsed = json.loads(scaled_json.decode("utf-8"))
        self.assertIsInstance(parsed, dict)
        scaled_list = _scale_ordinary(b'[1]', 400)
        self.assertIsInstance(json.loads(scaled_list.decode("utf-8")), list)
        scaled_xml = _scale_ordinary(b"<root><x>1</x></root>", 400)
        self.assertTrue(scaled_xml.startswith(b"<root>") and scaled_xml.endswith(b"</root>"))
        ci = CostlyInputs(self.store, "s1")
        self.assertFalse(ci._is_quick(lambda _p, _s: f"out\n{_NO_MEMORY}\n", "t", b"ok", self.root))
        self.assertIn("-O2", _COMMON_FLAGS)
        self.assertNotIn("-O0", _COMMON_FLAGS)

    def test_extract_barrier_seeds_finds_magics_and_length_frames(self) -> None:
        src = self.root / "barrier_src"
        src.mkdir()
        (src / "parse.c").write_text(
            'if (memcmp(buf, "KRIN", 4) == 0 && magic == 0xdeadbeef) return 1;\n',
            encoding="utf-8",
        )
        seeds = extract_barrier_seeds(src)
        self.assertTrue(any(b"KRIN" in s for s in seeds), seeds)
        self.assertTrue(any(bytes.fromhex("deadbeef") in s or bytes.fromhex("efbeadde") in s for s in seeds), seeds)

    def test_go_struct_method_generation_and_rust_deep_objects(self) -> None:
        go_src = self.root / "gomod"
        go_src.mkdir()
        (go_src / "go.mod").write_text("module example.com/demo\ngo 1.22\n", encoding="utf-8")
        (go_src / "store.go").write_text(
            "package demo\n"
            "type Store struct { m map[string]string }\n"
            "func NewStore() *Store { return &Store{m: map[string]string{}} }\n"
            "func (s *Store) Put(k string, v []byte) error { s.m[k] = string(v); return nil }\n"
            "func (s *Store) Get(k string) string { return s.m[k] }\n",
            encoding="utf-8",
        )
        targets = prepare_go_targets(go_src)
        method_target = next((t for t in targets if t.function == "FuzzKrineonStoreMethods"), None)
        self.assertIsNotNone(method_target, targets)
        self.assertEqual(method_target.tests, "Store.methods")
        gen_text = (go_src / "krineon_generated_fuzz_test.go").read_text(encoding="utf-8")
        self.assertIn("KRINEON_CONCURRENT", gen_text)
        self.assertIn("NewStore()", gen_text)

        rust_code = """
        pub struct Bag { items: Vec<u8> }
        pub struct View { len: usize }
        impl Bag {
            pub fn new() -> Self { Self { items: Vec::new() } }
            pub fn push(&mut self, data: &[u8]) { self.items.extend_from_slice(data); }
            pub fn merge(&mut self, other: &Self) { self.items.extend_from_slice(&other.items); }
            pub fn view(&self) -> View { View { len: self.items.len() } }
            pub fn finish(self) -> usize { self.items.len() }
            /// # Panics
            /// panics on bad index
            pub fn at(&self, idx: usize) -> u8 { self.items[idx] }
        }
        impl View {
            pub fn count(&self) -> usize { self.len }
        }
        """
        deep = list(_deep_objects(rust_code, "demo"))
        names = [name for name, _prog, _path in deep]
        self.assertIn("Bag::deep_methods", names)
        self.assertIn("Bag::deep_methods_panics", names)
        clean_src = next(prog for name, prog, _path in deep if name == "Bag::deep_methods")
        panic_src = next(prog for name, prog, _path in deep if name == "Bag::deep_methods_panics")
        self.assertIn("split_at_mut", clean_src)  # &Self two-slot support
        self.assertIn(".take()", clean_src)       # consuming self support
        self.assertIn("child_0", clean_src)       # returned child handle support
        self.assertNotIn(".at(", clean_src)       # clean deep_methods avoids documented-panic starvation
        self.assertIn(".at(", panic_src)          # # Panics method included under catch_unwind
        self.assertIn("catch_unwind", panic_src)

    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_harness_gen_cpp_and_parent_child_graph(self) -> None:
        src = self.root / "cpp_hdr"
        src.mkdir()
        hdr = src / "api.hpp"
        hdr.write_text(
            "#pragma once\n"
            "#include <cstddef>\n"
            "extern \"C\" {\n"
            "typedef struct Arena Arena;\n"
            "typedef struct View View;\n"
            "Arena *arena_new(void);\n"
            "int arena_decode(Arena *a, const char *data, size_t len);\n"
            "View *arena_view(Arena *a);\n"
            "int view_read(const View *v);\n"
            "void view_free(View *v);\n"
            "void arena_free(Arena *a);\n"
            "int list_delete_first(Arena *a);\n"
            "}\n",
            encoding="utf-8",
        )
        api = read_api(hdr, [])
        facts = [(fn, is_out) for fn, child, is_out in api.child_factories("Arena *") if child == "View *"]
        self.assertTrue(facts)
        h = write_graph_harness(api, "Arena *", "View *", facts, "api.hpp")
        self.assertIn("arena_view", h.source)
        self.assertIn("view_read", h.source)
        del_fn = api.functions["list_delete_first"]
        self.assertTrue(api.ends_part(del_fn, "Arena *"))


class NestedCodecAndDifferentialTests(V13BaseCase):
    def test_odd_inputs_peels_jwt_base64_gzip_zlib_url_multipart(self) -> None:
        def _b64u(seg: bytes) -> bytes:
            try:
                return base64.urlsafe_b64decode(seg + b"=" * ((4 - len(seg) % 4) % 4))
            except Exception:
                return b""

        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
        pay = base64.urlsafe_b64encode(b'{"role":"user","id":1}').decode("ascii").rstrip("=")
        jwt_variants = list(odd_variants(f"{hdr}.{pay}.sig".encode("ascii")))
        self.assertTrue(any(b'"alg":"none"' in _b64u(v.split(b".")[0]) for v in jwt_variants if v.count(b".") == 2))
        self.assertTrue(any(b'"role":"krineon"' in _b64u(v.split(b".")[1]) for v in jwt_variants if v.count(b".") == 2))

        # Embedded base64 JSON
        b64_payload = base64.b64encode(b'{"role":"user"}').decode("ascii")
        b64_vars = list(odd_variants(f"token={b64_payload}".encode("ascii")))
        self.assertTrue(len(b64_vars) > 5)

        # Gzip & zlib compressed JSON
        gz = gzip.compress(b'{"role":"user"}', mtime=0)
        gz_vars = list(odd_variants(gz))
        self.assertIn(gz + b"\x00", gz_vars)
        self.assertTrue(any(b'"role":"krineon"' in gzip.decompress(v) for v in gz_vars if v != gz + b"\x00"))

        zl = zlib.compress(b'{"role":"user"}')
        zl_vars = list(odd_variants(zl))
        self.assertIn(zl + b"\x00", zl_vars)
        self.assertTrue(any(b'"role":"krineon"' in zlib.decompress(v) for v in zl_vars if v != zl + b"\x00"))

        # URL-encoded & Multipart
        url_vars = list(odd_variants(b"/api?p=%2fadmin"))
        self.assertIn(b"/api?p=%252fadmin", url_vars)
        mp = b'--BND\r\nContent-Disposition: form-data; name="role"; filename="a.txt"\r\n\r\nuser\r\n--BND--\r\n'
        mp_vars = list(odd_variants(mp))
        self.assertTrue(any(b"../../krineon" in v for v in mp_vars))
        self.assertTrue(any(v.count(b'name="role"') == 2 for v in mp_vars))

    def test_live_http_server_differential(self) -> None:
        gw_code = r"""#!/usr/bin/env python3
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = sys.argv[1]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            obj = json.loads(raw) if MODE == "gw" else json.loads(raw, object_pairs_hook=lambda p: dict(reversed(p)))
        except Exception:
            self.send_response(400); self.send_header("Content-Length", "3"); self.end_headers(); self.wfile.write(b"bad"); return
        body = json.dumps({"role": obj.get("role", "none")}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
        gw = self.register_script("http-gw", gw_code, IngressSpec(kind="http-server", argv=("gw", "{port}")), baseline=b'{"method":"POST","path":"/check","body":"{\\"role\\":\\"user\\"}"}')
        be = self.register_script("http-be", gw_code, IngressSpec(kind="http-server", argv=("be", "{port}")), baseline=b'{"method":"POST","path":"/check","body":"{\\"role\\":\\"user\\"}"}')
        report = run_differential(self.store, self.kernel, [gw, be], seconds=5.0, seeds=[b'{"role":"user"}'])
        self.assertTrue(report["disagreements"], report)
        self.assertTrue(any("role" in d["class"] for d in report["disagreements"]), report)

    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_opt_level_differential_catches_signed_overflow_ub(self) -> None:
        src = self.root / "ub_src"
        src.mkdir()
        (src / "ub.c").write_text(
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "int main(void) {\n"
            "    char buf[64] = {0};\n"
            "    if (!fgets(buf, sizeof buf, stdin)) return 1;\n"
            "    int x = (int)strtol(buf, NULL, 10);\n"
            "    if (x > 0 && x + 1 < 0) puts(\"OVERFLOW\");\n"
            "    else puts(\"OK\");\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        self.kernel.registry.register(
            TargetSpec(
                spec_id="ub-opt",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision="b" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("clang", "-O0", "{src}/ub.c", "-o", "{out}/target"),
                benign_baseline=b"10\n",
            )
        )
        report = run_opt_differential(self.store, self.kernel, "ub-opt", seconds=4.0, seeds=[b"2147483647\n"])
        self.assertEqual(report["mode"], "opt-diff")
        self.assertTrue(report["disagreements"], report)


class KernelOraclesAndChainsTests(V13BaseCase):
    def test_new_web_oracles_state_leak_interference_and_cost(self) -> None:
        server = r"""#!/usr/bin/env python3
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = sys.argv[1]
store, locks = {}, threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, data, cookie=None):
        raw = json.dumps(data).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(raw)
    def who(self):
        c = self.headers.get("Cookie") or ""
        return c.split("u=", 1)[1].split(";", 1)[0] if "u=" in c else ""
    def do_GET(self):
        if self.path == "/": return self.out(200, {"ok": True})
        if self.path.startswith("/item/"):
            k = self.path.split("/item/", 1)[1]
            rec = store.get(k)
            if not rec: return self.out(404, {"err": "none"})
            if MODE == "fixed" and rec["owner"] != self.who(): return self.out(403, {"err": "denied"})
            return self.out(200, rec)
        if self.path.startswith("/cnt/"):
            k = self.path.split("/cnt/", 1)[1]
            return self.out(200, {"n": store.get(k, 0)})
        if self.path.startswith("/regex?s="):
            s = self.path.split("?s=", 1)[1]
            if MODE == "buggy" and "evil" in s:
                time.sleep(0.4)
            return self.out(200, {"len": len(s)})
        self.out(404, {"err": "404"})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/login":
            u = body["u"]
            return self.out(200, {"u": u}, cookie=f"u={u}; Path=/")
        if self.path == "/item":
            k = body["id"]
            store[k] = {"owner": self.who(), "val": body["val"]}
            return self.out(200, {"id": k})
        if self.path.startswith("/item/"):
            k = self.path.split("/item/", 1)[1]
            rec = store.get(k)
            if not rec: return self.out(404, {"err": "none"})
            if MODE == "fixed" and rec["owner"] != self.who(): return self.out(403, {"err": "denied"})
            rec["val"] = body["val"]
            return self.out(200, {"ok": True})
        if self.path.startswith("/inc/"):
            k = self.path.split("/inc/", 1)[1]
            if MODE == "fixed":
                with locks:
                    store[k] = store.get(k, 0) + 1
            else:
                cur = store.get(k, 0)
                time.sleep(0.03)
                store[k] = cur + 1
            return self.out(200, {"ok": True})
class S(ThreadingHTTPServer): request_queue_size = 64
S(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
        baseline = b'{"steps":[{"method":"GET","path":"/"}]}'
        buggy = self.register_script("ora-buggy", server, IngressSpec(kind="http-server", argv=("buggy", "{port}")), baseline=baseline)
        fixed = self.register_script("ora-fixed", server, IngressSpec(kind="http-server", argv=("fixed", "{port}")), baseline=baseline)

        # 1. web-state-leak (read & write)
        leak_read = json.dumps({
            "leakCheck": {
                "victimSteps": [
                    {"method": "POST", "path": "/login", "json": {"u": "v-{phase}"}},
                    {"method": "POST", "path": "/item", "json": {"id": "id-{phase}", "val": "{verifierCanary}"}, "capture": {"oid": r'"id": "([^"]+)"'}},
                ],
                "attackerSteps": [
                    {"method": "POST", "path": "/login", "json": {"u": "a-{phase}"}},
                    {"method": "GET", "path": "/item/{oid}"},
                ],
            }
        }).encode()
        self.assertEqual(self.kernel.verify(buggy, OracleId.WEB_STATE_LEAK, leak_read).status, VerdictStatus.CONFIRMED)
        self.assertEqual(self.kernel.verify(fixed, OracleId.WEB_STATE_LEAK, leak_read).status, VerdictStatus.REFUTED)

        leak_write = json.dumps({
            "leakCheck": {
                "mode": "write",
                "victimSteps": [
                    {"method": "POST", "path": "/login", "json": {"u": "v-{phase}"}},
                    {"method": "POST", "path": "/item", "json": {"id": "w-{phase}", "val": "{verifierCanary}"}, "capture": {"oid": r'"id": "([^"]+)"'}},
                ],
                "verifyStep": {"method": "GET", "path": "/item/{oid}"},
                "attackerSteps": [
                    {"method": "POST", "path": "/login", "json": {"u": "a-{phase}"}},
                    {"method": "POST", "path": "/item/{oid}", "json": {"val": "{attackerCanary}"}},
                ],
            }
        }).encode()
        self.assertEqual(self.kernel.verify(buggy, OracleId.WEB_STATE_LEAK, leak_write).status, VerdictStatus.CONFIRMED)
        self.assertEqual(self.kernel.verify(fixed, OracleId.WEB_STATE_LEAK, leak_write).status, VerdictStatus.REFUTED)

        # 2. web-interference (lost update)
        interf = json.dumps({
            "interferenceCheck": {
                "setupSteps": [],
                "concurrentSteps": [
                    {"method": "POST", "path": "/inc/{phase}", "json": {}},
                    {"method": "POST", "path": "/inc/{phase}", "json": {}},
                    {"method": "POST", "path": "/inc/{phase}", "json": {}},
                ],
                "observeSteps": [{"method": "GET", "path": "/cnt/{phase}"}],
            }
        }).encode()
        self.assertEqual(self.kernel.verify(buggy, OracleId.WEB_INTERFERENCE, interf).status, VerdictStatus.CONFIRMED)
        self.assertEqual(self.kernel.verify(fixed, OracleId.WEB_INTERFERENCE, interf).status, VerdictStatus.REFUTED)

        # 3. web-cost-amplification
        cost = json.dumps({
            "costCheck": {
                "benignStep": {"method": "GET", "path": "/regex?s=normal"},
                "attackStep": {"method": "GET", "path": "/regex?s=evil"},
                "minRatio": 10.0,
                "minAttackSeconds": 0.3,
            }
        }).encode()
        self.assertEqual(self.kernel.verify(buggy, OracleId.WEB_COST_AMPLIFICATION, cost).status, VerdictStatus.CONFIRMED)
        self.assertEqual(self.kernel.verify(fixed, OracleId.WEB_COST_AMPLIFICATION, cost).status, VerdictStatus.REFUTED)

    def test_tcp_server_chain(self) -> None:
        tcp_srv = r"""#!/usr/bin/env python3
import secrets, socket, subprocess, sys
token = secrets.token_hex(8)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1])))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    data = conn.recv(4096).decode("utf-8", "replace").strip()
    if data == "HELLO":
        conn.sendall(f"TOKEN={token}\n".encode())
    elif data.startswith(f"EXEC {token} "):
        subprocess.run(data.split(" ", 2)[2], shell=True)
        conn.sendall(b"RAN\n")
    else:
        conn.sendall(b"DENIED\n")
    conn.close()
"""
        spec = self.register_script(
            "tcp-daemon",
            tcp_srv,
            IngressSpec(kind="tcp-server", argv=("{port}",)),
            baseline=b'{"turns":[{"sendLine":"PING"}]}',
        )
        doc = {
            "terminalOracle": "native-command-exec",
            "sharedTopology": "workspace",
            "repetitions": 2,
            "steps": [
                {
                    "stepId": "leak",
                    "specId": spec,
                    "witnessBase64": base64.b64encode(b'{"turns":[{"sendLine":"HELLO"}]}').decode(),
                    "captures": {"tok": {"from": "stdout", "regex": r"TOKEN=([0-9a-f]+)"}},
                    "postcondition": "acquired-value",
                },
                {
                    "stepId": "run",
                    "specId": spec,
                    "witnessBase64": base64.b64encode(b'{"turns":[{"sendLine":"EXEC {leak.tok} {krineonCanaryBin}"}]}').decode(),
                },
            ],
        }
        receipt = self.kernel.verify_chain(doc)
        self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)

    def test_interactive_persistent_single_process_chain(self) -> None:
        # One live process keeps a per-process random pointer/cookie in RAM across turns!
        # Only a persistent single-process interactive session can leak it in step 1 and use it in step 2.
        interactive_prog = r"""#!/usr/bin/env python3
import os, secrets, subprocess, sys
cookie = f"0x{secrets.token_hex(6)}"
for raw in sys.stdin:
    line = raw.strip()
    if line == "LEAK":
        print(f"PID={os.getpid()} PTR={cookie}", flush=True)
    elif line.startswith("EXEC "):
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] == cookie:
            subprocess.run(parts[2], shell=True)
            print("OK", flush=True)
        else:
            print("BAD", flush=True)
    else:
        print("NOOP", flush=True)
"""
        spec = self.register_script(
            "int-proc",
            interactive_prog,
            IngressSpec(kind="interactive"),
            baseline=b'{"sendLine":"PING","recvUntil":"NOOP"}',
        )
        doc = {
            "terminalOracle": "native-command-exec",
            "sharedTopology": "workspace",
            "repetitions": 2,
            "steps": [
                {
                    "stepId": "leak",
                    "specId": spec,
                    "witnessBase64": base64.b64encode(b'{"sendLine":"LEAK","recvUntil":"\\n"}').decode(),
                    "captures": {"ptr": {"from": "stdout", "regex": r"PTR=(0x[0-9a-f]+)"}},
                    "postcondition": "acquired-value",
                },
                {
                    "stepId": "exec",
                    "specId": spec,
                    "witnessBase64": base64.b64encode(
                        b'{"sendLine":"EXEC {leak.ptr} {krineonCanaryBin}","recvUntil":"OK","eof":true}'
                    ).decode(),
                },
            ],
        }
        receipt = self.kernel.verify_chain(doc)
        self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)

    def test_parallel_group_cross_step_race_chain(self) -> None:
        # Two separate steps in the same parallelGroup hit an http-server at the exact same instant.
        race_srv = r"""#!/usr/bin/env python3
import subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
in_flight = 0
lock = threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        global in_flight
        if self.path == "/":
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok"); return
        if self.path.startswith("/a"):
            with lock: in_flight += 1
            time.sleep(0.15)
            with lock: in_flight -= 1
            self.send_response(200); self.send_header("Content-Length", "1"); self.end_headers(); self.wfile.write(b"a"); return
        if self.path.startswith("/b?run="):
            time.sleep(0.03)
            with lock: overlap = in_flight > 0
            if overlap:
                subprocess.run(urllib.parse.unquote(self.path.split("?run=", 1)[1]), shell=True)
            self.send_response(200); self.send_header("Content-Length", "1"); self.end_headers(); self.wfile.write(b"b"); return
        self.send_response(404); self.end_headers()
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        spec = self.register_script(
            "par-srv",
            race_srv,
            IngressSpec(kind="http-server", argv=("{port}",)),
            baseline=b'{"steps":[{"method":"GET","path":"/"}]}',
        )
        doc = {
            "terminalOracle": "web-server-rce",
            "sharedTopology": "workspace",
            "repetitions": 2,
            "steps": [
                {
                    "stepId": "holder",
                    "specId": spec,
                    "parallelGroup": "win",
                    "witnessBase64": base64.b64encode(b'{"steps":[{"method":"GET","path":"/a"}]}').decode(),
                },
                {
                    "stepId": "racer",
                    "specId": spec,
                    "parallelGroup": "win",
                    "witnessBase64": base64.b64encode(b'{"steps":[{"method":"GET","path":"/b?run={krineonCanaryBin}"}]}').decode(),
                },
            ],
        }
        receipt = self.kernel.verify_chain(doc)
        self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.reason)


class DeepBenchmarkCaseTests(V13BaseCase):
    def test_deep_object_hierarchy_and_nested_encoding_benchmarks(self) -> None:
        h = run_deep_hierarchy_case(self.root / "bench_h")
        self.assertEqual((h["status"], h["falsePromotions"]), ("passed", 0), h)
        n = run_nested_encoding_case(self.root / "bench_n", budget_seconds=5.0)
        self.assertEqual((n["status"], n["falsePromotions"]), ("passed", 0), n)

    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_parent_child_uaf_benchmark(self) -> None:
        u = run_parent_child_uaf_case(self.root / "bench_u", budget_seconds=8.0)
        self.assertEqual((u["status"], u["falsePromotions"]), ("passed", 0), u)


if __name__ == "__main__":
    unittest.main()
