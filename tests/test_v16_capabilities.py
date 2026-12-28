"""v1.6 capability tests: unified Tree-sitter/CPG static pipeline, multi-hop fixpoint return taint,
16-bit cascading OOM + C++ operator new try/catch, fork isolation, 2-thread C/C++/Rust TSan harnesses,
Miri corpus replay, evolutionary WS/H2 fuzzing, serial Proxy->Upstream pipelines, auto ledger invariants,
state-hash lifecycle + metamorphic drift exploration, and llvm-cov coverage-frontier blocker export.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.budgeted_hunt import (
    _TargetState,
    export_coverage_frontier,
    run_budgeted_hunt,
    solve_guard_seeds,
)
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.fuzz_build import build_fuzzer, fuzz_env, run_group
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.prepass import run_prepass
from krineon.discovery.rust_fuzz import RustHunt, RustTarget, RustTools, build_miri_corpus_test, prepare_rust_targets
from krineon.discovery.semantic import run_pipeline_differential
from krineon.discovery.source_graph import CallGraph, source_functions
from krineon.discovery.variants import run_variants
from krineon.discovery.websocket import probe_protocol_differentials
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore
from krineon.store.dag import list_nodes


class V16CapabilitiesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _register_py_server(self, kernel: ProofKernel, spec_id: str, code: str, kind: str, *argv: str) -> str:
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
            ingress=IngressSpec(kind=kind, argv=(*argv, "{port}")),
            build_command=("sh", "-c", "cp {src}/srv.py {out}/target && chmod +x {out}/target"),
            benign_baseline=b"{}",
        )
        kernel.registry.register(spec)
        return spec_id

    # 1. Unified prepass CPG, Tree-sitter Rust lifetimes/JS regexes, 3-hop fixpoint return taint, kwargs, option bags, OPA/RLS
    def test_unified_prepass_cpg_treesitter_and_multihop_fixpoint_taint(self) -> None:
        # 1a. Tree-sitter preserves Rust lifetimes ('a) & raw strings AND JS regex literals with braces
        rs_code = (
            "pub fn borrow<'a>(repo: &'a DocRepo, key: &'static str) -> &'a str {\n"
            '    let s = r#"fake { brace } inside raw string"#;\n'
            "    repo.delete_doc(key)\n"
            "}\n"
        )
        rs_fns = source_functions("lib.rs", rs_code)
        self.assertEqual([f.name for f in rs_fns], ["borrow"])
        self.assertEqual(rs_fns[0].var_types.get("repo"), "DocRepo")
        self.assertIn("delete_doc", [c[0] for c in rs_fns[0].calls])

        js_code = (
            "function handle(req) {\n"
            "  const re = /foo{1,3}/g;\n"
            "  return service.deleteDoc({ docId: req.params.docId });\n"
            "}\n"
        )
        js_fns = source_functions("routes.js", js_code)
        self.assertEqual([f.name for f in js_fns], ["handle"])
        self.assertEqual(js_fns[0].call_kwargs[0].get("docId"), "req.params.docId")

        # 1b. 3-hop upward return-value taint + destructured option-bag DTO + OPA evaluatePolicy + prepass CPG
        src_bug = self.root / "mh-bug"
        src_bug.mkdir()
        (src_bug / "repo.ts").write_text(
            "export function findById({ docId, workspaceId }: any) {\n"
            "  const row = db.fetchRow(docId);\n"
            "  return row;\n"
            "}\n",
            encoding="utf-8",
        )
        (src_bug / "service.ts").write_text(
            "import { findById } from './repo';\n"
            "export function getDoc({ docId, workspaceId }: any) {\n"
            "  const loaded = findById({ docId, workspaceId });\n"
            "  return loaded;\n"
            "}\n",
            encoding="utf-8",
        )
        (src_bug / "handler.ts").write_text(
            "import { getDoc } from './service';\n"
            "export function removeDoc(req: any) {\n"
            "  evaluatePolicy(req.params.workspaceId);\n"
            "  const doc = getDoc({ docId: req.params.docId });\n"
            "  return db.deleteRecord(doc);\n"
            "}\n",
            encoding="utf-8",
        )
        # Also Python keyword-arg inter-procedural dispatch with RLS check
        (src_bug / "py_api.py").write_text(
            "def purge_leaf(doc_id, workspace_id=None):\n"
            "    return db.delete_record(doc_id)\n\n"
            "def remove_py_doc(request):\n"
            '    set_tenant_context(request.args["workspace_id"])\n'
            '    return purge_leaf(doc_id=request.args["doc_id"], workspace_id=request.args["workspace_id"])\n',
            encoding="utf-8",
        )

        with CampaignStore(self.root / "camp-mh-bug") as store:
            pre = run_prepass(store, src_bug, enable_external_scanners=False)
            self.assertGreaterEqual(pre["cpgSummary"]["edges"], 2, pre)
            self.assertGreaterEqual(pre["cpgSummary"]["dataflowSlices"], 1, pre)
            self.assertTrue(Path(pre["cpgSummary"]["artifact"]).is_file())
            res = run_variants(store, src_bug)
            leads = res.get("otherObject", {}).get("leads", [])
            fns_hit = {l.get("function") for l in leads}
            self.assertIn("removeDoc", fns_hit, leads)
            self.assertIn("remove_py_doc", fns_hit, leads)

        # 1c. Fixed 3-hop loader enforcing ownership at leaf suppresses the lead
        src_fix = self.root / "mh-fix"
        src_fix.mkdir()
        (src_fix / "repo.ts").write_text(
            "export function findById({ docId, workspaceId }: any) {\n"
            "  const row = db.fetchRow(docId);\n"
            "  if (row.workspaceId !== workspaceId) return null;\n"
            "  return row;\n"
            "}\n",
            encoding="utf-8",
        )
        (src_fix / "service.ts").write_text(
            "import { findById } from './repo';\n"
            "export function getDoc({ docId, workspaceId }: any) {\n"
            "  const loaded = findById({ docId, workspaceId });\n"
            "  return loaded;\n"
            "}\n",
            encoding="utf-8",
        )
        (src_fix / "handler.ts").write_text(
            "import { getDoc } from './service';\n"
            "export function removeDoc(req: any) {\n"
            "  evaluatePolicy(req.params.workspaceId);\n"
            "  const doc = getDoc({ docId: req.params.docId, workspaceId: req.params.workspaceId });\n"
            "  return db.deleteRecord(doc);\n"
            "}\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "camp-mh-fix") as store:
            res_fix = run_variants(store, src_fix)
            leads_fix = [l for l in res_fix.get("otherObject", {}).get("leads", []) if l.get("function") == "removeDoc"]
            self.assertEqual(leads_fix, [], leads_fix)

        # 1d. Rich CPG pointsTo + dataflowSlices injection resolves polymorphic dispatch without word-stem overlap
        cpg_src = self.root / "cpg-rich"
        cpg_src.mkdir()
        (cpg_src / "x.ts").write_text(
            "class AlphaImpl { erase(targetId: string) { return db.deleteRow(targetId); } }\n"
            "export function entry(req: any, z: any) {\n"
            "  isAuthorized(req.params.workspaceId);\n"
            "  return z.erase(req.params.docId);\n"
            "}\n",
            encoding="utf-8",
        )
        (cpg_src / ".krineon-cpg.json").write_text(
            json.dumps(
                {
                    "pointsTo": {"z": ["AlphaImpl"]},
                    "dataflowSlices": [
                        {"caller": "entry", "callee": "erase", "sourceParam": "req.params.docId", "targetParam": "targetId"}
                    ],
                }
            ),
            encoding="utf-8",
        )
        with CampaignStore(self.root / "camp-cpg-rich") as store:
            res_cpg = run_variants(store, cpg_src)
            cpg_leads = [l for l in res_cpg.get("otherObject", {}).get("leads", []) if l.get("function") == "entry"]
            self.assertEqual(len(cpg_leads), 1, cpg_leads)

    # 2. 16-bit cascading OOM (>255 allocs) + C++ operator new hook + per-call try/catch(bad_alloc)
    @unittest.skipUnless(shutil.which("clang++"), "clang++ is required")
    def test_cpp_operator_new_16bit_cascading_oom_and_try_catch(self) -> None:
        src = self.root / "cpp-oom-src"
        src.mkdir()
        # Class warms up 300 allocations in ctor (>255!), then resize() deletes old buf before `new int[16]`
        # and also triggers a cascading OOM bug if BOTH primary and recovery allocations fail!
        (src / "engine.hpp").write_text(
            "#pragma once\n"
            "#include <new>\n"
            "namespace deep {\n"
            "static volatile int *g_sink = nullptr;\n"
            "class Engine {\n"
            "public:\n"
            "  Engine() : ptr_(nullptr) {\n"
            "    for (int i = 0; i < 299; i++) { int *t = new int(i); g_sink = t; delete t; }\n"
            "    ptr_ = new int[4]{10, 20, 30, 40};\n"
            "  }\n"
            "  ~Engine() { delete[] ptr_; }\n"
            "  int rebuild(int n) {\n"
            "    delete[] ptr_;\n"
            "    int *p = new int[8];\n"
            "    ptr_ = p;\n"
            "    return ptr_[0] + n;\n"
            "  }\n"
            "  int read() const { return ptr_ ? ptr_[0] : 0; }\n"
            "private:\n"
            "  int *ptr_;\n"
            "};\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-cpp-oom")
        gen = generate_library_targets(kernel, src, revision="b" * 40, header="engine.hpp", fault_inject=True)
        fault_spec = next((t["specId"] for t in gen["registered"] if t["function"].endswith("-fault")), None)
        self.assertIsNotNone(fault_spec, gen)
        # Extended 16-bit fault plan: fail allocation #302 (#1=make_unique, #2..300=warmup, #301=ptr_, #302=new int[8] in rebuild!)
        # 302 = 0x012E -> b0 = 0x80 | 0x01 = 0x81, b1 = 0x2E, mask = 0x01
        # Then op=2 (rebuild), s=0, int=1, then op=3 (read -> ASan UAF!), s=0
        witness = bytes([0x81, 0x2E, 0x01, 2, 0, 1, 3, 0])
        rec = kernel.verify(fault_spec, OracleId.ASAN_FAULT, witness, repetitions=1, require_sandbox=False)
        self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.to_dict())

    # 3. Persistent fork isolation + 2-thread C and C++ TSan barrier harnesses confirmed by ProofKernel
    @unittest.skipUnless(shutil.which("clang") and shutil.which("clang++"), "clang/clang++ required")
    def test_persistent_fork_isolation_and_2thread_tsan_harnesses(self) -> None:
        # 3a. Persistent CLI target with global counter that would crash ONLY after 3 persistent runs unless fork-isolated
        cli_src = self.root / "cli-drift"
        cli_src.mkdir()
        (cli_src / "main.c").write_text(
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "static int g_calls = 0;\n"
            "int main(void) {\n"
            "    char buf[16];\n"
            "    (void)fread(buf, 1, sizeof(buf), stdin);\n"
            "    g_calls++;\n"
            "    if (g_calls >= 3) abort();\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        k_fi = ProofKernel(self.root / "k-fi")
        spec_fi = TargetSpec(
            spec_id="cli-drift-target",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(cli_src),
            revision="c" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
            benign_baseline=b"hi\n",
        )
        k_fi.registry.register(spec_fi)
        fbuild = build_fuzzer(spec_fi, k_fi, OracleId.ASAN_FAULT, self.root / "fi-work")
        self.assertIsNotNone(fbuild.binary, fbuild.reasons)
        assert fbuild.binary is not None
        corpus = self.root / "fi-corpus"
        corpus.mkdir()
        (corpus / "s0").write_bytes(b"hi\n")
        # With KRINEON_FORK_ISOLATE=1, running 6 inputs in persistent libFuzzer must NOT trigger g_calls >= 3!
        rc, log = run_group(
            [str(fbuild.binary), str(corpus), "-runs=6"],
            cwd=self.root / "fi-work",
            env=fuzz_env(self.root / "fi-work", fork_isolate=True),
            timeout=20,
            log_path=self.root / "fi-work" / "fi.log",
        )
        self.assertEqual(rc, 0, log)

        # 3b. 2-thread C TSan barrier harness confirms unlocked race and stays clean when mutex-locked
        for name, locked in (("buggy", False), ("fixed", True)):
            ts_src = self.root / f"tsan-c-{name}"
            ts_src.mkdir()
            (ts_src / "shared.h").write_text(
                "typedef struct Shared Shared;\n"
                "Shared *shared_new(void);\n"
                "void shared_inc(Shared *s, int x);\n"
                "int shared_get(Shared *s);\n"
                "void shared_free(Shared *s);\n",
                encoding="utf-8",
            )
            lk = "pthread_mutex_lock(&s->mu);" if locked else ""
            ulk = "pthread_mutex_unlock(&s->mu);" if locked else ""
            (ts_src / "shared.c").write_text(
                '#include "shared.h"\n#include <pthread.h>\n#include <stdlib.h>\n'
                "struct Shared { pthread_mutex_t mu; int val; };\n"
                "Shared *shared_new(void) { Shared *s = calloc(1, sizeof(*s)); if (s) pthread_mutex_init(&s->mu, NULL); return s; }\n"
                f"void shared_inc(Shared *s, int x) {{ if (!s) return; {lk} s->val += x; {ulk} }}\n"
                f"int shared_get(Shared *s) {{ if (!s) return 0; {lk} int v = s->val; {ulk} return v; }}\n"
                "void shared_free(Shared *s) { if (!s) return; pthread_mutex_destroy(&s->mu); free(s); }\n",
                encoding="utf-8",
            )
            k_ts = ProofKernel(self.root / f"k-ts-{name}")
            gen_ts = generate_library_targets(k_ts, ts_src, revision="d" * 40, header="shared.h", threaded=True)
            t_spec = next((t["specId"] for t in gen_ts["registered"] if t["function"].startswith("threaded-")), None)
            self.assertIsNotNone(t_spec, gen_ts)
            witness = bytes([0, 1, 0, 2, 0, 3, 0, 4] * 6)
            rec = k_ts.verify(t_spec, OracleId.ASAN_FAULT, witness, repetitions=2, require_sandbox=False)
            if not locked:
                self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.to_dict())
            else:
                self.assertEqual(rec.status, VerdictStatus.REFUTED, rec.to_dict())

        # 3c. 2-thread C++ TSan barrier harness compiles cleanly
        cpp_ts = self.root / "tsan-cpp"
        cpp_ts.mkdir()
        (cpp_ts / "cache.hpp").write_text(
            "#pragma once\n"
            "#include <mutex>\n"
            "class SafeCache {\n"
            "public:\n"
            "  SafeCache() : hits_(0) {}\n"
            "  void add(int n) { std::lock_guard<std::mutex> g(mu_); hits_ += n; }\n"
            "  int get() const { std::lock_guard<std::mutex> g(mu_); return hits_; }\n"
            "private:\n"
            "  mutable std::mutex mu_;\n"
            "  int hits_;\n"
            "};\n",
            encoding="utf-8",
        )
        k_cppts = ProofKernel(self.root / "k-cppts")
        gen_cppts = generate_library_targets(k_cppts, cpp_ts, revision="e" * 40, header="cache.hpp", threaded=True)
        self.assertTrue(any(t["function"].startswith("cpp-threaded-") for t in gen_cppts["registered"]), gen_cppts)

    # 4. Rust 2-thread Arc+Barrier harnesses, Miri corpus replay synthesis, & ProofKernel verdict promotion
    def test_rust_threaded_harness_miri_corpus_replay_and_verdict_promotion(self) -> None:
        crate = self.root / "rs-crate"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "demo_sync"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (crate / "src" / "lib.rs").write_text(
            "pub struct Counter { val: usize }\n"
            "impl Counter {\n"
            "    pub fn new() -> Self { Self { val: 0 } }\n"
            "    pub fn inspect(&self, x: u8) -> usize { self.val.wrapping_add(x as usize) }\n"
            "}\n"
            "pub fn parse_frame(data: &[u8]) -> usize {\n"
            "    unsafe { *data.as_ptr().add(0) as usize }\n"
            "}\n",
            encoding="utf-8",
        )
        targets = prepare_rust_targets(crate)
        names = [t.name for t in targets]
        self.assertTrue(any("threaded_methods" in n for n in names), names)
        threaded_rs = next((crate / "krineon-fuzz" / "fuzz_targets" / f"{t.name}.rs").read_text(encoding="utf-8") for t in targets if "threaded_methods" in t.name)
        self.assertIn("std::sync::Barrier::new(2)", threaded_rs)
        self.assertIn("std::thread::scope", threaded_rs)

        # Miri corpus replay test embeds actual discovered corpus bytes
        parse_rs = next((crate / "krineon-fuzz" / "fuzz_targets" / f"{t.name}.rs").read_text(encoding="utf-8") for t in targets if "parse_frame" in t.name)
        corpus_dir = self.root / "rs-corpus"
        corpus_dir.mkdir()
        (corpus_dir / "seed1").write_bytes(b"\xde\xad\xbe\xef")
        miri_test = build_miri_corpus_test("demo_sync", parse_rs, [corpus_dir / "seed1"])
        self.assertIsNotNone(miri_test)
        assert miri_test is not None
        self.assertIn("krineon_miri_corpus_replay", miri_test)
        self.assertIn("222, 173, 190, 239", miri_test)

        # ProofKernel promotion helper on a reproducible ASan crash
        if shutil.which("clang"):
            crash_src = self.root / "rs-promo-src"
            crash_src.mkdir()
            (crash_src / "main.c").write_text(
                "#include <stdio.h>\n#include <stdlib.h>\n"
                "int main(void) {\n"
                "    char b[8]; size_t n = fread(b, 1, 8, stdin);\n"
                "    if (n >= 4 && b[0] == 'X') { char *p = malloc(4); free(p); return p[0]; }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            k_pr = ProofKernel(self.root / "k-pr")
            spec_pr = TargetSpec(
                spec_id="rust-promo-target",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(crash_src),
                revision="f" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
                benign_baseline=b"ok\n",
            )
            k_pr.registry.register(spec_pr)
            with CampaignStore(self.root / "camp-pr") as store:
                hunt = RustHunt(store, k_pr, spec_pr, self.root / "rs-work", RustTools("cargo", "", "nightly"))
                verdict = hunt._promote_memory_fault(
                    RustTarget("krineon-fuzz", "parse_frame"),
                    "AddressSanitizer: heap-use-after-free",
                    b"XXXX",
                )
                self.assertIsNotNone(verdict)
                assert verdict is not None
                self.assertEqual(verdict["oracleId"], "asan-fault")

    # 5. Evolutionary WS/H2 fuzzer + Serial Proxy -> Upstream pipeline differential
    def test_evolutionary_protocol_fuzzer_and_serial_pipeline_differential(self) -> None:
        # 5a. Evolutionary H2 fuzzer catches duplicate :path / overpad / even-stream disagreements & evolves mutations
        h2_srv = r"""#!/usr/bin/env python3
import socket, struct, sys, threading
STRICT = sys.argv[1] == "strict"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[2])))
srv.listen(32)
def h2f(ft, payload, flags=0, sid=0):
    ln = len(payload)
    return bytes([(ln >> 16) & 255, (ln >> 8) & 255, ln & 255, ft, flags]) + struct.pack(">I", sid) + payload
def handle(c):
    try:
        c.settimeout(0.5)
        data = b""
        while len(data) < 24:
            ch = c.recv(4096)
            if not ch: return
            data += ch
        rest = bytearray(data[24:])
        while len(rest) < 18:
            try:
                ch = c.recv(4096)
                if not ch: break
                rest.extend(ch)
            except socket.timeout:
                break
        bad = False
        off = 0
        while off + 9 <= len(rest):
            ln = (rest[off] << 16) | (rest[off+1] << 8) | rest[off+2]
            ft, fl = rest[off+3], rest[off+4]
            sid = struct.unpack(">I", rest[off+5:off+9])[0] & 0x7FFFFFFF
            pay = bytes(rest[off+9:off+9+ln])
            off += 9 + ln
            if ft == 0x1 and (sid == 0 or sid % 2 == 0 or (fl & 0x08 and pay and pay[0] >= len(pay)) or b":path" in pay):
                bad = True
        c.sendall(h2f(0x4, b""))
        if STRICT and bad:
            c.sendall(h2f(0x7, struct.pack(">II", 0, 1)))
        else:
            c.sendall(h2f(0x1, b"\x88", flags=0x5, sid=1))
    finally:
        c.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"""
        kernel = ProofKernel(self.root / "k-evo")
        s1 = self._register_py_server(kernel, "v16-h2-strict", h2_srv, "tcp-server", "strict")
        s2 = self._register_py_server(kernel, "v16-h2-lenient", h2_srv, "tcp-server", "lenient")
        with CampaignStore(self.root / "camp-evo") as store:
            res = probe_protocol_differentials(store, kernel, [s1, s2], protocol="h2", evolve_seconds=1.5, max_mutations=10)
        self.assertGreater(res["evolvedProbes"], 0, res)
        self.assertGreaterEqual(res["uniqueSignatures"], 2, res)
        self.assertGreaterEqual(len(res["disagreements"]), 1, res)

        # 5b. Serial Proxy -> Upstream pipeline differential catches /public/../admin auth bypass
        upstream_code = r"""#!/usr/bin/env python3
import http.server, posixpath, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        norm = posixpath.normpath(self.path.split("?", 1)[0])
        body = b'{"secret":"root-flag"}' if norm == "/admin" else b'{"public":true}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        proxy_code = r"""#!/usr/bin/env python3
import http.client, http.server, os, posixpath, sys, urllib.parse
STRICT = sys.argv[1] == "strict"
UP = urllib.parse.urlsplit(os.environ.get("UPSTREAM_URL", "http://127.0.0.1:9"))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        p = posixpath.normpath(urllib.parse.unquote(raw)) if STRICT else raw
        if p.startswith("/admin") or (STRICT and "/admin" in p):
            self.send_response(403); self.send_header("Content-Length", "4"); self.end_headers(); self.wfile.write(b"deny"); return
        conn = http.client.HTTPConnection(UP.hostname, UP.port, timeout=3)
        conn.request("GET", self.path)
        r = conn.getresponse()
        body = r.read()
        conn.close()
        self.send_response(r.status); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
        s_up = self._register_py_server(kernel, "v16-up", upstream_code, "http-server")
        s_px_bug = self._register_py_server(kernel, "v16-px-bug", proxy_code, "http-server", "lenient")
        s_px_fix = self._register_py_server(kernel, "v16-px-fix", proxy_code, "http-server", "strict")
        with CampaignStore(self.root / "camp-pipe") as store:
            bug_pipe = run_pipeline_differential(store, kernel, s_px_bug, s_up, paths=["/admin"], seconds=8.0)
            fix_pipe = run_pipeline_differential(store, kernel, s_px_fix, s_up, paths=["/admin"], seconds=8.0)
        self.assertGreaterEqual(len(bug_pipe["disagreements"]), 1, bug_pipe)
        self.assertEqual(bug_pipe["disagreements"][0]["ruleId"], "pipeline-auth-desync")
        self.assertEqual(fix_pipe["disagreements"], [], fix_pipe)

    # 6. Auto-synthesized ledger invariants + non-monotonic lifecycle bypass + metamorphic state drift
    def test_auto_ledger_invariants_and_state_hash_lifecycle_drift(self) -> None:
        # 6a. synthesize_flows automatically emits non-negative / conservation invariants for ledger routes
        ledger_src = self.root / "ledger-app"
        ledger_src.mkdir()
        (ledger_src / "server.js").write_text(
            "app.post('/login', login);\n"
            "app.post('/wallet/withdraw', withdraw);\n"
            "app.get('/wallet/balance', getBalance);\n",
            encoding="utf-8",
        )
        flows = synthesize_flows(ledger_src)
        self.assertTrue(any(f.get("invariants") for f in flows), flows)
        inv = next(f["invariants"][0] for f in flows if f.get("invariants"))
        self.assertEqual(inv["mode"], "non-negative")

        # 6b. explore_flow catches post-revoke lifecycle-bypass AND metamorphic-state-drift (role/bitmask escalation)
        lc_srv = r"""#!/usr/bin/env python3
import http.server, json, sys
STATE = {"created": 0, "revoked": False, "mask": 1, "role": "member"}
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(n)
        if self.path == "/items":
            STATE["created"] += 1
            if STATE["created"] >= 2:
                STATE["mask"] |= 0x80  # silent permission bitmask drift on repeated write!
                STATE["role"] = "admin"
            body = json.dumps({"id": "item1", "created": STATE["created"]}).encode()
            self.send_response(200)
        elif self.path == "/items/item1/revoke":
            STATE["revoked"] = True
            body = b'{"revoked":true}'
            self.send_response(200)
        else:
            body = b'{"ok":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/items/item1":
            # Bug: ignores STATE["revoked"] so goal still succeeds post-revoke, AND exposes drifted role/mask!
            body = json.dumps({"id": "item1", "role": STATE["role"], "mask": STATE["mask"]}).encode()
            self.send_response(200)
        else:
            body = b'{"ok":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "k-lc")
        sid = self._register_py_server(kernel, "v16-lc-srv", lc_srv, "http-server")
        flow = {
            "steps": [
                {"name": "create", "method": "POST", "path": "/items", "json": {"name": "{phase}"}, "capture": {"id": r'"id":\s*"([^"]+)"'}},
                {"name": "read", "method": "GET", "path": "/items/{id}"},
            ],
            "rivals": [
                {"name": "revoke", "method": "POST", "path": "/items/{id}/revoke", "json": {}},
            ],
        }
        with CampaignStore(self.root / "camp-lc") as store:
            res = explore_flow(store, kernel, sid, flow, max_variants=64)
        rules_hit = {f["ruleId"] for f in res["findings"]}
        self.assertIn("lifecycle-bypass", rules_hit, res["findings"])
        self.assertIn("metamorphic-state-drift", rules_hit, res["findings"])
        self.assertGreaterEqual(res["uniqueStatesExplored"], 1)

    # 7. Tree-sitter AST switch-case guard solver + llvm-cov coverage-frontier blocker export
    @unittest.skipUnless(shutil.which("clang") and shutil.which("llvm-cov") and shutil.which("llvm-profdata"), "clang/llvm-cov required")
    def test_ast_guard_solver_and_llvm_cov_frontier_export(self) -> None:
        src = self.root / "cov-src"
        src.mkdir()
        (src / "parser.c").write_text(
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <string.h>\n"
            "int dispatch(const uint8_t *buf, size_t len) {\n"
            "    if (len < 6) return 0;\n"
            "    switch (buf[0]) {\n"
            "        case 0x4b:\n"
            "            if (memcmp(buf + 1, \"DEEP!\", 5) == 0) {\n"
            "                return 42;\n"
            "            }\n"
            "            break;\n"
            "    }\n"
            "    return 1;\n"
            "}\n"
            "int main(void) {\n"
            "    uint8_t b[64];\n"
            "    size_t n = fread(b, 1, sizeof(b), stdin);\n"
            "    return dispatch(b, n) == 99 ? 1 : 0;\n"
            "}\n",
            encoding="utf-8",
        )
        # 7a. AST-scoped guard solver solves switch-case + memcmp combination
        seeds = solve_guard_seeds(src)
        self.assertTrue(any(len(s) >= 6 and s[0] == 0x4B and s[1:6] == b"DEEP!" for s in seeds), seeds)

        # 7b. export_coverage_frontier uses real llvm-cov to pinpoint the unreached memcmp branch when corpus only hits len>=6 & case 0x4b
        kernel = ProofKernel(self.root / "k-cov")
        spec = TargetSpec(
            spec_id="v16-cov-target",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="1" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("clang", "-O0", "-g", "{src}/parser.c", "-o", "{out}/target"),
            benign_baseline=b"KXXXXX",
        )
        kernel.registry.register(spec)
        with CampaignStore(self.root / "camp-cov") as store:
            work = self.root / "cov-work"
            st = _TargetState(spec=spec, work_dir=work)
            st.corpus_dir.mkdir(parents=True)
            (st.corpus_dir / "s0").write_bytes(b"KXXXXX")
            exported = export_coverage_frontier(store, kernel, st)
            self.assertGreaterEqual(len(exported), 1, exported)
            self.assertTrue(any(e["source"] == "llvm-cov" and "DEEP!" in e["blockingPredicate"] for e in exported), exported)
            nodes = [n for n in list_nodes(store.conn, kind="lead") if (n.get("payload") or {}).get("ruleId") == "coverage-frontier-blocker"]
            self.assertGreaterEqual(len(nodes), 1, nodes)


if __name__ == "__main__":
    unittest.main()
