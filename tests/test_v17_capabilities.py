"""v1.7 capability tests locking in all 7 fixes:
1. SanCov shared-memory coverage preservation across KRINEON_FORK_ISOLATE=1.
2. Shim-based llvm-cov coverage frontier on base64 krineon harness targets (no main() in src).
3. Rust Unstructured Miri corpus replay compilation + ProofTier.HARNESS_ONLY ASan verdict promotion.
4. Function-scoped Tree-sitter var_types (no sibling poisoning) + >250-file prioritized prepass CPG.
5. Compositional multi-generation WS and HTTP/2 frame mutators.
6. Persistent keep-alive connection-reuse framing desync detection in run_pipeline_differential.
7. Auto-populated rivals in synthesize_flows, ProofKernel-confirmed lifecycle/drift witnesses,
   C++17 over-aligned operator new OOM injection, and parameterized C++ threaded TSan harnesses.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.budgeted_hunt import _TargetState, export_coverage_frontier
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.fuzz_build import build_fuzzer, fuzz_env, run_group
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.prepass import run_prepass
from krineon.discovery.rust_fuzz import RustHunt, RustTarget, RustTools, build_miri_corpus_test, prepare_rust_targets
from krineon.discovery.semantic import run_pipeline_differential
from krineon.discovery.source_graph import CallGraph, source_functions
from krineon.discovery.websocket import (
    H2_CLIENT_PREFACE,
    _hpack_literal,
    _mutate_h2_wire,
    _mutate_ws_frames,
    _parse_h2_frames,
    decode_ws_frame,
    encode_h2_frame,
    encode_ws_frame,
)
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore


class V17CapabilitiesTests(unittest.TestCase):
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
            benign_baseline=b'{"steps":[{"method":"GET","path":"/"}]}' if kind == "http-server" else b"{}",
        )
        kernel.registry.register(spec)
        return spec_id

    # 1. KRINEON_FORK_ISOLATE=1 preserves SanCov coverage feedback across fork()ed children
    @unittest.skipUnless(shutil.which("clang") and shutil.which("clang++"), "clang/clang++ required")
    def test_fork_isolate_preserves_sancov_coverage_feedback(self) -> None:
        src = self.root / "fork-cov"
        src.mkdir()
        (src / "main.c").write_text(
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "static int g_runs = 0;\n"
            "int main(void) {\n"
            "    unsigned char b[32];\n"
            "    size_t n = fread(b, 1, sizeof(b), stdin);\n"
            "    if (++g_runs >= 2) abort(); /* would crash in persistent mode! */\n"
            "    if (n >= 1 && b[0] >= 'M') {\n"
            "        if (n >= 2 && b[1] >= 'N') {\n"
            "            volatile int x = 1; (void)x;\n"
            "        }\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-fc")
        spec = TargetSpec(
            spec_id="v17-fork-cov",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="1" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
            benign_baseline=b"A",
        )
        kernel.registry.register(spec)
        fb = build_fuzzer(spec, kernel, OracleId.ASAN_FAULT, self.root / "fc-work")
        self.assertIsNotNone(fb.binary, fb.reasons)
        assert fb.binary is not None
        corpus = self.root / "fc-corpus"
        corpus.mkdir()
        (corpus / "s0").write_bytes(b"A")
        rc, log = run_group(
            [str(fb.binary), str(corpus), "-seed=1", "-runs=600", "-max_len=8"],
            cwd=self.root / "fc-work",
            env=fuzz_env(self.root / "fc-work", fork_isolate=True),
            timeout=30,
            log_path=self.root / "fc-work" / "fc.log",
        )
        self.assertEqual(rc, 0, log)
        covs = [int(x) for x in re.findall(r"\bcov:\s*(\d+)\b", log)]
        self.assertTrue(covs and max(covs) > min(covs), log)
        # Child edge hits merged back into parent SanCov counters so corpus grows beyond initial 1 seed!
        self.assertIn("NEW", log, log)

    # 2. export_coverage_frontier compiles base64 krineon harness targets via compiler shims (real llvm-cov!)
    @unittest.skipUnless(shutil.which("clang") and shutil.which("llvm-cov") and shutil.which("llvm-profdata"), "clang/llvm-cov required")
    def test_llvm_cov_frontier_works_on_base64_harness_target(self) -> None:
        src = self.root / "lib-cov"
        src.mkdir()
        (src / "codec.h").write_text(
            "#pragma once\n#include <stddef.h>\nint codec_parse(const unsigned char *buf, size_t len);\n",
            encoding="utf-8",
        )
        # Note: NO main() in src/ — main() lives strictly inside base64 krineon_harness.c in build_command!
        (src / "codec.c").write_text(
            '#include "codec.h"\n#include <string.h>\n'
            "int codec_parse(const unsigned char *buf, size_t len) {\n"
            "    if (!buf || len < 4) return 0;\n"
            "    if (memcmp(buf, \"MAGC\", 4) == 0) {\n"
            "        return 7;\n"
            "    }\n"
            "    return 1;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-libcov")
        gen = generate_library_targets(kernel, src, revision="2" * 40, header="codec.h")
        spec_id = next((t["specId"] for t in gen["registered"] if t["function"] == "codec_parse"), None)
        self.assertIsNotNone(spec_id, gen)
        assert spec_id is not None
        with CampaignStore(self.root / "camp-libcov") as store:
            st = _TargetState(spec=kernel.registry.get(spec_id), work_dir=self.root / "libcov-work")
            st.corpus_dir.mkdir(parents=True)
            (st.corpus_dir / "s0").write_bytes(b"ABCD1234")
            exported = export_coverage_frontier(store, kernel, st)
            self.assertGreaterEqual(len(exported), 1, exported)
            self.assertTrue(
                any(e["source"] == "llvm-cov" and e["filePath"] == "codec.c" and "MAGC" in e["blockingPredicate"] for e in exported),
                exported,
            )

    # 3. Rust Unstructured Miri corpus replay actually compiles & runs + harness-only ASan verdict promotion
    def test_rust_miri_unstructured_compiles_and_harness_only_verdict(self) -> None:
        crate = self.root / "rs-v17"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "demo_stateful"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (crate / "src" / "lib.rs").write_text(
            "pub struct Vault { acc: u32 }\n"
            "impl Vault {\n"
            "    pub fn new(seed: u8) -> Self { Self { acc: seed as u32 } }\n"
            "    pub fn push(&mut self, data: &[u8]) -> u32 {\n"
            "        for &b in data { self.acc = self.acc.wrapping_add(b as u32); }\n"
            "        self.acc\n"
            "    }\n"
            "    pub fn finish(self) -> u32 { self.acc }\n"
            "    pub fn peek(&self, k: u8) -> u32 { self.acc ^ (k as u32) }\n"
            "}\n",
            encoding="utf-8",
        )
        targets = prepare_rust_targets(crate)
        deep_t = next((t for t in targets if "deep_methods" in t.name and "panics" not in t.name), None)
        thread_t = next((t for t in targets if "threaded_methods" in t.name), None)
        self.assertIsNotNone(deep_t, targets)
        self.assertIsNotNone(thread_t, targets)
        assert deep_t is not None and thread_t is not None

        corpus_dir = self.root / "rs-seeds"
        corpus_dir.mkdir()
        (corpus_dir / "s0").write_bytes(b"\x01\x02\x03\x04\x05\x06\x07\x08")

        for tgt in (deep_t, thread_t):
            src_rs = (crate / tgt.fuzz_dir / "fuzz_targets" / f"{tgt.name}.rs").read_text(encoding="utf-8")
            miri_code = build_miri_corpus_test("demo_stateful", src_rs, [corpus_dir / "s0"])
            self.assertIsNotNone(miri_code, tgt.name)
            assert miri_code is not None
            self.assertIn("mod kr_unstructured", miri_code)
            if shutil.which("cargo"):
                tdir = crate / "tests"
                tdir.mkdir(exist_ok=True)
                tf = tdir / f"kr_replay_{tgt.name}.rs"
                tf.write_text(miri_code, encoding="utf-8")
                try:
                    proc = subprocess.run(
                        ["cargo", "test", "--offline", "--test", f"kr_replay_{tgt.name}"],
                        cwd=str(crate),
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=60,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                finally:
                    tf.unlink(missing_ok=True)

        # 3b. Harness-only verdict promotion against a compiled ASan harness binary (file ingress, library crate spec)
        if shutil.which("clang"):
            h_src = self.root / "rs-hbin-src"
            h_src.mkdir()
            (h_src / "harness.c").write_text(
                "#include <stdio.h>\n#include <stdlib.h>\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc < 2) return 0;\n"
                "    FILE *f = fopen(argv[argc - 1], \"rb\"); if (!f) return 0;\n"
                "    unsigned char b[8]; size_t n = fread(b, 1, sizeof(b), f); fclose(f);\n"
                "    if (n >= 4 && b[0] == 0xFE) { char *p = malloc(4); free(p); return p[0]; }\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            h_bin = self.root / "compiled_rust_fuzz_bin"
            subprocess.run(["clang", "-O1", "-g", "-fsanitize=address", str(h_src / "harness.c"), "-o", str(h_bin)], check=True)
            k_hp = ProofKernel(self.root / "k-hp")
            # Register library crate spec with NO stock stdin/file binary!
            lib_spec = TargetSpec(
                spec_id="v17-rust-lib",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(crate),
                revision="3" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("true",),
                benign_baseline=b"",
            )
            k_hp.registry.register(lib_spec)
            with CampaignStore(self.root / "camp-hp") as store:
                hunt = RustHunt(store, k_hp, lib_spec, self.root / "rh-work", RustTools("cargo", "", "nightly"))
                verdict = hunt._promote_memory_fault(
                    RustTarget("krineon-fuzz", "vault_deep_methods"),
                    "AddressSanitizer: heap-use-after-free",
                    b"\xfe\x01\x02\x03",
                    harness_binary=h_bin,
                )
                self.assertIsNotNone(verdict)
                assert verdict is not None
                self.assertEqual(verdict["proofTier"], "harness-only")
                self.assertEqual(verdict["oracleId"], "asan-fault")

    # 4. Function-scoped var_types prevent cross-function poisoning + prepass indexes >250 files
    def test_function_scoped_var_types_and_prepass_over_250_files(self) -> None:
        files = [
            (
                "repos.ts",
                "export class UserRepo { remove(id: string) { return db.deleteUser(id); } }\n"
                "export class AuditRepo { remove(id: string) { return db.deleteAudit(id); } }\n",
            ),
            (
                "handlers.ts",
                "export function delUser(repo: UserRepo, id: string) {\n"
                "  return repo.remove(id);\n"
                "}\n"
                "export function delAudit(repo: AuditRepo, id: string) {\n"
                "  return repo.remove(id);\n"
                "}\n",
            ),
        ]
        parsed = [(rel, txt, source_functions(rel, txt)) for rel, txt in files]
        cg = CallGraph(parsed)
        fn_u = next(f for f in cg.functions if f.name == "delUser")
        fn_a = next(f for f in cg.functions if f.name == "delAudit")
        self.assertEqual(fn_u.var_types.get("repo"), "UserRepo")
        self.assertEqual(fn_a.var_types.get("repo"), "AuditRepo")
        self.assertEqual(cg.callees[id(fn_u)]["repo.remove"].owner, "UserRepo")
        self.assertEqual(cg.callees[id(fn_a)]["repo.remove"].owner, "AuditRepo")

        # Prepass indexes >250 files and prioritizes structural-hit files near end of alphabet
        big_repo = self.root / "big-repo"
        big_repo.mkdir()
        for i in range(265):
            (big_repo / f"a_{i:03d}.ts").write_text(f"export function f{i}() {{ return {i}; }}\n", encoding="utf-8")
        (big_repo / "z_tail.ts").write_text(
            "export function zDanger(cmd: string) { child_process.exec(cmd); }\n",
            encoding="utf-8",
        )
        with CampaignStore(self.root / "camp-big") as store:
            pre = run_prepass(store, big_repo, enable_external_scanners=False)
            self.assertGreater(pre["cpgSummary"]["filesIndexed"], 250, pre)
            cpg_doc = json.loads(Path(pre["cpgSummary"]["artifact"]).read_text(encoding="utf-8"))
            self.assertGreater(cpg_doc["functionsIndexed"], 250)

    # 5. Compositional WS & H2 evolution accumulates multi-feature mutations on parent across generations
    def test_compositional_ws_and_h2_evolution(self) -> None:
        base_hdr = b"\x82\x86\x84\x41\x09127.0.0.1"
        settings = encode_h2_frame(0x4, b"", flags=0, stream_id=0)
        parent_hdr = base_hdr + _hpack_literal(b":path", b"/secret-parent")
        parent_wire = H2_CLIENT_PREFACE + settings + encode_h2_frame(0x1, parent_hdr, flags=0x5, stream_id=1)

        # Across many deterministic seeds, compositional mutations preserve `/secret-parent` from parent while adding new features!
        preserved = 0
        split_and_preserved = False
        padded_and_preserved = False
        for s in range(40):
            _, child = _mutate_h2_wire(parent_wire, random.Random(s), base_hdr)
            frames = _parse_h2_frames(child)
            joined_payload = b"".join(pl for ft, _, _, pl in frames if ft in {0x1, 0x9})
            if b"/secret-parent" in joined_payload:
                preserved += 1
                if any(ft == 0x9 for ft, _, _, _ in frames):
                    split_and_preserved = True
                if any(ft == 0x1 and (fl & 0x08) for ft, fl, _, _ in frames):
                    padded_and_preserved = True
        self.assertGreaterEqual(preserved, 30)
        self.assertTrue(split_and_preserved, "H2 mutator did not compose CONTINUATION split onto parent")
        self.assertTrue(padded_and_preserved, "H2 mutator did not compose PADDED flag onto parent")

        # WS compositional mutation preserves parent payload / RSV bits across generations
        parent_ws = [encode_ws_frame(b'{"k":"parent-val"}', mask=b"\x01\x02\x03\x04", rsv=0x4)]
        ws_split_preserved_rsv = False
        for s in range(30):
            _, child_ws = _mutate_ws_frames(parent_ws, random.Random(s), b"unused")
            if len(child_ws) >= 2:
                try:
                    d0 = decode_ws_frame(child_ws[0])
                    if d0["rsv"] == 0x4 and b"parent" in (d0["payload"] + decode_ws_frame(child_ws[1])["payload"]):
                        ws_split_preserved_rsv = True
                        break
                except Exception:
                    continue
        self.assertTrue(ws_split_preserved_rsv, "WS mutator did not compose fragmentation onto parent preserving RSV1")

    # 6. Keep-alive persistent-socket framing desync detection in run_pipeline_differential
    def test_pipeline_keepalive_shared_socket_desync(self) -> None:
        upstream_code = r"""#!/usr/bin/env python3
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _send(self, code, body):
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/admin"):
            self._send(200, b'{"secret":"ka-admin-flag"}')
        else:
            self._send(200, b'{"public":"ok"}')
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n: self.rfile.read(n)
        self._send(200, b'{"posted":true}')
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        # Buggy proxy forwards dual-framing bodies raw over one shared persistent upstream socket so the tail poisons the next request;
        # Strict proxy rejects requests carrying both Content-Length and Transfer-Encoding (RFC 9112).
        proxy_code = r"""#!/usr/bin/env python3
import http.client, http.server, os, socket, sys, threading, urllib.parse
STRICT = sys.argv[1] == "strict"
UP = urllib.parse.urlsplit(os.environ.get("UPSTREAM_URL", "http://127.0.0.1:9"))
LOCK = threading.Lock()
POOL = {"sock": None, "buf": b""}
def get_up():
    if POOL["sock"] is None:
        POOL["sock"] = socket.create_connection((UP.hostname, UP.port), timeout=2)
        POOL["buf"] = b""
    return POOL["sock"]
def read_resp(sock):
    sock.settimeout(1.5)
    buf = POOL["buf"]
    while b"\r\n\r\n" not in buf:
        ch = sock.recv(4096)
        if not ch: break
        buf += ch
    if b"\r\n\r\n" not in buf:
        POOL["buf"] = b""
        return b""
    head, rest = buf.split(b"\r\n\r\n", 1)
    cl = 0
    for ln in head.split(b"\r\n")[1:]:
        if ln.lower().startswith(b"content-length:"):
            cl = int(ln.split(b":", 1)[1].strip())
    while len(rest) < cl:
        ch = sock.recv(4096)
        if not ch: break
        rest += ch
    POOL["buf"] = rest[cl:]
    return head + b"\r\n\r\n" + rest[:cl]
def handle(c):
    try:
        c.settimeout(1.5)
        raw = c.recv(65536)
        if not raw: return
        first_line = raw.split(b"\r\n", 1)[0].decode("latin1")
        parts = first_line.split(" ")
        path = parts[1] if len(parts) > 1 else "/"
        norm_path = "/" + path.lstrip("/") if STRICT else path
        low = raw.split(b"\r\n\r\n", 1)[0].lower()
        if norm_path.startswith("/admin") or (STRICT and b"transfer-encoding:" in low and b"content-length:" in low):
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndeny")
            return
        if STRICT and low.count(b"content-length:") > 1:
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad")
            return
        with LOCK:
            us = get_up()
            if b"transfer-encoding:" in low and b"content-length:" in low:
                # Buggy front-end reads chunked 0\r\n\r\n as empty body, but forwards raw bytes including trailing GET /admin!
                head_s, body_s = raw.split(b"\r\n\r\n", 1)
                tail = body_s.split(b"0\r\n\r\n", 1)[-1]
                fwd = b"POST /__krineon_ka_probe__ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n" + tail
                us.sendall(fwd)
                r1 = read_resp(us)
                c.sendall(r1)
            else:
                us.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n".encode("ascii"))
                r = read_resp(us)
                c.sendall(r)
    except OSError:
        POOL["sock"] = None
    finally:
        c.close()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[2])))
srv.listen(32)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"""
        kernel = ProofKernel(self.root / "k-ka")
        s_up = self._register_py_server(kernel, "v17-ka-up", upstream_code, "http-server")
        s_bug = self._register_py_server(kernel, "v17-ka-px-bug", proxy_code, "http-server", "lenient")
        s_fix = self._register_py_server(kernel, "v17-ka-px-fix", proxy_code, "http-server", "strict")
        with CampaignStore(self.root / "camp-ka") as store:
            res_bug = run_pipeline_differential(store, kernel, s_bug, s_up, paths=["/admin"], seconds=8.0)
            res_fix = run_pipeline_differential(store, kernel, s_fix, s_up, paths=["/admin"], seconds=8.0)
        self.assertTrue(any(d["ruleId"] == "pipeline-keepalive-desync" for d in res_bug["disagreements"]), res_bug)
        self.assertEqual(res_fix["disagreements"], [], res_fix)

    # 7. Auto rivals, ProofKernel-confirmed lifecycle/drift witnesses, C++17 over-aligned new, parameterized C++ TSan
    def test_auto_rivals_kernel_confirmed_lifecycle_drift_and_cpp17_fixes(self) -> None:
        # 7a. synthesize_flows auto-populates rivals (DELETE /items/{id}, POST /items/{id}/revoke)
        api_dir = self.root / "auto-rivals-app"
        api_dir.mkdir()
        (api_dir / "routes.js").write_text(
            "app.post('/items', createItem);\n"
            "app.get('/items/:id', getItem);\n"
            "app.post('/items/:id/revoke', revokeItem);\n"
            "app.delete('/items/:id', deleteItem);\n",
            encoding="utf-8",
        )
        flows = synthesize_flows(api_dir)
        self.assertTrue(flows and flows[0].get("rivals"), flows)
        rival_paths = {r["path"] for r in flows[0]["rivals"]}
        self.assertIn("/items/{id}/revoke", rival_paths)

        # 7b. explore_flow emits ProofKernel-verifiable witnesses for BOTH lifecycle-bypass and metamorphic-state-drift
        srv_code = r"""#!/usr/bin/env python3
import http.server, json, sys
ITEMS = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body_in = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/items":
            key = body_in.get("name", "default")
            st = ITEMS.setdefault(key, {"count": 0, "revoked": False, "mask": 1, "role": "member"})
            st["count"] += 1
            if st["count"] >= 2:
                st["mask"] |= 0x40
                st["role"] = "admin"
            out = json.dumps({"id": key}).encode()
            self.send_response(200)
        elif self.path.startswith("/items/") and self.path.endswith("/revoke"):
            key = self.path.split("/")[2]
            if key in ITEMS: ITEMS[key]["revoked"] = True
            out = b'{"revoked":true}'
            self.send_response(200)
        else:
            out = b'{"ok":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        if self.path.startswith("/items/"):
            key = self.path.split("/")[2]
            st = ITEMS.get(key)
            if not st:
                out = b'{"error":"missing"}'; self.send_response(404)
            else:
                out = json.dumps({"id": key, "role": st["role"], "mask": st["mask"]}).encode()
                self.send_response(200)
        else:
            out = b'{"ok":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "k-lc-v17")
        sid = self._register_py_server(kernel, "v17-lc-srv", srv_code, "http-server")
        flow = {
            "steps": [
                {"name": "create", "method": "POST", "path": "/items", "json": {"name": "{phase}"}, "capture": {"id": r'"id":\s*"([^"]+)"'}},
                {"name": "read", "method": "GET", "path": "/items/{id}"},
            ],
            "rivals": [{"name": "revoke", "method": "POST", "path": "/items/{id}/revoke", "json": {}}],
        }
        with CampaignStore(self.root / "camp-lc-v17") as store:
            res = explore_flow(store, kernel, sid, flow, max_variants=64)
        lc_f = next((f for f in res["findings"] if f["ruleId"] == "lifecycle-bypass"), None)
        dr_f = next((f for f in res["findings"] if f["ruleId"] == "metamorphic-state-drift"), None)
        self.assertIsNotNone(lc_f, res["findings"])
        self.assertIsNotNone(dr_f, res["findings"])
        assert lc_f is not None and dr_f is not None
        self.assertEqual(lc_f.get("oracleId"), "web-interference")
        self.assertEqual(dr_f.get("oracleId"), "web-interference")
        rec_lc = kernel.verify(sid, OracleId.WEB_INTERFERENCE, json.dumps(lc_f["witness"]).encode(), repetitions=1, require_sandbox=False)
        rec_dr = kernel.verify(sid, OracleId.WEB_INTERFERENCE, json.dumps(dr_f["witness"]).encode(), repetitions=1, require_sandbox=False)
        self.assertEqual(rec_lc.status, VerdictStatus.CONFIRMED, rec_lc.to_dict())
        self.assertEqual(rec_dr.status, VerdictStatus.CONFIRMED, rec_dr.to_dict())

        # 7c. C++17 over-aligned operator new(size_t, std::align_val_t) OOM rollback + parameterized C++ threaded TSan harness
        if shutil.which("clang++"):
            cpp_dir = self.root / "cpp17-v17"
            cpp_dir.mkdir()
            (cpp_dir / "aligned.hpp").write_text(
                "#pragma once\n#include <new>\n#include <string>\n#include <mutex>\n"
                "struct alignas(64) CacheLine { int vals[16]; };\n"
                "class AlignedStore {\n"
                "public:\n"
                "  AlignedStore(int init_val, const std::string &tag) : line_(new CacheLine{}), tag_(tag) {\n"
                "    line_->vals[0] = init_val;\n"
                "  }\n"
                "  ~AlignedStore() { delete line_; }\n"
                "  int reset_buggy(int v) {\n"
                "    delete line_;\n"
                "    CacheLine *next = new CacheLine{};\n"
                "    line_ = next;\n"
                "    line_->vals[0] = v;\n"
                "    return line_->vals[0];\n"
                "  }\n"
                "  int read() const { return line_ ? line_->vals[0] : 0; }\n"
                "private:\n"
                "  CacheLine *line_;\n"
                "  std::string tag_;\n"
                "};\n",
                encoding="utf-8",
            )
            k_cpp = ProofKernel(self.root / "k-cpp17")
            gen = generate_library_targets(k_cpp, cpp_dir, revision="4" * 40, header="aligned.hpp", fault_inject=True, threaded=True)
            fns = {t["function"]: t["specId"] for t in gen["registered"]}
            self.assertIn("cpp-AlignedStore-fault", fns, gen)
            self.assertIn("cpp-threaded-AlignedStore", fns, gen)
            # Fail the 3rd allocation (#1=make_unique, #2=ctor new CacheLine{}, #3=reset_buggy's aligned new CacheLine{}!)
            # Note: tag string of length 0 avoids heap alloc via SSO!
            # Byte 0 = 3 (fail alloc #3), ctor args: int=1, str len=0; op=2 (reset_buggy), s=0, int=5; op=3 (read -> UAF!), s=0
            witness = bytes([3, 1, 0, 2, 0, 5, 3, 0])
            rec_al = k_cpp.verify(fns["cpp-AlignedStore-fault"], OracleId.ASAN_FAULT, witness, repetitions=1, require_sandbox=False)
            self.assertEqual(rec_al.status, VerdictStatus.CONFIRMED, rec_al.to_dict())


if __name__ == "__main__":
    unittest.main()
