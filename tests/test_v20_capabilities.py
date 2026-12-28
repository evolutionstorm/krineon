"""v2.0 capability tests covering all 6 major architectural pillars:
1. Autonomous DAG Solver & Promoter: direct lead verification, CPG-bridged panic -> web-dos,
   and backward-chaining ChainDerivation synthesis + ProofKernel.verify_chain() subset ablation.
2. Test-Traffic Harvesting (LoopbackTrafficTap + trace-to-flow lifting) and AST DTO schema
   extraction (Pydantic, Zod, TS interfaces, Go json structs, GraphQL SDL).
3. Input-steered deterministic schedule fuzzing (KRINEON_SCHED_FUZZ pthread wrappers) and
   auto-loom concurrency model synthesis for Rust.
4. Recursive RecordDecl config/vtable synthesis, 4-tier N-tier handle DAGs, streaming-vs-bulk
   metamorphic C harnesses, rustdoc JSON macro/builder discovery, and Rust metamorphic targets.
5. Checksum-transparent fuzzing (relaxing CRC32 gate in temp copy) + automatic witness CRC32
   repair confirmed against the unmodified ProofKernel target.
6. Multi-service 4-tier stateful topologies (db -> cache -> worker -> app) with stale-cache
   authz, validator-vs-store Unicode normalization drift, and async worker consistency probes.
"""

from __future__ import annotations

import base64
import json
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery.budgeted_hunt import run_budgeted_hunt
from krineon.discovery.checksum_fuzz import detect_integrity_gates, repair_witness_checksums
from krineon.discovery.dag_solver import solve_and_promote_dag
from krineon.discovery.dto_schema import extract_dto_schemas, sample_from_dto
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.rust_fuzz import build_loom_model_tests, parse_rustdoc_json, prepare_rust_targets
from krineon.discovery.topology import probe_topology_consistency
from krineon.discovery.traffic_tap import harvest_flows_from_tests
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore


class V20CapabilitiesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _register_py_server(
        self,
        kernel: ProofKernel,
        spec_id: str,
        code: str,
        *argv: str,
        test_command: tuple[str, ...] = (),
    ) -> str:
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
            ingress=IngressSpec(kind="http-server", argv=(*argv, "{port}")),
            build_command=("sh", "-c", "cp {src}/srv.py {out}/target && chmod +x {out}/target"),
            test_command=test_command,
            benign_baseline=b'{"steps":[{"method":"GET","path":"/"}]}',
        )
        kernel.registry.register(spec)
        return spec_id

    # Pillar 1: Autonomous DAG Solver (direct promotion + CPG-bridged web-dos + backward-chaining verify_chain)
    def test_pillar1_dag_solver_direct_promotion_cpg_bridge_and_verify_chain(self) -> None:
        kernel = ProofKernel(self.root / "k-p1")
        # 1a. Direct explore_flow lead promotion -> Verdict + Primitive
        idor_srv = r"""#!/usr/bin/env python3
import http.server, json, sys
ITEMS = {}
NEXT = 1
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        global NEXT
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/items":
            iid = str(NEXT); NEXT += 1
            ITEMS[iid] = body.get("name", "x")
            out = json.dumps({"id": iid, "name": ITEMS[iid]}).encode()
            self.send_response(200)
        else:
            out = b'{"ok":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        if self.path.startswith("/items/"):
            iid = self.path.split("/")[2]
            if iid in ITEMS:
                out = json.dumps({"id": iid, "name": ITEMS[iid]}).encode(); self.send_response(200)
            else:
                out = b'{"err":"404"}'; self.send_response(404)
        else:
            out = b'{"ok":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        idor_sid = self._register_py_server(kernel, "v20-idor", idor_srv)
        flow = {
            "steps": [
                {"name": "create", "method": "POST", "path": "/items", "json": {"name": "{phase}"}, "capture": {"id": r'"id":\s*"([^"]+)"'}},
                {"name": "read", "method": "GET", "path": "/items/{id}"},
            ]
        }

        # 1b. CPG-bridged panic lead -> reachable HTTP /crash route -> web-dos confirmation
        crash_srv = r"""#!/usr/bin/env python3
import http.server, os, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        if self.path == "/crash" and b"BOOM" in body:
            os._exit(1)
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        crash_sid = self._register_py_server(kernel, "v20-crash-srv", crash_srv)
        crash_src = Path(kernel.registry.get(crash_sid).source_uri)
        (crash_src / "routes.js").write_text("app.post('/crash', handleCrash);\n", encoding="utf-8")

        # 1c. 2-link chain targets sharing workspace: stager writes stage.txt, runner executes canary when stage.txt holds nonce
        stager_src = self.root / "src-stager"
        stager_src.mkdir()
        (stager_src / "stager.py").write_text(
            "#!/usr/bin/env python3\nimport pathlib, sys\n"
            "data = sys.stdin.read()\n"
            "if data.startswith('STAGE:'):\n"
            "    pathlib.Path('stage.txt').write_text(data[6:].strip(), encoding='utf-8')\n"
            "print('ok')\n",
            encoding="utf-8",
        )
        (stager_src / "stager.py").chmod(0o755)
        runner_src = self.root / "src-runner"
        runner_src.mkdir()
        (runner_src / "runner.py").write_text(
            "#!/usr/bin/env python3\nimport pathlib, subprocess, sys\n"
            "cmd = sys.stdin.read().strip()\n"
            "if cmd.startswith('EXEC:') and pathlib.Path('stage.txt').is_file():\n"
            "    token = pathlib.Path('stage.txt').read_text(encoding='utf-8').strip()\n"
            "    if token and token == cmd[5:].strip():\n"
            "        subprocess.run([token], check=False)\n"
            "print('done')\n",
            encoding="utf-8",
        )
        (runner_src / "runner.py").chmod(0o755)
        kernel.registry.register(
            TargetSpec(
                spec_id="v20-stager",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(stager_src),
                revision="b" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("sh", "-c", "cp {src}/stager.py {out}/target && chmod +x {out}/target"),
                benign_baseline=b"noop\n",
            )
        )
        kernel.registry.register(
            TargetSpec(
                spec_id="v20-runner",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(runner_src),
                revision="c" * 40,
                ingress=IngressSpec(kind="stdin"),
                build_command=("sh", "-c", "cp {src}/runner.py {out}/target && chmod +x {out}/target"),
                benign_baseline=b"noop\n",
            )
        )

        with CampaignStore(self.root / "camp-p1") as store:
            # Run explore_flow -> persists LEAD-* with oracleId + witness into DAG
            ef = explore_flow(store, kernel, idor_sid, flow, max_variants=32)
            self.assertTrue(any(f.get("oracleId") == "web-state-leak" for f in ef["findings"]), ef)

            # Write unified prepass CPG linking handleCrash -> innerParser
            cpg_dir = store.root / "cpg"
            cpg_dir.mkdir(parents=True, exist_ok=True)
            (cpg_dir / "prepass-cpg.json").write_text(
                json.dumps({"edges": [["handleCrash", "innerParser"]], "dataflowSlices": []}),
                encoding="utf-8",
            )
            boom_sha = store.put_blob(b"BOOM")
            store.upsert_node(
                "LEAD-RUST-PANIC-1",
                "lead",
                fingerprint="fp-panic-1",
                payload={"ruleId": "rust-fuzz-panic", "function": "crate::innerParser", "priority": 85},
                blob_sha256=boom_sha,
            )

            # Seed 2 chainable leads with requires/produces capabilities
            w1_sha = store.put_blob(b"STAGE:{krineonCanaryBin}\n")
            store.upsert_node(
                "LEAD-CHAIN-STAGE",
                "lead",
                fingerprint="fp-chain-stage",
                payload={
                    "ruleId": "staged-file-write",
                    "specId": "v20-stager",
                    "produces": ["file-write:/stage"],
                    "priority": 80,
                },
                blob_sha256=w1_sha,
            )
            w2_sha = store.put_blob(b"EXEC:{krineonCanaryBin}\n")
            store.upsert_node(
                "LEAD-CHAIN-EXEC",
                "lead",
                fingerprint="fp-chain-exec",
                payload={
                    "ruleId": "staged-exec",
                    "specId": "v20-runner",
                    "oracleId": "native-command-exec",
                    "requires": ["file-write:/stage"],
                    "produces": ["code-exec"],
                    "priority": 95,
                },
                blob_sha256=w2_sha,
            )

            solved = solve_and_promote_dag(store, kernel, repetitions=2, require_sandbox=False)
            self.assertTrue(
                any(v["specId"] == idor_sid and v["oracleId"] == "web-state-leak" for v in solved["promotedVerdicts"]),
                solved,
            )
            self.assertTrue(
                any(v["specId"] == crash_sid and v["oracleId"] == "web-dos" for v in solved["cpgBridgedVerdicts"]),
                solved,
            )
            self.assertTrue(solved["primitivesRecorded"], solved)
            self.assertTrue(
                any(c["terminalOracle"] == "native-command-exec" for c in solved["confirmedChains"]),
                solved,
            )

    # Pillar 2: AST DTO Schema Extraction (Pydantic/Zod/TS/Go/GraphQL) & Loopback Traffic Tap Flow Lifting
    def test_pillar2_traffic_tap_lifting_and_ast_dto_schema_extraction(self) -> None:
        dto_repo = self.root / "dto-repo"
        dto_repo.mkdir()
        (dto_repo / "models.py").write_text(
            "from pydantic import BaseModel, Field\nfrom typing import Literal\n"
            "class OrderCreate(BaseModel):\n"
            "    customer_email: str\n"
            "    quantity: int = Field(gt=0)\n"
            '    tier: Literal["standard", "express"]\n'
            "@app.post('/orders')\n"
            "def create_order(body: OrderCreate): pass\n"
            "@app.get('/orders/{id}')\n"
            "def get_order(id: str): pass\n",
            encoding="utf-8",
        )
        (dto_repo / "schemas.ts").write_text(
            "export const UserCreateSchema = z.object({\n"
            "  email: z.string().email(),\n"
            "  password: z.string().min(12),\n"
            "  seats: z.number().int().positive(),\n"
            "});\n"
            "export interface OrgInput { orgSlug: string; active: boolean; }\n",
            encoding="utf-8",
        )
        (dto_repo / "types.go").write_text(
            'package api\ntype BillingReq struct {\n'
            '  AccountEmail string `json:"account_email" validate:"required,email"`\n'
            '  AmountCents int64 `json:"amount_cents" validate:"gt=0"`\n'
            "}\n",
            encoding="utf-8",
        )
        (dto_repo / "schema.graphql").write_text(
            "input CreateWidgetInput {\n  title: String!\n  count: Int!\n}\n",
            encoding="utf-8",
        )
        schemas = extract_dto_schemas(dto_repo)
        self.assertIn("OrderCreate", schemas)
        self.assertIn("UserCreateSchema", schemas)
        self.assertIn("OrgInput", schemas)
        self.assertIn("BillingReq", schemas)
        self.assertIn("CreateWidgetInput", schemas)
        order_sample = sample_from_dto(schemas, "OrderCreate")
        self.assertEqual(order_sample["tier"], "standard")
        self.assertGreater(order_sample["quantity"], 0)
        self.assertIn("@krineon.test", order_sample["customer_email"])
        flows = synthesize_flows(dto_repo)
        self.assertTrue(flows, flows)
        create_step = next(s for s in flows[0]["steps"] if s["path"] == "/orders")
        self.assertEqual(create_step["json"]["tier"], "standard")

        # 2b. LoopbackTrafficTap records integration tests and lifts to parameterized multi-actor flow.json
        app_code = r"""#!/usr/bin/env python3
import http.server, json, sys
ORDERS = {}
class H(http.server.BaseHTTPRequestHandler):
    def _reply(self, code, obj):
        out = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/login":
            self._reply(200, {"token": f"tok-{body.get('user', 'u')}"})
        elif self.path == "/orders":
            if not self.headers.get("Authorization", "").startswith("Bearer "):
                self._reply(401, {"err": "auth"}); return
            oid = "ord-9001"
            ORDERS[oid] = body.get("title", "t")
            self._reply(200, {"order_id": oid, "title": ORDERS[oid]})
        else:
            self._reply(200, {"ok": True})
    def do_GET(self):
        if self.path.startswith("/orders/"):
            oid = self.path.split("/")[2]
            self._reply(200, {"order_id": oid, "title": ORDERS.get(oid, "")})
        else:
            self._reply(200, {"ok": True})
    def do_DELETE(self):
        if self.path.startswith("/orders/"):
            ORDERS.pop(self.path.split("/")[2], None)
            self._reply(200, {"deleted": True})
        else:
            self._reply(404, {"err": "no"})
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        test_client = self.root / "run_int_tests.py"
        test_client.write_text(
            "import json, os, urllib.request\n"
            "base = os.environ['TEST_BASE_URL']\n"
            "def call(m, p, body=None, hdr=None):\n"
            "    req = urllib.request.Request(base + p, data=(json.dumps(body).encode() if body is not None else None), headers={**(hdr or {}), 'Content-Type': 'application/json'}, method=m)\n"
            "    with urllib.request.urlopen(req) as r: return json.loads(r.read().decode())\n"
            "tok = call('POST', '/login', {'user': 'alice'})['token']\n"
            "h1 = {'Authorization': 'Bearer ' + tok}\n"
            "oid = call('POST', '/orders', {'title': 'alice-widget'}, h1)['order_id']\n"
            "call('GET', f'/orders/{oid}', hdr=h1)\n"
            "call('DELETE', f'/orders/{oid}', hdr=h1)\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-tap")
        sid = self._register_py_server(kernel, "v20-tap-app", app_code, test_command=(sys.executable, str(test_client)))
        spec = kernel.registry.get(sid)
        harvested = harvest_flows_from_tests(self.root, spec.test_command, server_spec=spec, kernel=kernel)
        self.assertTrue(harvested["ok"], harvested)
        self.assertGreaterEqual(harvested["exchanges"], 4)
        self.assertTrue(harvested["flows"], harvested)
        lifted = harvested["flows"][0]
        self.assertTrue(any("capture" in s and "token" in s["capture"] for s in lifted["steps"]), lifted)
        self.assertTrue(any("{order_id}" in s["path"] for s in lifted["steps"]), lifted)
        self.assertTrue(lifted.get("rivals"), lifted)

    # Pillar 3: Input-Steered KRINEON_SCHED_FUZZ Pthread Wrappers + Rust Auto-Loom Synthesis
    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_pillar3_sched_fuzz_pthread_wrappers_and_rust_loom_synthesis(self) -> None:
        lib = self.root / "sched-lib"
        lib.mkdir()
        (lib / "race_api.h").write_text(
            "#pragma once\n"
            "typedef struct RaceBox RaceBox;\n"
            "RaceBox *race_box_new(void);\n"
            "void race_box_free(RaceBox *b);\n"
            "void race_box_bump(RaceBox *b, int v);\n"
            "int race_box_read(RaceBox *b);\n",
            encoding="utf-8",
        )
        (lib / "race_api.c").write_text(
            '#include "race_api.h"\n#include <pthread.h>\n#include <stdlib.h>\n'
            "struct RaceBox { pthread_mutex_t mu; int shared_val; int locked_val; };\n"
            "RaceBox *race_box_new(void) {\n"
            "    RaceBox *b = (RaceBox *)calloc(1, sizeof(*b));\n"
            "    if (b) pthread_mutex_init(&b->mu, NULL);\n"
            "    return b;\n"
            "}\n"
            "void race_box_free(RaceBox *b) { if (!b) return; pthread_mutex_destroy(&b->mu); free(b); }\n"
            "void race_box_bump(RaceBox *b, int v) {\n"
            "    if (!b) return;\n"
            "    pthread_mutex_lock(&b->mu);\n"
            "    b->locked_val += v;\n"
            "    pthread_mutex_unlock(&b->mu);\n"
            "    /* Unlocked write right after unlock: deterministic schedule yield exposes the race! */\n"
            "    b->shared_val += v;\n"
            "}\n"
            "int race_box_read(RaceBox *b) {\n"
            "    if (!b) return 0;\n"
            "    pthread_mutex_lock(&b->mu);\n"
            "    int x = b->locked_val;\n"
            "    pthread_mutex_unlock(&b->mu);\n"
            "    return x + b->shared_val;\n"
            "}\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-sched")
        gen = generate_library_targets(kernel, lib, revision="3" * 40, header="race_api.h", sched_fuzz=True)
        sched_sid = next((t["specId"] for t in gen["registered"] if t["function"].endswith("-sched")), None)
        self.assertIsNotNone(sched_sid, gen)
        assert sched_sid is not None
        spec = kernel.registry.get(sched_sid)
        joined = " ".join(spec.build_command)
        self.assertIn("-DKRINEON_SCHED_FUZZ", joined)
        self.assertIn("-Wl,--wrap=pthread_mutex_lock", joined)
        self.assertIn("-Wl,--wrap=pthread_rwlock_wrlock", joined)
        self.assertIn("-Wl,--wrap=pthread_cond_wait", joined)
        # Schedule header: 1 rule (tid_mask=0x01, pc_bucket=0xFF wildcard, yields=4) + concurrent bump ops on both threads
        witness = bytes([1, 0x01, 0xFF, 4] + [0, 1] * 32)
        rec = kernel.verify(sched_sid, OracleId.ASAN_FAULT, witness, repetitions=1, require_sandbox=False)
        self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.to_dict())

        # 3b. Rust auto-loom synthesis for Atomic*/Mutex types
        rs_src = (
            "use std::sync::atomic::{AtomicUsize, Ordering};\n"
            "pub struct LockFreeCounter { n: AtomicUsize }\n"
            "impl LockFreeCounter {\n"
            "    pub fn new() -> Self { Self { n: AtomicUsize::new(0) } }\n"
            "    pub fn inc(&self) -> usize { self.n.fetch_add(1, Ordering::Relaxed) }\n"
            "    pub fn get(&self) -> usize { self.n.load(Ordering::Relaxed) }\n"
            "}\n"
        )
        loom_tests = build_loom_model_tests("demo_atomic", rs_src, "demo_atomic")
        self.assertEqual(len(loom_tests), 1, loom_tests)
        self.assertIn("loom::model", loom_tests[0][1])
        self.assertIn("LockFreeCounter::new()", loom_tests[0][1])

    # Pillar 4: Recursive RecordDecl/Vtable Synthesis, 4-Tier N-Tier DAG, Streaming Metamorphic Oracle, & Rustdoc JSON
    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_pillar4_record_vtable_ntier_dag_rustdoc_json_and_metamorphic(self) -> None:
        # 4a + 4c: Config+Vtable struct constructor + Streaming-vs-Bulk metamorphic bug
        slib = self.root / "stream-vtable-lib"
        slib.mkdir()
        (slib / "codec_stream.h").write_text(
            "#pragma once\n#include <stddef.h>\n"
            "typedef struct CodecLimits { int max_depth; int strict; } CodecLimits;\n"
            "typedef struct CodecConfig {\n"
            "    CodecLimits limits;\n"
            "    void *(*alloc_fn)(size_t);\n"
            "    void (*free_fn)(void *);\n"
            "    int (*on_warn)(int);\n"
            "} CodecConfig;\n"
            "typedef struct StreamDec StreamDec;\n"
            "StreamDec *stream_dec_new(const CodecConfig *cfg);\n"
            "void stream_dec_free(StreamDec *d);\n"
            "int stream_dec_feed(StreamDec *d, const unsigned char *buf, size_t len);\n"
            "int stream_dec_finish(StreamDec *d);\n",
            encoding="utf-8",
        )
        (slib / "codec_stream.c").write_text(
            '#include "codec_stream.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "struct StreamDec { int hits; void *(*alloc_fn)(size_t); void (*free_fn)(void *); };\n"
            "StreamDec *stream_dec_new(const CodecConfig *cfg) {\n"
            "    if (!cfg || !cfg->alloc_fn || !cfg->free_fn) return NULL;\n"
            "    StreamDec *d = (StreamDec *)cfg->alloc_fn(sizeof(*d));\n"
            "    if (!d) return NULL;\n"
            "    d->hits = 0; d->alloc_fn = cfg->alloc_fn; d->free_fn = cfg->free_fn;\n"
            "    if (cfg->on_warn) cfg->on_warn(cfg->limits.max_depth);\n"
            "    return d;\n"
            "}\n"
            "void stream_dec_free(StreamDec *d) { if (d) d->free_fn(d); }\n"
            "int stream_dec_feed(StreamDec *d, const unsigned char *buf, size_t len) {\n"
            "    if (!d || !buf) return -1;\n"
            "    /* Bug: looks for 'XY' only inside the current chunk, missing split-chunk boundary! */\n"
            "    for (size_t i = 0; i + 1 < len; i++) if (buf[i] == 'X' && buf[i+1] == 'Y') d->hits++;\n"
            "    return 0;\n"
            "}\n"
            "int stream_dec_finish(StreamDec *d) { return d ? d->hits : 0; }\n",
            encoding="utf-8",
        )
        kernel = ProofKernel(self.root / "k-p4")
        gen = generate_library_targets(kernel, slib, revision="4" * 40, header="codec_stream.h")
        fns = {t["function"]: t["specId"] for t in gen["registered"]}
        self.assertIn("sequence-StreamDec", fns, gen)
        self.assertIn("metamorphic-stream-StreamDec", fns, gen)
        # Byte 0 = 0 -> step_sz = 1 byte! Bulk sees "XY" (hits=1), 1-byte streaming misses it (hits=0) -> ASAN_FAULT trap!
        rec_meta = kernel.verify(fns["metamorphic-stream-StreamDec"], OracleId.ASAN_FAULT, b"\x00XY", repetitions=1, require_sandbox=False)
        self.assertEqual(rec_meta.status, VerdictStatus.CONFIRMED, rec_meta.to_dict())

        # 4b. 4-Tier N-tier Handle DAG (Ctx -> Conn -> Session -> Stream)
        nlib = self.root / "ntier-lib"
        nlib.mkdir()
        (nlib / "stack4.h").write_text(
            "#pragma once\n"
            "typedef struct Ctx Ctx; typedef struct Conn Conn; typedef struct Sess Sess; typedef struct Stream Stream;\n"
            "Ctx *ctx_new(void); void ctx_free(Ctx *c);\n"
            "Conn *ctx_open_conn(Ctx *c); void conn_free(Conn *cn);\n"
            "Sess *conn_open_sess(Conn *cn); void sess_free(Sess *s);\n"
            "Stream *sess_open_stream(Sess *s); void stream_free(Stream *st);\n"
            "int stream_ping(Stream *st);\n",
            encoding="utf-8",
        )
        (nlib / "stack4.c").write_text(
            '#include "stack4.h"\n#include <stdlib.h>\n'
            "struct Ctx { int a; }; struct Conn { int a; }; struct Sess { int a; }; struct Stream { int a; };\n"
            "Ctx *ctx_new(void) { return (Ctx *)calloc(1, sizeof(Ctx)); }\n"
            "void ctx_free(Ctx *c) { free(c); }\n"
            "Conn *ctx_open_conn(Ctx *c) { return c ? (Conn *)calloc(1, sizeof(Conn)) : NULL; }\n"
            "void conn_free(Conn *cn) { free(cn); }\n"
            "Sess *conn_open_sess(Conn *cn) { return cn ? (Sess *)calloc(1, sizeof(Sess)) : NULL; }\n"
            "void sess_free(Sess *s) { free(s); }\n"
            "Stream *sess_open_stream(Sess *s) { return s ? (Stream *)calloc(1, sizeof(Stream)) : NULL; }\n"
            "void stream_free(Stream *st) { free(st); }\n"
            "int stream_ping(Stream *st) { return st ? st->a : 0; }\n",
            encoding="utf-8",
        )
        gen4 = generate_library_targets(kernel, nlib, revision="4" * 40, header="stack4.h")
        fns4 = {t["function"]: t["specId"] for t in gen4["registered"]}
        self.assertIn("ntier-Ctx-to-Stream", fns4, gen4)

        # 4d. Rustdoc JSON macro/builder discovery + Rust streaming & Clone/Serde metamorphic targets
        fake_rustdoc = {
            "index": {
                "1": {
                    "visibility": "public",
                    "name": "macro_generated_decode",
                    "inner": {
                        "function": {
                            "sig": {
                                "inputs": [
                                    ["buf", {"borrowed_ref": {"is_mutable": False, "type": {"slice": {"primitive": "u8"}}}}]
                                ]
                            }
                        }
                    },
                },
                "2": {"visibility": "public", "name": "QueryBuilder", "inner": {"struct": {"impls": ["3"]}}},
                "3": {"visibility": "public", "inner": {"impl": {"trait": None, "items": ["4", "5", "6"]}}},
                "4": {"visibility": "public", "name": "new", "inner": {"function": {"sig": {"inputs": [], "output": {"generic": "Self"}}}}},
                "5": {
                    "visibility": "public",
                    "name": "with_limit",
                    "inner": {
                        "function": {
                            "sig": {
                                "inputs": [["self", {"generic": "Self"}], ["n", {"primitive": "u32"}]],
                                "output": {"generic": "Self"},
                            }
                        }
                    },
                },
                "6": {
                    "visibility": "public",
                    "name": "parse",
                    "inner": {
                        "function": {
                            "sig": {
                                "inputs": [
                                    ["self", {"borrowed_ref": {"is_mutable": False, "type": {"generic": "Self"}}}],
                                    ["data", {"borrowed_ref": {"is_mutable": False, "type": {"slice": {"primitive": "u8"}}}}],
                                ],
                                "output": {"primitive": "usize"},
                            }
                        }
                    },
                },
            }
        }
        rd_targets = parse_rustdoc_json(fake_rustdoc, "demo_crate")
        rd_labels = {lbl for lbl, _, _, _ in rd_targets}
        self.assertIn("rd_macro_generated_decode", rd_labels)
        self.assertIn("rd_QueryBuilder_builder", rd_labels)

        rs_crate = self.root / "rs-meta"
        (rs_crate / "src").mkdir(parents=True)
        (rs_crate / "Cargo.toml").write_text('[package]\nname = "rs_meta"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (rs_crate / "src" / "lib.rs").write_text(
            "#[derive(Clone, PartialEq, Debug)]\n"
            "pub struct RingHash { acc: u32 }\n"
            "impl RingHash {\n"
            "    pub fn new() -> Self { Self { acc: 0 } }\n"
            "    pub fn update(&mut self, data: &[u8]) { for &b in data { self.acc = self.acc.wrapping_add(b as u32); } }\n"
            "    pub fn finish(&self) -> u32 { self.acc }\n"
            "    pub fn to_bytes(&self) -> Vec<u8> { self.acc.to_le_bytes().to_vec() }\n"
            "    pub fn from_bytes(raw: &[u8]) -> Result<Self, ()> { if raw.len() == 4 { Ok(Self { acc: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) }) } else { Err(()) } }\n"
            "}\n",
            encoding="utf-8",
        )
        rtargets = prepare_rust_targets(rs_crate)
        rnames = {t.name for t in rtargets}
        self.assertTrue(any("stream_metamorphic" in n for n in rnames), rnames)
        self.assertTrue(any("serde_metamorphic" in n for n in rnames), rnames)

    # Pillar 5: Checksum-Transparent Fuzzing + Automatic CRC32 Witness Repair -> Unmodified ProofKernel Confirmation
    @unittest.skipUnless(shutil.which("clang") and shutil.which("clang++"), "clang/clang++ required")
    def test_pillar5_checksum_transparent_fuzzing_and_witness_repair(self) -> None:
        src = self.root / "crc-gated"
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
            "    if (memcmp(buf, \"DEEPCR\", 6) == 0) {\n"
            "        char *p = (char *)malloc(4); free(p); return p[0];\n"
            "    }\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        gates = detect_integrity_gates(src)
        self.assertTrue(gates, gates)
        # Verify repair_witness_checksums repairs a raw payload with bogus trailing CRC32
        repaired = repair_witness_checksums(b"DEEPCR\x00\x00\x00\x00")
        self.assertTrue(len(repaired) >= 4)

        kernel = ProofKernel(self.root / "k-p5")
        spec = TargetSpec(
            spec_id="v20-crc-gated",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="5" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=("clang", "-O1", "-g", "-fsanitize=address", "{src}/main.c", "-o", "{out}/target"),
            benign_baseline=b"hello\x00\x00\x00\x00\x00",
        )
        kernel.registry.register(spec)
        with CampaignStore(self.root / "camp-p5") as store:
            res = run_budgeted_hunt(
                store,
                kernel,
                ["v20-crc-gated"],
                oracle_id=OracleId.ASAN_FAULT,
                budget_minutes=0.15,
                max_rounds=1,
                require_sandbox=False,
                engine="libfuzzer",
                auto_solve=False,
            )
        # Unmodified ProofKernel MUST confirm the CRC32-repaired witness!
        self.assertTrue(res["confirmedVerdicts"], res)

    # Pillar 6: Multi-Service 4-Tier Stateful Topology (db -> cache -> worker -> app) Consistency Probes
    def test_pillar6_multi_service_topology_consistency_probes(self) -> None:
        # Tier 1: Authoritative DB store (supports revocation, NFKC collation normalization, and job queue)
        db_code = r"""#!/usr/bin/env python3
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
        elif self.path == "/jobs":
            self._send(200, {"jobs": list(JOBS)})
        elif self.path == "/exports":
            self._send(200, {"items": list(PROCESSED)})
        else:
            self._send(200, {"ok": True})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/revoke/alice":
            USERS["alice"]["active"] = False
            self._send(200, {"revoked": True})
        elif self.path == "/users":
            # DB collation normalizes fullwidth NFKC characters back to ASCII!
            norm = unicodedata.normalize("NFKC", str(body.get("username", ""))).strip().lower()
            self._send(200, {"resolvedUser": norm, "role": "superuser" if norm == "admin" else "member"})
        elif self.path == "/jobs":
            JOBS.append(body.get("payload", ""))
            self._send(200, {"queued": True})
        elif self.path == "/processed":
            PROCESSED.append(body.get("payload", ""))
            self._send(200, {"stored": True})
        else:
            self._send(200, {"ok": True})
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        # Tier 2: Cache tier (caches /entitlement/alice forever without DB invalidation!)
        cache_code = r"""#!/usr/bin/env python3
import http.server, json, os, sys, urllib.request
DB = os.environ["SERVICE_DB_URL"]
CACHE = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/entitlement/"):
            if self.path not in CACHE:
                with urllib.request.urlopen(DB + self.path) as r:
                    CACHE[self.path] = (r.status, r.read())
            code, raw = CACHE[self.path]
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        else:
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        # Tier 3: Async Background Worker (polls DB /jobs and copies into /processed)
        worker_code = r"""#!/usr/bin/env python3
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
        except Exception:
            pass
        time.sleep(0.05)
threading.Thread(target=poll, daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        # Tier 4: App Gateway (reads entitlements via Cache, validates literal 'admin' without NFKC before DB, writes jobs to DB)
        app_code = r"""#!/usr/bin/env python3
import http.server, json, os, sys, urllib.request
DB = os.environ["SERVICE_DB_URL"]
CACHE = os.environ["SERVICE_CACHE_URL"]
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, raw):
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/api/entitlement":
            with urllib.request.urlopen(CACHE + "/entitlement/alice") as r:
                self._send(r.status, r.read())
        elif self.path == "/admin/export":
            with urllib.request.urlopen(DB + "/exports") as r:
                self._send(r.status, r.read())
        else:
            self._send(200, b'{"ok":true}')
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        if self.path == "/api/register":
            # Gateway checks exact literal string 'admin' only (no NFKC!)
            if body.get("username") == "admin":
                self._send(403, b'{"error":"reserved"}'); return
            req = urllib.request.Request(DB + "/users", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as r:
                self._send(r.status, r.read())
        elif self.path == "/api/submit":
            req = urllib.request.Request(DB + "/jobs", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req) as r:
                self._send(r.status, r.read())
        else:
            self._send(200, b'{"ok":true}')
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""
        kernel = ProofKernel(self.root / "k-p6")
        s_db = self._register_py_server(kernel, "v20-topo-db", db_code)
        s_cache = self._register_py_server(kernel, "v20-topo-cache", cache_code)
        s_worker = self._register_py_server(kernel, "v20-topo-worker", worker_code)
        s_app = self._register_py_server(kernel, "v20-topo-app", app_code)

        topo_doc = {
            "entryService": "app",
            "storeService": "db",
            "services": [
                {"name": "db", "specId": s_db},
                {"name": "cache", "specId": s_cache, "dependsOn": ["db"]},
                {"name": "worker", "specId": s_worker, "dependsOn": ["db"]},
                {"name": "app", "specId": s_app, "dependsOn": ["db", "cache", "worker"]},
            ],
            "checks": {
                "staleCache": {
                    "readService": "app",
                    "revokeService": "db",
                    "readStep": {"method": "GET", "path": "/api/entitlement"},
                    "revokeStep": {"method": "POST", "path": "/revoke/alice", "json": {}},
                },
                "normalization": {
                    "service": "app",
                    "reservedValue": "admin",
                    "field": "username",
                    "submitStep": {"method": "POST", "path": "/api/register", "json": {}},
                },
                "asyncWorker": {
                    "writeService": "app",
                    "consumeService": "app",
                    "writeStep": {"method": "POST", "path": "/api/submit", "json": {"payload": "{canary}"}},
                    "consumeStep": {"method": "GET", "path": "/admin/export"},
                },
            },
        }
        with CampaignStore(self.root / "camp-p6") as store:
            res = probe_topology_consistency(store, kernel, topo_doc)
        self.assertEqual(res["servicesBooted"], ["db", "cache", "worker", "app"])
        rules = {f["ruleId"] for f in res["findings"]}
        self.assertIn("topology-stale-cache-authz", rules, res)
        self.assertIn("topology-normalization-drift", rules, res)
        self.assertIn("topology-second-order-worker", rules, res)


if __name__ == "__main__":
    unittest.main()
