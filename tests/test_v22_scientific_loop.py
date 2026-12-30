"""End-to-end verification tests for Krineon's Scientific Investigation Loop (P0-1..P0-4 & P1-1..P1-5)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from krineon.cli import build_parser, main as cli_main
from krineon.discovery.budgeted_hunt import run_budgeted_hunt
from krineon.discovery.flows import explore_flow, synthesize_flows
from krineon.discovery.hypotheses import list_hypotheses, record_hypothesis, run_experiment
from krineon.discovery.prepass import list_questions, run_prepass
from krineon.discovery.probe import run_probe
from krineon.discovery.semantic import run_differential
from krineon.discovery.surfaces import depth_report, discover_surfaces, finish_campaign, seed_ledger
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.runtime.trace import trace_report
from krineon.store import CampaignStore
from krineon.store.coverage import audit_ledger, build_challenge_packet, mark_cells
from krineon.store.lifecycle import record_review

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@krineon.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Krineon Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


def _has_clang_cov() -> bool:
    return bool(shutil.which("clang") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"))


class ScientificLoopV22Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v22-")
        self.root = Path(self._tmp.name)
        self.campaign = self.root / "campaign"
        self.store = CampaignStore(self.campaign)
        self.kernel = ProofKernel(self.campaign)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # P0-1: Ban prose-only clean marks, require --guard, CPG-gate waivers
    # ------------------------------------------------------------------
    def test_p0_1_ban_prose_clean_require_guard_and_cpg_gated_waivers(self) -> None:
        src = self.root / "c-sql-repo"
        (src / "src").mkdir(parents=True)
        (src / "src" / "parser.c").write_text(
            textwrap.dedent(
                """\
                #include <stddef.h>
                #include <stdint.h>
                #include <pthread.h>

                static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

                int parse_frame(const uint8_t *buf, size_t len) {
                    if (!buf || len < 4) return -1;
                    if (len > 64) return -2;
                    pthread_mutex_lock(&g_mu);
                    int out = (int)buf[0] + (int)buf[1];
                    pthread_mutex_unlock(&g_mu);
                    return out;
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "src" / "query.py").write_text(
            textwrap.dedent(
                """\
                def parse_query(cursor, uid):
                    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)

        ledger = audit_ledger(self.store, src)
        parser_cells = [c for c in ledger["items"] if c["filePath"] == "src/parser.c" and c["bugClass"] == "memory-safety"]
        self.assertTrue(parser_cells, "P0-2 should have seeded src/parser.c as a parser surface")
        surf_id = parser_cells[0]["surfaceId"]

        # 1. Plain prose/markdown blob MUST be refused on stateful surface
        note_blob = self.store.put_blob(b"# Looked safe by visual inspection\n")
        with self.assertRaisesRegex(ValueError, "executable dynamic evidence"):
            mark_cells(
                self.store,
                surfaces=[surf_id],
                bug_classes=["memory-safety"],
                status="clean",
                actor="agent-a",
                notes="looks fine",
                evidence=[note_blob],
                guards=["src/parser.c:8-9"],
                source_root=src,
            )

        # 2. origin='auto-smoke' dynamic node MUST be refused for clean on stateful surface
        self.store.upsert_node(
            "OBS-HUNT-smoke0001",
            "observation",
            fingerprint="smoke0001",
            payload={
                "category": "hunt_run",
                "origin": "auto-smoke",
                "specId": "auto-1",
                "coveredFiles": {"src/parser.c": 55.0},
            },
        )
        with self.assertRaisesRegex(ValueError, "auto-smoke"):
            mark_cells(
                self.store,
                surfaces=[surf_id],
                bug_classes=["memory-safety"],
                status="clean",
                actor="agent-a",
                notes="auto smoke passed",
                evidence=["OBS-HUNT-smoke0001"],
                guards=["src/parser.c:8-9"],
                source_root=src,
            )

        # 3. Real bespoke dynamic evidence WITHOUT --guard MUST be refused
        self.store.upsert_node(
            "PRB-bespoke0001",
            "probe",
            fingerprint="bespoke0001",
            payload={
                "origin": "ai-bespoke",
                "executedLines": {"src/parser.c": [7, 8, 9, 10, 11, 12, 13]},
            },
        )
        with self.assertRaisesRegex(ValueError, "--guard"):
            mark_cells(
                self.store,
                surfaces=[surf_id],
                bug_classes=["memory-safety"],
                status="clean",
                actor="agent-a",
                notes="probed bounds",
                evidence=["PRB-bespoke0001"],
                guards=[],
                source_root=src,
            )

        # 4. Bespoke dynamic evidence + --guard succeeds, and editing the guard auto-reopens the cell
        res = mark_cells(
            self.store,
            surfaces=[surf_id],
            bug_classes=["memory-safety"],
            status="clean",
            actor="agent-a",
            notes="verified bounds guard dynamically",
            evidence=["PRB-bespoke0001"],
            guards=["src/parser.c:8-9"],
            source_root=src,
        )
        self.assertEqual(res[0]["status"], "clean")
        aud1 = audit_ledger(self.store, src)
        c1 = next(c for c in aud1["items"] if c["cellId"] == res[0]["cellId"])
        self.assertEqual(c1["status"], "clean")
        self.assertTrue(c1["guards"][0]["snippetSha256"])

        # Modify the guard line -> cell must automatically reopen to untested
        pfile = src / "src" / "parser.c"
        pfile.write_text(pfile.read_text(encoding="utf-8").replace("len > 64", "len > 4096"), encoding="utf-8")
        aud2 = audit_ledger(self.store, src)
        c2 = next(c for c in aud2["items"] if c["cellId"] == res[0]["cellId"])
        self.assertEqual(c2["status"], "untested")
        self.assertIn("changed", c2.get("reopened", ""))

        # 5. Bulk --surface all waivers are strictly banned (v2.4 P0-5)
        for cls in ("memory-safety", "race-condition", "sql-injection"):
            with self.assertRaisesRegex(ValueError, "bulk waivers are banned"):
                mark_cells(
                    self.store,
                    surfaces=["all"],
                    bug_classes=[cls],
                    status="waived",
                    actor="agent-a",
                    notes="not applicable",
                    source_root=src,
                )

    # ------------------------------------------------------------------
    # P0-2: Polyglot C/C++ surfaces + Fail-closed finish on blindspots/frontiers/anomalies
    # ------------------------------------------------------------------
    def test_p0_2_polyglot_surfaces_and_fail_closed_finish(self) -> None:
        src = self.root / "polyglot-c"
        (src / "mod_a").mkdir(parents=True)
        (src / "mod_b").mkdir(parents=True)
        (src / "mod_a" / "decoder.c").write_text(
            "int decode_hdr(const unsigned char *p, int n) {\n    if (n < 2) return -1;\n    return p[0];\n}\n",
            encoding="utf-8",
        )
        (src / "mod_b" / "engine.c").write_text(
            "int run_engine(int x) {\n    if (x < 0) return -1;\n    return x * 2;\n}\n",
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        disc = discover_surfaces(self.store, src)
        files_seeded = {s["filePath"] for s in disc["surfaces"] if s["filePath"]}
        self.assertIn("mod_a/decoder.c", files_seeded)
        self.assertIn("mod_b/engine.c", files_seeded)
        kinds = {s["filePath"]: s["kind"] for s in disc["surfaces"] if s["filePath"]}
        self.assertEqual(kinds["mod_a/decoder.c"], "parser")
        self.assertEqual(kinds["mod_b/engine.c"], "native")

        seed_ledger(self.store, src)

        # Cover only mod_a/decoder.c (leaving mod_b/engine.c as a zeroCoveragePackage)
        self.store.upsert_node(
            "PRB-only-a",
            "probe",
            fingerprint="only-a",
            payload={"origin": "ai-bespoke", "executedLines": {"mod_a/decoder.c": [1, 2, 3]}},
        )
        # Decide all cells so the ledger itself has 0 open cells
        ledger = audit_ledger(self.store, src)
        for item in ledger["items"]:
            if item["surfaceKind"] == "codebase":
                mark_cells(
                    self.store,
                    surfaces=[item["surfaceId"]],
                    bug_classes=[item["bugClass"]],
                    status="waived",
                    actor="agent-a",
                    notes="checked module-by-module",
                    source_root=src,
                )
            elif item["filePath"] == "mod_a/decoder.c":
                mark_cells(
                    self.store,
                    surfaces=[item["surfaceId"]],
                    bug_classes=[item["bugClass"]],
                    status="clean",
                    actor="agent-a",
                    notes="probed decoder",
                    evidence=["PRB-only-a"],
                    guards=["mod_a/decoder.c:2-2"],
                    source_root=src,
                )
            else:
                mark_cells(
                    self.store,
                    surfaces=[item["surfaceId"]],
                    bug_classes=[item["bugClass"]],
                    status="waived",
                    actor="agent-a",
                    notes="skipping engine",
                    source_root=src,
                )

        # Also plant a high-priority unaddressed frontier blocker and a variant anomaly
        self.store.upsert_node(
            "LEAD-FRONTIER-deadbeef0001",
            "lead",
            fingerprint="frontier-1",
            payload={
                "stage": "hunt-frontier",
                "ruleId": "coverage-frontier-blocker",
                "oracleId": "semantic-review",
                "filePath": "mod_a/decoder.c",
                "startLine": 2,
                "unreachedLine": 3,
                "priority": 85,
                "blockingPredicate": "if (n < 2)",
                "summary": "unreached line 3",
            },
        )
        self.store.upsert_node(
            "LEAD-VAR-deadbeef0002",
            "lead",
            fingerprint="variant-1",
            payload={
                "stage": "variants",
                "ruleId": "variant-missing-check",
                "oracleId": "semantic-review",
                "filePath": "mod_b/engine.c",
                "startLine": 2,
                "priority": 82,
                "summary": "missing bounds check in run_engine",
            },
        )

        fin = finish_campaign(self.store, src, depth="standard")
        self.assertFalse(fin["finished"])
        joined = "\n".join(fin["blockers"])
        self.assertIn("zeroCoveragePackages", json.dumps(fin["blindspots"]))
        self.assertIn("0% examination", joined)
        self.assertIn("invariant/variant anomaly", joined)

        # Now add an unreached frontier at line 99 (not hit by PRB-only-a) to verify frontier blocker fails closed
        self.store.upsert_node(
            "LEAD-FRONTIER-deadbeef0003",
            "lead",
            fingerprint="frontier-2",
            payload={
                "stage": "hunt-frontier",
                "ruleId": "coverage-frontier-blocker",
                "oracleId": "semantic-review",
                "filePath": "mod_b/engine.c",
                "startLine": 2,
                "unreachedLine": 3,
                "priority": 85,
                "blockingPredicate": "if (x < 0)",
                "summary": "unreached line 3 in engine.c",
            },
        )
        fin2 = finish_campaign(self.store, src, depth="standard")
        self.assertFalse(fin2["finished"])
        self.assertTrue(any("coverage-frontier blocker" in b for b in fin2["blockers"]))

    # ------------------------------------------------------------------
    # P0-3 & P1-2: Hypothesize -> Probe (<2s cached) -> Experiment (INCONCLUSIVE_UNREACHED -> REACHED_SAFE / TRIGGERED)
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for native coverage microscope test")
    def test_p0_3_and_p1_2_hypothesize_probe_and_experiment_loop(self) -> None:
        src = self.root / "two-layer-c"
        src.mkdir()
        (src / "header.h").write_text(
            "int parse_header(const unsigned char *buf, int len, int *out_body_len);\n"
            "int consume_body(const unsigned char *buf, int len, int body_len);\n",
            encoding="utf-8",
        )
        (src / "producer.c").write_text(
            textwrap.dedent(
                """\
                #include "header.h"
                int parse_header(const unsigned char *buf, int len, int *out_body_len) {
                    if (len < 4) return -1;
                    if (buf[0] != 'K' || buf[1] != 'R') return -2;
                    *out_body_len = (int)buf[2];
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "consumer.c").write_text(
            textwrap.dedent(
                """\
                #include "header.h"
                #include <string.h>
                int consume_body(const unsigned char *buf, int len, int body_len) {
                    if (body_len < 10) return 0;
                    if (len < 4 + body_len) return -1;
                    char dst[16];
                    if (body_len > 16) return -3;
                    memcpy(dst, buf + 4, (size_t)body_len);
                    return (unsigned char)dst[0];
                }
                """
            ),
            encoding="utf-8",
        )
        driver = self.root / "micro_driver.c"
        driver.write_text(
            textwrap.dedent(
                """\
                #include "header.h"
                #include <stdio.h>
                int main(void) {
                    unsigned char buf[128];
                    size_t n = fread(buf, 1, sizeof(buf), stdin);
                    int blen = 0;
                    if (parse_header(buf, (int)n, &blen) != 0) return 1;
                    return consume_body(buf, (int)n, blen) < 0 ? 2 : 0;
                }
                """
            ),
            encoding="utf-8",
        )

        # Map producer & consumer before hypothesize (v2.5 P0-1 Mapped-Both-Ends gate)
        from krineon.discovery.research_loop import record_territory_map as _rmap
        _rmap(self.store, source_root=src, file_path="producer.c", start_line=1, end_line=len((src / "producer.c").read_text().splitlines()), actor="ai", invariants="header magic checked before assigning body_len", state_flow="raw input bytes -> parsed body_len integer")
        _rmap(self.store, source_root=src, file_path="consumer.c", start_line=1, end_line=len((src / "consumer.c").read_text().splitlines()), actor="ai", invariants="body_len compared against stack buffer size", state_flow="body_len -> stack memcpy copy count")

        # Single-site hypothesis must be rejected
        with self.assertRaisesRegex(ValueError, "distinct interacting code sites"):
            record_hypothesis(
                self.store,
                title="bad single site",
                producer="producer.c:5",
                consumer="producer.c:5",
                invariant="same line",
                predicted_failure="none",
                source_root=src,
            )

        # Record valid cross-module HYP-* citing producer.c:5 and consumer.c:8
        hyp = record_hypothesis(
            self.store,
            title="Header length flows into stack memcpy in consumer",
            producer="producer.c:5",
            consumer="consumer.c:8",
            invariant="body_len <= sizeof(dst)",
            predicted_failure="stack buffer overflow if body_len > 16 bypasses guard",
            source_root=src,
            bug_class="memory-safety",
        )
        self.assertTrue(hyp["hypothesisId"].startswith("HYP-"))
        self.assertTrue(hyp["crossModule"])
        self.assertEqual(len(list_hypotheses(self.store)), 1)

        # P1-2: Fast microscope probe (warm cache on second run should be well under 2s)
        p1 = run_probe(
            self.store,
            driver_file=driver,
            source_root=src,
            input_bytes=b"XXXX",
            watch_lines=("producer.c:5", "consumer.c:8"),
            sanitizer="address",
        )
        self.assertTrue(p1["probeId"].startswith("PRB-"))
        self.assertIn("producer.c", p1["executedLines"])
        self.assertTrue(any(f["name"] == "parse_header" for f in p1["calledFunctions"]))
        w1 = {f"{w['filePath']}:{w['line']}": w["hits"] for w in p1["watchedLines"]}
        self.assertEqual(w1["producer.c:5"], 0)

        t0 = time.monotonic()
        p2 = run_probe(
            self.store,
            driver_file=driver,
            source_root=src,
            input_bytes=b"KR\x0c\x00" + b"A" * 12,
            watch_lines=("producer.c:5", "consumer.c:8"),
            sanitizer="address",
        )
        elapsed_cached = time.monotonic() - t0
        self.assertLess(elapsed_cached, 3.0, f"cached probe should be fast, took {elapsed_cached:.2f}s")
        w2 = {f"{w['filePath']}:{w['line']}": w["hits"] for w in p2["watchedLines"]}
        self.assertGreater(w2["producer.c:5"], 0)
        self.assertGreater(w2["consumer.c:8"], 0)

        # P0-3 Experiment #1: shallow input fails magic check -> INCONCLUSIVE_UNREACHED + blockedAt
        exp1 = run_experiment(
            self.store,
            hypothesis_id=hyp["hypothesisId"],
            harness_file=driver,
            source_root=src,
            input_bytes=b"NOPE",
            sanitizer="address",
        )
        self.assertTrue(exp1["experimentId"].startswith("EXP-"))
        self.assertEqual(exp1["status"], "INCONCLUSIVE_UNREACHED")
        self.assertFalse(exp1["targetReached"])
        self.assertIsNotNone(exp1["blockedAt"])
        self.assertIn("producer.c", exp1["blockedAt"]["filePath"])

        # An INCONCLUSIVE_UNREACHED experiment MUST NOT be accepted as clean evidence!
        seed_ledger(self.store, src)
        ledger = audit_ledger(self.store, src)
        cons_surf = next(c["surfaceId"] for c in ledger["items"] if c["filePath"] == "consumer.c")
        with self.assertRaisesRegex(ValueError, "INCONCLUSIVE_UNREACHED"):
            mark_cells(
                self.store,
                surfaces=[cons_surf],
                bug_classes=["memory-safety"],
                status="clean",
                actor="agent-a",
                notes="tried experiment",
                evidence=[exp1["experimentId"]],
                guards=["consumer.c:7-7"],
                source_root=src,
            )

        # P0-3 Experiment #2: adapted input satisfies magic + body_len=12 -> REACHED_SAFE
        exp2 = run_experiment(
            self.store,
            hypothesis_id=hyp["hypothesisId"],
            harness_file=driver,
            source_root=src,
            input_bytes=b"KR\x0c\x00" + b"B" * 12,
            sanitizer="address",
        )
        self.assertEqual(exp2["status"], "REACHED_SAFE")
        self.assertTrue(exp2["targetReached"])
        self.assertTrue(exp2["producerReached"])
        self.assertTrue(exp2["consumerReached"])

        # Now exp2 IS valid executable evidence for marking consumer.c clean with --guard!
        marked = mark_cells(
            self.store,
            surfaces=[cons_surf],
            bug_classes=["memory-safety"],
            status="clean",
            actor="agent-a",
            notes="reached memcpy safely with bounds check verified",
            evidence=[exp2["experimentId"]],
            guards=["consumer.c:7-7"],
            source_root=src,
        )
        self.assertEqual(marked[0]["status"], "clean")

    # ------------------------------------------------------------------
    # P0-4: Socratic "Why You Stalled" requiredFollowUps on hunt, explore-flow, differential
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for hunt/differential followups")
    def test_p0_4_socratic_followups_hunt_flow_and_differential(self) -> None:
        # 1. Stalled native hunt -> requiredFollowUps with moduleLineCoveragePct + topBlockingGuards
        c_src = self.root / "stalled-c"
        c_src.mkdir()
        (c_src / "main.c").write_text(
            textwrap.dedent(
                """\
                #include <stdio.h>
                #include <stdint.h>
                struct Ctx { uint32_t magic; uint32_t mode; };
                int check(struct Ctx *ctx, const unsigned char *b, size_t n) {
                    if (n < 16) return -1;
                    if (ctx->magic != 0xdeadbeefu) return -2;
                    if (ctx->mode != 0xcafebabeu) return -3;
                    return 0;
                }
                int main(void) {
                    unsigned char b[64];
                    size_t n = fread(b, 1, sizeof(b), stdin);
                    struct Ctx ctx = {0, 0};
                    if (n >= 8) {
                        ctx.magic = (uint32_t)b[0] | ((uint32_t)b[1]<<8) | ((uint32_t)b[2]<<16) | ((uint32_t)b[3]<<24);
                        ctx.mode = (uint32_t)b[4] | ((uint32_t)b[5]<<8) | ((uint32_t)b[6]<<16) | ((uint32_t)b[7]<<24);
                    }
                    return check(&ctx, b, n) == 0 ? 0 : 0;
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(c_src)
        spec = TargetSpec(
            spec_id="stalled-c",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(c_src),
            revision="HEAD",
            build_command=("cc", "-O0", "-g", "main.c", "-o", "{out}/target"),
            ingress=IngressSpec(kind="stdin"),
        )
        self.kernel.registry.register(spec)
        hres = run_budgeted_hunt(
            self.store,
            self.kernel,
            ["stalled-c"],
            oracle_id=OracleId.ASAN_FAULT,
            max_rounds=1,
            budget_minutes=0.05,
            auto_solve=False,
        )
        rf = hres["requiredFollowUps"]
        self.assertTrue(rf["stalled"])
        self.assertIn("NOT proof of safety", rf["socraticChallenge"])
        self.assertTrue(rf["topBlockingGuards"])
        self.assertIsNotNone(rf["moduleLineCoveragePct"])
        self.assertTrue(hres["huntObservationIds"])

        # 2. Differential on identical targets -> requiredFollowUps with stateCollapse / socraticChallenge
        spec2 = TargetSpec(
            spec_id="stalled-c-copy",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(c_src),
            revision="HEAD",
            build_command=("cc", "-O0", "-g", "main.c", "-o", "{out}/target"),
            ingress=IngressSpec(kind="stdin"),
        )
        self.kernel.registry.register(spec2)
        dres = run_differential(self.store, self.kernel, ["stalled-c", "stalled-c-copy"], seconds=1.0, seeds=[b"hi"])
        drf = dres["requiredFollowUps"]
        self.assertTrue(drf["stalled"])
        self.assertTrue(drf["stateCollapse"])
        self.assertIn("State collapse", drf["socraticChallenge"])

        # 3. explore-flow hitting HTTP 422 validation error -> requiredFollowUps lists blockingValidationErrors
        srv_dir = self.root / "http-422"
        srv_dir.mkdir()
        (srv_dir / "server.py").write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import http.server, json, os, sys
                class H(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *a): pass
                    def do_GET(self):
                        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
                    def do_POST(self):
                        n = int(self.headers.get("Content-Length", "0"))
                        _ = self.rfile.read(n)
                        self.send_response(422)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": "missing_csrf_token"}).encode())
                port = int(os.environ.get("PORT", sys.argv[1] if len(sys.argv) > 1 else "8080"))
                http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
                """
            ),
            encoding="utf-8",
        )
        _git_init(srv_dir)
        wspec = TargetSpec(
            spec_id="http-422",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(srv_dir),
            revision="HEAD",
            build_command=("sh", "-c", "cp server.py {out}/target && chmod +x {out}/target"),
            ingress=IngressSpec(kind="http-server"),
        )
        self.kernel.registry.register(wspec)
        fres = explore_flow(
            self.store,
            self.kernel,
            "http-422",
            {
                "steps": [
                    {"name": "create", "method": "POST", "path": "/items", "json": {"x": 1}},
                    {"name": "read", "method": "GET", "path": "/"},
                ]
            },
            max_variants=4,
        )
        frf = fres["requiredFollowUps"]
        self.assertTrue(frf["stalled"])
        self.assertTrue(frf["blockingValidationErrors"])
        self.assertEqual(frf["blockingValidationErrors"][0]["status"], 422)
        self.assertIn("missing_csrf_token", frf["socraticChallenge"])

        # Verify synthesize_flows tags generated flows as origin='auto-smoke'
        (srv_dir / "openapi.json").write_text(
            json.dumps({"openapi": "3.0.0", "paths": {"/items": {"post": {}}, "/items/{id}": {"get": {}}}}),
            encoding="utf-8",
        )
        syn = synthesize_flows(srv_dir)
        self.assertTrue(syn)
        self.assertEqual(syn[0].get("origin"), "auto-smoke")

    # ------------------------------------------------------------------
    # P1-1: Originator-disjoint "Break-My-Clean" challenger gate
    # ------------------------------------------------------------------
    def test_p1_1_challenger_break_my_clean_gate(self) -> None:
        src = self.root / "challenge-repo"
        src.mkdir()
        (src / "frame.c").write_text(
            "int parse_len(unsigned int n) {\n    if (n > 1024) return -1;\n    return (int)n;\n}\n",
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)
        ledger = audit_ledger(self.store, src)
        cell = next(c for c in ledger["items"] if c["filePath"] == "frame.c" and c["bugClass"] == "memory-safety")

        self.store.upsert_node(
            "PRB-frame-1",
            "probe",
            fingerprint="frame-1",
            payload={"origin": "ai-bespoke", "executedLines": {"frame.c": [1, 2, 3]}},
        )
        mark_cells(
            self.store,
            surfaces=[cell["surfaceId"]],
            bug_classes=["memory-safety"],
            status="clean",
            actor="originator-agent",
            notes="checked upper bound",
            evidence=["PRB-frame-1"],
            guards=["frame.c:2-2"],
            source_root=src,
        )

        # Build challenger packet -> includes guard snippet + directive
        pkt = build_challenge_packet(self.store, cell["cellId"], source_root=src)
        self.assertEqual(pkt["originator"], "originator-agent")
        self.assertEqual(len(pkt["guards"]), 1)
        self.assertIn("if (n > 1024)", pkt["guards"][0]["snippet"])
        self.assertIn("counter-experiment", pkt["challengerDirective"])

        # Same actor as cell originator MUST be rejected
        ev_blob = self.store.put_blob(b"challenger counter-experiment")
        with self.assertRaisesRegex(ValueError, "originator-disjoint"):
            record_review(
                self.store,
                cell["cellId"],
                review_kind="challenge-clean",
                reviewer="originator-agent",
                originator="someone-else",
                outcome="confirmed",
                evidence_sha256=ev_blob,
                notes="self-approving",
            )

        # Disjoint challenger REFUTES clean claim -> cell reopens to untested
        ref_res = record_review(
            self.store,
            cell["cellId"],
            review_kind="challenge-clean",
            reviewer="challenger-1",
            originator="originator-agent",
            outcome="refuted",
            evidence_sha256=ev_blob,
            notes="signed truncation bypasses guard on caller",
        )
        self.assertEqual(ref_res["cell"]["status"], "untested")
        aud_reopened = audit_ledger(self.store, src)
        c_reopened = next(c for c in aud_reopened["items"] if c["cellId"] == cell["cellId"])
        self.assertEqual(c_reopened["status"], "untested")
        self.assertFalse(c_reopened["challengeVerified"])

        # Re-mark clean after deeper probe, then disjoint challenger CONFIRMS guard held
        mark_cells(
            self.store,
            surfaces=[cell["surfaceId"]],
            bug_classes=["memory-safety"],
            status="clean",
            actor="originator-agent",
            notes="re-verified with wider probe",
            evidence=["PRB-frame-1"],
            guards=["frame.c:2-2"],
            source_root=src,
        )
        conf_res = record_review(
            self.store,
            cell["cellId"],
            review_kind="challenge-clean",
            reviewer="challenger-2",
            originator="originator-agent",
            outcome="confirmed",
            evidence_sha256=ev_blob,
            notes="counter-experiment could not bypass unsigned check",
        )
        self.assertTrue(conf_res["cell"]["challengeVerified"])
        aud_conf = audit_ledger(self.store, src)
        c_conf = next(c for c in aud_conf["items"] if c["cellId"] == cell["cellId"])
        self.assertEqual(c_conf["status"], "clean")
        self.assertTrue(c_conf["challengeVerified"])

    # ------------------------------------------------------------------
    # P1-3: Campaign depth budgets (--depth standard vs deep) & trace_report depthMetrics
    # ------------------------------------------------------------------
    def test_p1_3_depth_budgets_and_trace_metrics(self) -> None:
        src = self.root / "depth-repo"
        src.mkdir()
        (src / "mod1.c").write_text("int f1(int x) {\n    if (x > 10) return -1;\n    return x;\n}\n", encoding="utf-8")
        (src / "mod2.c").write_text("int f2(int y) {\n    if (y > 20) return -1;\n    return y;\n}\n", encoding="utf-8")
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)

        # Record a plateaued hunt at 12% coverage with 0 adaptations
        self.store.upsert_node(
            "OBS-HUNT-plateau1",
            "observation",
            fingerprint="plateau1",
            payload={
                "category": "hunt_run",
                "origin": "ai-bespoke",
                "specId": "mod-target",
                "moduleLineCoveragePct": 12.0,
                "coveredFiles": {"mod1.c": 12.0, "mod2.c": 12.0},
            },
        )
        # Mark all cells decided (clean without challenge-clean)
        ledger = audit_ledger(self.store, src)
        for c in ledger["items"]:
            if c["surfaceKind"] == "codebase":
                mark_cells(
                    self.store,
                    surfaces=[c["surfaceId"]],
                    bug_classes=[c["bugClass"]],
                    status="waived",
                    actor="orig",
                    notes="per-module",
                    source_root=src,
                )
            else:
                g = f"{c['filePath']}:2-2"
                mark_cells(
                    self.store,
                    surfaces=[c["surfaceId"]],
                    bug_classes=[c["bugClass"]],
                    status="clean",
                    actor="orig",
                    notes="initial hunt",
                    evidence=["OBS-HUNT-plateau1"],
                    guards=[g],
                    source_root=src,
                )

        # depth=deep MUST block on: stateful bespoke targetReached %, cross-layer HYP-*, plateau adaptations, and challenge-clean
        drep = depth_report(self.store, src, depth="deep")
        joined = "\n".join(drep["depthBlockers"])
        self.assertIn("targetReached=true", joined)
        self.assertIn("cross-layer HYP-*", joined)
        self.assertIn("plateaued at 12.0%", joined)
        self.assertIn("challenge-clean", joined)

        fin_deep = finish_campaign(self.store, src, depth="deep")
        self.assertFalse(fin_deep["finished"])

        # Now satisfy all depth=deep budgets: map mod1/mod2 first (v2.5 P0-1), then 2 cross-layer HYP-* + 2 reached EXP-* + challenge-clean on clean cells
        from krineon.discovery.research_loop import (
            add_notebook_entry,
            advance_epoch,
            push_tension,
            record_territory_map,
            submit_subsystem_challenge,
            submit_tension,
        )
        for frel in ("mod1.c", "mod2.c"):
            record_territory_map(
                self.store,
                source_root=src,
                file_path=frel,
                start_line=1,
                end_line=4,
                actor="orig",
                invariants="bounded integer value checked before use",
                state_flow="caller integer input -> validated return value",
            )
            add_notebook_entry(self.store, module=frel, category="invariant", subject="x", note="<=10", site=f"{frel}:2", source_root=src, actor="orig")
        for idx, (p, c_site) in enumerate((("mod1.c:2", "mod2.c:2"), ("mod2.c:2", "mod1.c:3")), 1):
            h = record_hypothesis(
                self.store,
                title=f"Cross-module thesis {idx}",
                producer=p,
                consumer=c_site,
                invariant="bounded values",
                predicted_failure="oob",
                source_root=src,
            )
            exp_id = f"EXP-deep000{idx}"
            self.store.upsert_node(
                exp_id,
                "experiment",
                fingerprint=exp_id,
                payload={
                    "stage": "experiment",
                    "origin": "ai-bespoke",
                    "hypothesisId": h["hypothesisId"],
                    "specId": "mod-target",
                    "status": "REACHED_SAFE",
                    "targetReached": True,
                    "executedLinesByFile": {"mod1.c": [1, 2, 3], "mod2.c": [1, 2, 3]},
                    "touchedFiles": ["mod1.c", "mod2.c"],
                },
            )
            # Mark hypothesis as having an experiment
            hnode = self.store.conn.execute("SELECT payload_json FROM nodes WHERE id = ?", (h["hypothesisId"],)).fetchone()
            hp = json.loads(hnode[0])
            hp["experiments"] = [{"experimentId": exp_id, "status": "REACHED_SAFE", "targetReached": True}]
            self.store.upsert_node(h["hypothesisId"], "hypothesis", fingerprint=h["hypothesisId"], payload=hp)

        ev = self.store.put_blob(b"challenger verified")
        for c in audit_ledger(self.store, src)["items"]:
            if c["status"] == "clean":
                record_review(
                    self.store,
                    c["cellId"],
                    review_kind="challenge-clean",
                    reviewer="challenger-x",
                    originator="orig",
                    outcome="confirmed",
                    evidence_sha256=ev,
                    notes="held against counter-probe",
                )

        drep2 = depth_report(self.store, src, depth="deep")
        self.assertEqual(drep2["depthBlockers"], [])
        self.assertEqual(drep2["statefulBespokeCoveragePct"], 100.0)
        self.assertEqual(drep2["crossLayerHypothesesTested"], 2)

        # Satisfy v2.4 3-epoch gates (territory map + notebook already recorded above; close tension + disjoint challenge)
        t = push_tension(self.store, title="Bounds", site="mod1.c:2", second_site="mod2.c:2", question="Checked?", source_root=src, actor="orig")
        advance_epoch(self.store, src)
        submit_tension(self.store, tension_id=t["tensionId"], worker="orig", resolution="falsified-safe", evidence="EXP-deep0001", guards=("mod1.c:2-2",), notes="ok", source_root=src)
        advance_epoch(self.store, src)
        self.store.upsert_node(
            "PRB-chal-deep",
            "probe",
            fingerprint="chal-deep",
            payload={
                "stage": "probe",
                "origin": "ai-bespoke",
                "actor": "challenger-x",
                "executedLines": {"mod1.c": [1, 2, 3], "mod2.c": [1, 2, 3]},
            },
        )
        for sub in ("mod1.c", "mod2.c"):
            submit_subsystem_challenge(self.store, subsystem=sub, challenger="challenger-x", verdict="ATTEST_DEEP", counter_experiment="PRB-chal-deep", notes="attested", source_root=src)

        fin_deep2 = finish_campaign(self.store, src, depth="deep")
        self.assertTrue(fin_deep2["finished"], f"unexpected blockers: {fin_deep2['blockers']}")

        tr = trace_report(self.store)
        self.assertEqual(tr["depthMetrics"]["crossLayerHypotheses"], 2)
        self.assertEqual(tr["depthMetrics"]["experimentsReachedTarget"], 2)

    # ------------------------------------------------------------------
    # P1-4: High-entropy cross-layer "Strange Coupling" QUESTION-* nodes
    # ------------------------------------------------------------------
    def test_p1_4_strange_coupling_questions(self) -> None:
        src = self.root / "coupling-c"
        (src / "core").mkdir(parents=True)
        (src / "core" / "events.c").write_text(
            textwrap.dedent(
                """\
                #include <stddef.h>
                #include <stdint.h>
                #include <stdlib.h>

                typedef void (*cb_t)(int);
                struct Table { cb_t *items; int count; };

                void dispatch_all(struct Table *t) {
                    for (int i = 0; i < t->count; i++) {
                        t->items[i](i);
                    }
                }

                void remove_entry(struct Table *t, int idx) {
                    free(t->items);
                    t->items = NULL;
                    t->count = 0;
                }

                int verify_access(int uid) { return uid > 0; }
                int write_record(int len) { return len; }

                int api_create(int uid) {
                    if (!verify_access(uid)) return -1;
                    return write_record(10);
                }

                int api_update(int uid) {
                    if (!verify_access(uid)) return -1;
                    return write_record(20);
                }

                int api_import_legacy(int uid) {
                    size_t big_len = (size_t)uid * 4096ULL;
                    return write_record(big_len);
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)
        res = run_prepass(self.store, src)
        qs = list_questions(self.store)
        kinds = {q["questionKind"] for q in qs}
        self.assertGreater(len(res.get("questions") or []), 0)
        self.assertIn("coupling-callback-reentrancy", kinds)
        self.assertIn("coupling-guard-asymmetry", kinds)
        self.assertIn("coupling-width-narrowing", kinds)

        # Answering a question via a linked probe/experiment flips answered=True
        q0 = qs[0]["questionId"]
        self.store.upsert_node("PRB-ans-1", "probe", fingerprint="ans-1", payload={"origin": "ai-bespoke"})
        self.store.link("PRB-ans-1", q0, "answers")
        qs_after = {q["questionId"]: q for q in list_questions(self.store)}
        self.assertTrue(qs_after[q0]["answered"])
        self.assertEqual(qs_after[q0]["status"], "answered")

    # ------------------------------------------------------------------
    # P1-5: Scientific-loop docs & CLI verbs parse cleanly
    # ------------------------------------------------------------------
    def test_p1_5_scientific_loop_docs_and_cli_verbs(self) -> None:
        skill_text = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        agents_text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(skill_text.encode("utf-8")), 4096)
        for token in ("map", "notebook", "queue", "probe", "run-experiment", "challenge", "--depth deep"):
            self.assertIn(token, skill_text)
            self.assertIn(token, agents_text)

        parser = build_parser()
        for argv in (
            ["--campaign", str(self.campaign), "hypothesize", "--title", "t", "--producer", "a.c:1", "--consumer", "b.c:2", "--invariant", "i", "--predicted-failure", "f"],
            ["--campaign", str(self.campaign), "run-experiment", "--hypothesis", "HYP-1", "--harness", "d.c"],
            ["--campaign", str(self.campaign), "probe", "--driver", "d.c", "--watch-line", "a.c:1"],
            ["--campaign", str(self.campaign), "epoch"],
            ["--campaign", str(self.campaign), "finish", "--depth", "deep"],
            ["--campaign", str(self.campaign), "review", "--kind", "challenge-clean", "--cell", "CELL-1", "--packet-only"],
        ):
            ns = parser.parse_args(argv)
            self.assertIsNotNone(ns)

        # Smoke test CLI `epoch` command execution
        rc = cli_main(["--campaign", str(self.campaign), "epoch"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
