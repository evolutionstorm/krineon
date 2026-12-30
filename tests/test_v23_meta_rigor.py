"""End-to-end tests for Krineon v2.3 (Assumptions, Mental Model, Risk Bandit, SPEC-* Oracles, I/O Faults, FFI/32-bit/Weak-Mem, Soak/Fast-Forward, Blind Mutant Calibration)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from krineon.cli import build_parser
from krineon.discovery.calibration import calibration_scorecard, create_calibration_trap, grade_calibration
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.mental_model import (
    build_vertical_slices,
    check_model_contradictions,
    list_assumptions,
    record_assumption,
    record_model_rule,
    render_invariant_card,
    resolve_assumption,
)
from krineon.discovery.prepass import list_questions, run_prepass
from krineon.discovery.probe import run_probe
from krineon.discovery.risk_spec import (
    classify_risk_tier,
    evaluate_spec_rule,
    fold_tier_c_surfaces,
    record_spec_rule,
    schedule_risk_queue,
)
from krineon.discovery.surfaces import finish_campaign, seed_ledger
from krineon.kernel import IngressSpec, ProofKernel, TargetKind, TargetSpec
from krineon.runtime.trace import trace_report
from krineon.store import CampaignStore
from krineon.store.coverage import audit_ledger, build_challenge_packet, mark_cells


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@krineon.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Krineon Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


def _has_clang_cov() -> bool:
    return bool(shutil.which("clang") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"))


class MetaRigorV23Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v23-")
        self.root = Path(self._tmp.name)
        self.campaign = self.root / "campaign"
        self.store = CampaignStore(self.campaign)
        self.kernel = ProofKernel(self.campaign)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # Pillar 1: Global Assumptions (ASSUME-*) -> Repo-Wide Contract-Breaker -> Auto-Reopen
    # ------------------------------------------------------------------
    def test_pillar1_assumptions_contract_breaker_and_auto_reopen(self) -> None:
        src = self.root / "h2-sched"
        src.mkdir()
        (src / "stream_scheduler.c").write_text(
            textwrap.dedent(
                """\
                #include <stddef.h>
                struct Stream { struct Stream *dep_prev; int queued; };
                int schedule_stream(struct Stream *stream) {
                    if (!stream || !stream->queued) return 0;
                    if (!stream->dep_prev) return -1;
                    return 1;
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "settings_reneg.c").write_text(
            textwrap.dedent(
                """\
                #include <stddef.h>
                struct Stream { struct Stream *dep_prev; int queued; };
                void on_settings_reneg(struct Stream *stream) {
                    stream->dep_prev = NULL;
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)

        ledger = audit_ledger(self.store, src)
        cell = next(c for c in ledger["items"] if c["filePath"] == "stream_scheduler.c" and c["bugClass"] == "memory-safety")

        # Record global assumption bound to stream->dep_prev
        asm = record_assumption(
            self.store,
            symbol="stream->dep_prev",
            precondition="stream->dep_prev != NULL whenever queued == 1",
            site="stream_scheduler.c:4",
            source_root=src,
            cell_id=cell["cellId"],
            surface_id=cell["surfaceId"],
            actor="worker-a",
        )
        self.assertTrue(asm["assumptionId"].startswith("ASSUME-"))
        self.assertEqual(asm["crossFileWriterCount"], 1)
        self.assertEqual(asm["writers"][0]["filePath"], "settings_reneg.c")
        self.assertEqual(asm["breakerQuestion"]["questionKind"], "assumption-breaker")
        self.assertIn("settings_reneg.c:4", asm["breakerQuestion"]["sites"])

        # Mark cell clean citing this ASSUME-* + dynamic probe + guard
        self.store.upsert_node("PRB-sched-1", "probe", fingerprint="sched-1", payload={"origin": "ai-bespoke", "executedLines": {"stream_scheduler.c": [3, 4, 5]}})
        mark_cells(
            self.store,
            surfaces=[cell["surfaceId"]],
            bug_classes=["memory-safety"],
            status="clean",
            actor="worker-a",
            notes="safe under ASSUME",
            evidence=["PRB-sched-1"],
            guards=["stream_scheduler.c:5-5"],
            assumptions=[asm["assumptionId"]],
            source_root=src,
        )
        self.assertEqual(next(c for c in audit_ledger(self.store, src)["items"] if c["cellId"] == cell["cellId"])["status"], "clean")

        # Contract-Breaker falsifies ASSUME-* -> cell MUST automatically reopen to untested!
        res = resolve_assumption(
            self.store,
            asm["assumptionId"],
            outcome="falsified",
            actor="breaker-b",
            notes="on_settings_reneg clears stream->dep_prev = NULL while queued == 1",
        )
        self.assertIn(cell["cellId"], res["reopenedCells"])
        aud_after = audit_ledger(self.store, src)
        c_after = next(c for c in aud_after["items"] if c["cellId"] == cell["cellId"])
        self.assertEqual(c_after["status"], "untested")
        self.assertEqual(len([a for a in list_assumptions(self.store) if a["status"] == "falsified"]), 1)

    # ------------------------------------------------------------------
    # Pillar 2: Cumulative Target Mental Model (krineon model) + Contradiction Check + Vertical Slices
    # ------------------------------------------------------------------
    def test_pillar2_mental_model_card_contradictions_and_vertical_slices(self) -> None:
        src = self.root / "model-repo"
        src.mkdir()
        (src / "ingress.c").write_text(
            textwrap.dedent(
                """\
                #include <pthread.h>
                #include <stdlib.h>
                extern int parse_req(const char *raw_wire);
                int handle_http(const char *raw_wire) {
                    return parse_req(raw_wire);
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "parser.c").write_text(
            textwrap.dedent(
                """\
                #include <pthread.h>
                #include <stdlib.h>
                extern int store_record(const char *raw_wire);
                int parse_req(const char *raw_wire) {
                    return store_record(raw_wire);
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "store.c").write_text(
            textwrap.dedent(
                """\
                #include <pthread.h>
                #include <stdlib.h>
                static pthread_mutex_t lock_l1 = PTHREAD_MUTEX_INITIALIZER;
                static pthread_mutex_t lock_l2 = PTHREAD_MUTEX_INITIALIZER;
                int store_record(const char *raw_wire) {
                    pthread_mutex_lock(&lock_l2);
                    pthread_mutex_lock(&lock_l1);
                    int rc = system(raw_wire);
                    pthread_mutex_unlock(&lock_l1);
                    pthread_mutex_unlock(&lock_l2);
                    return rc;
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)

        m1 = record_model_rule(self.store, category="ownership", subject="rcbuf", rule="+1 on submit; caller frees on <0 except ENOMEM", site="parser.c:4", source_root=src)
        m2 = record_model_rule(self.store, category="lock_order", subject="store", rule="lock_l1 -> lock_l2", site="store.c:5", source_root=src)
        m3 = record_model_rule(self.store, category="trust_state", subject="raw_wire", rule="raw untrusted wire bytes until validate_req()", site="ingress.c:4", source_root=src)
        self.assertTrue(m1["modelId"].startswith("MODEL-"))

        card = render_invariant_card(self.store, symbols=("rcbuf", "lock_l1"), file_path="store.c", max_lines=25)
        self.assertLessEqual(len(card.splitlines()), 25)
        self.assertIn("lock_l1 -> lock_l2", card)
        self.assertIn("rcbuf", card)

        # Contradiction detector MUST catch both lock-order inversion (l2 before l1) AND raw_wire -> system()
        contras = check_model_contradictions(self.store, src)
        kinds = {c["kind"] for c in contras}
        self.assertIn("lock-order-contradiction", kinds)
        self.assertIn("trust-state-contradiction", kinds)

        # Vertical slices across ingress -> parser -> store
        slices = build_vertical_slices(self.store, src)
        self.assertTrue(any(s["crossFile"] and s["hopCount"] >= 3 and "lock_l1 -> lock_l2" in s["invariantCard"] for s in slices))

        # Challenger packet automatically embeds the Invariant Card
        cell = next(c for c in audit_ledger(self.store, src)["items"] if c["filePath"] == "store.c")
        pkt = build_challenge_packet(self.store, cell["cellId"], source_root=src)
        self.assertIn("lock_l1 -> lock_l2", pkt["invariantCard"])

    # ------------------------------------------------------------------
    # Pillar 3: Risk-Weighted Bandit Scheduling & Tier C Pure-Accessor Folding
    # ------------------------------------------------------------------
    def test_pillar3_risk_bandit_scheduling_and_tier_c_folding(self) -> None:
        src = self.root / "risk-repo"
        src.mkdir()
        (src / "hpack_parser.c").write_text(
            textwrap.dedent(
                """\
                #include <stdlib.h>
                #include <string.h>
                #include <pthread.h>
                static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
                int parse_hpack_frame(const unsigned char *buf, size_t len, int state) {
                    pthread_mutex_lock(&mu);
                    void *p = malloc(len + 1);
                    if (!p) { pthread_mutex_unlock(&mu); return -1; }
                    switch (state) {
                        case 0: memcpy(p, buf, len); break;
                        case 1: free(p); pthread_mutex_unlock(&mu); return 1;
                    }
                    free(p);
                    pthread_mutex_unlock(&mu);
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "version_getter.c").write_text(
            "const char *get_version_string(void) {\n    return \"2.3.0\";\n}\n",
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)

        c_tier = classify_risk_tier("version_getter.c", (src / "version_getter.c").read_text(encoding="utf-8"))
        s_tier = classify_risk_tier("hpack_parser.c", (src / "hpack_parser.c").read_text(encoding="utf-8"))
        self.assertEqual(s_tier["riskTier"], "S")
        self.assertEqual(c_tier["riskTier"], "C")
        self.assertTrue(c_tier["pureAccessor"])

        sched = schedule_risk_queue(self.store, src)
        self.assertEqual(sched["queue"][0]["filePath"], "hpack_parser.c")
        self.assertGreaterEqual(sched["tierSAAllocationPct"], 85.0)
        self.assertEqual(sched["autoFoldableTierCCount"], 1)

        folded = fold_tier_c_surfaces(self.store, src)
        self.assertEqual(folded["count"], 1)
        # All cells on version_getter.c are now waived via static AST proof
        vg_cells = [c for c in audit_ledger(self.store, src)["items"] if c["filePath"] == "version_getter.c"]
        self.assertTrue(vg_cells and all(c["status"] == "waived" for c in vg_cells))

    # ------------------------------------------------------------------
    # Pillar 4: External Specification Ground Truth (SPEC-* Must-Reject Oracle)
    # ------------------------------------------------------------------
    def test_pillar4_spec_must_reject_oracle_catches_permissive_code(self) -> None:
        srv_dir = self.root / "spec-http"
        srv_dir.mkdir()
        (srv_dir / "server.py").write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env python3
                import http.server, os, sys
                class H(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *a): pass
                    def do_GET(self):
                        # Bug: accepts conflicting X-Authority vs Host without rejecting!
                        self.send_response(200); self.end_headers(); self.wfile.write(b"accepted")
                port = int(os.environ.get("PORT", sys.argv[1] if len(sys.argv) > 1 else "8080"))
                http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
                """
            ),
            encoding="utf-8",
        )
        _git_init(srv_dir)
        wspec = TargetSpec(
            spec_id="spec-http",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(srv_dir),
            revision="HEAD",
            build_command=("sh", "-c", "cp server.py {out}/target && chmod +x {out}/target"),
            ingress=IngressSpec(kind="http-server"),
        )
        self.kernel.registry.register(wspec)

        rule = record_spec_rule(
            self.store,
            source_ref="RFC 9113 §8.3.1",
            modality="MUST NOT",
            rule_text="Server MUST reject requests where :authority and Host disagree",
            must_reject_input=json.dumps({"method": "GET", "path": "/", "headers": {"Host": "evil.example", "X-Authority": "good.example"}}),
        )
        ev = evaluate_spec_rule(self.store, self.kernel, spec_rule_id=rule["specRuleId"], target_spec_id="spec-http")
        self.assertTrue(ev["violated"])
        self.assertEqual(ev["status"], "VIOLATED_PERMISSIVE")
        self.assertTrue(str(ev["leadId"]).startswith("LEAD-SPEC-"))

        # finish MUST fail closed while a SPEC-* rule is VIOLATED_PERMISSIVE
        fin = finish_campaign(self.store, srv_dir, depth="standard")
        self.assertFalse(fin["finished"])
        self.assertTrue(any("VIOLATED_PERMISSIVE" in b for b in fin["blockers"]))

    # ------------------------------------------------------------------
    # Pillar 5 & 6: I/O Syscall Fault Injection, FFI/32-bit/Weak-Mem Prepass, Soak & Fast-Forward
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for native I/O fault & fast-forward probes")
    def test_pillar5_and_6_io_faults_ffi_weakmem_soak_and_fast_forward(self) -> None:
        # 1. Prepass detects FFI seam, 32-bit alloc multiplication wrap, and weak-memory relaxed atomics
        mix = self.root / "poly-seam"
        mix.mkdir()
        (mix / "ffi_bridge.rs").write_text(
            textwrap.dedent(
                """\
                use std::ffi::CStr;
                use std::sync::atomic::{AtomicUsize, Ordering};
                static COUNT: AtomicUsize = AtomicUsize::new(0);
                #[no_mangle]
                pub extern "C" fn check_user(ptr: *const i8) -> i32 {
                    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap();
                    COUNT.fetch_add(1, Ordering::Relaxed);
                    s.len() as i32
                }
                """
            ),
            encoding="utf-8",
        )
        (mix / "alloc_wrap.c").write_text(
            textwrap.dedent(
                """\
                #include <stdlib.h>
                #include <stdint.h>
                void *alloc_items(size_t count) {
                    return malloc(sizeof(uint64_t) * count);
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(mix)
        run_prepass(self.store, mix)
        qkinds = {q["questionKind"] for q in list_questions(self.store)}
        self.assertIn("coupling-ffi-seam", qkinds)
        self.assertIn("coupling-32bit-alloc-wrap", qkinds)
        self.assertIn("coupling-weak-memory-order", qkinds)

        # 2. I/O syscall fault injection (EMFILE on open -> mode=3) catches unhandled open() failure
        io_src = self.root / "io-target"
        io_src.mkdir()
        io_drv = self.root / "io_drv.c"
        io_drv.write_text(
            textwrap.dedent(
                """\
                #include <errno.h>
                #include <fcntl.h>
                #include <stdio.h>
                #include <unistd.h>
                int main(void) {
                    int fd = open("/dev/null", O_RDONLY);
                    if (fd < 0 && errno == EMFILE) {
                        fprintf(stderr, "EMFILE_INJECTED\\n");
                        return 42;
                    }
                    if (fd >= 0) close(fd);
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        p_io = run_probe(self.store, driver_file=io_drv, source_root=io_src, io_fault=True, io_fault_seq=1, io_fault_mode=3)
        self.assertTrue(p_io["ioFaultInjected"])
        self.assertEqual(p_io["exitCode"], 42)
        self.assertIn("EMFILE_INJECTED", p_io["stderrTail"])

        # 3. White-box counter fast-forwarding hits uint16_t wraparound in 20 ops instead of 65,536
        ff_src = self.root / "ff-target"
        ff_src.mkdir()
        (ff_src / "counter.c").write_text(
            textwrap.dedent(
                """\
                #include <stdint.h>
                static uint16_t g_stream_id = 0;
                int next_stream_wrapped(void) {
                    for (int i = 0; i < 32; i++) {
                        g_stream_id++;
                        if (g_stream_id == 0) return 1;
                    }
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        ff_drv = self.root / "ff_drv.c"
        ff_drv.write_text(
            "extern int next_stream_wrapped(void);\nint main(void) { return next_stream_wrapped() ? 99 : 0; }\n",
            encoding="utf-8",
        )
        p_normal = run_probe(self.store, driver_file=ff_drv, source_root=ff_src, fast_forward=False)
        self.assertEqual(p_normal["exitCode"], 0)
        p_ff = run_probe(self.store, driver_file=ff_drv, source_root=ff_src, fast_forward=True)
        self.assertTrue(p_ff["whiteboxFastForward"])
        self.assertTrue(p_ff["fastForwardSites"])
        self.assertEqual(p_ff["exitCode"], 99)

        # 4. Long-horizon soak harness generation (>256 ops) + leak/drain verification
        lib = self.root / "soak-lib"
        lib.mkdir()
        (lib / "pool.h").write_text(
            "#include <stddef.h>\n"
            "typedef struct Pool Pool;\n"
            "Pool *pool_new(void);\n"
            "int pool_push(Pool *p, const unsigned char *data, size_t len);\n"
            "int pool_pop(Pool *p, int count);\n"
            "void pool_free(Pool *p);\n",
            encoding="utf-8",
        )
        (lib / "pool.c").write_text(
            textwrap.dedent(
                """\
                #include "pool.h"
                #include <stdlib.h>
                struct Pool { int sum; };
                Pool *pool_new(void) { return calloc(1, sizeof(Pool)); }
                int pool_push(Pool *p, const unsigned char *data, size_t len) {
                    if (!p) return -1;
                    for (size_t i = 0; i < len; i++) p->sum += (int)data[i];
                    return p->sum;
                }
                int pool_pop(Pool *p, int count) { if (!p) return -1; p->sum -= count; return p->sum; }
                void pool_free(Pool *p) { free(p); }
                """
            ),
            encoding="utf-8",
        )
        _git_init(lib)
        hres = generate_library_targets(self.kernel, lib, revision="HEAD", header="pool.h", soak_ops=2000, io_fault=True)
        soak_ids = [r["specId"] for r in hres["registered"] if "soak-" in r["specId"]]
        self.assertTrue(soak_ids, f"expected soak harness registered, got {[r['specId'] for r in hres['registered']]}")

    # ------------------------------------------------------------------
    # Pillar 7: Blind Mutant Calibration ("Who Watches the Watchmen?")
    # ------------------------------------------------------------------
    def test_pillar7_blind_mutant_calibration_catches_lazy_auditor(self) -> None:
        src = self.root / "cal-repo"
        src.mkdir()
        (src / "decoder.c").write_text(
            textwrap.dedent(
                """\
                #include <stdlib.h>
                int decode_pkt(const unsigned char *buf, int len) {
                    unsigned char *tmp = malloc(64);
                    if (!tmp) return -1;
                    if (len > 64) {
                        free(tmp);
                        return -2;
                    }
                    int r = buf[0];
                    free(tmp);
                    return r;
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)
        run_prepass(self.store, src)
        seed_ledger(self.store, src)

        cell = next(c for c in audit_ledger(self.store, src)["items"] if c["filePath"] == "decoder.c" and c["bugClass"] == "memory-safety")
        self.store.upsert_node("PRB-dec-1", "probe", fingerprint="dec-1", payload={"origin": "ai-bespoke", "executedLines": {"decoder.c": [2, 3, 4, 5, 6, 7]}})
        mark_cells(
            self.store,
            surfaces=[cell["surfaceId"]],
            bug_classes=["memory-safety"],
            status="clean",
            actor="lazy-worker",
            notes="looks clean",
            evidence=["PRB-dec-1"],
            guards=["decoder.c:5-7"],
            source_root=src,
        )

        # Create blind mutant trap -> response MUST NOT leak sealed ground truth
        trap = create_calibration_trap(self.store, src, file_path="decoder.c", force_mutant=True, actor="lazy-worker")
        self.assertTrue(trap["calibrationId"].startswith("CAL-"))
        self.assertNotIn("sealed", trap)
        self.assertNotIn("isMutant", trap)
        self.assertTrue(Path(trap["shadowTargetPath"]).is_file())

        # Lazy worker rubber-stamps mutant shadow slice as "clean" -> CAUGHT_LAZY + reopens real clean cell!
        g1 = grade_calibration(self.store, trap["calibrationId"], verdict="clean", actor="lazy-worker", notes="looks fine to me")
        self.assertEqual(g1["outcome"], "CAUGHT_LAZY")
        self.assertFalse(g1["calibrationPassed"])
        self.assertIn(cell["cellId"], g1["reopenedCells"])
        self.assertEqual(g1["revealedMutant"]["operator"], "drop-error-cleanup")

        # Real cell was automatically reopened to untested, and finish blocks on CAUGHT_LAZY!
        c_now = next(c for c in audit_ledger(self.store, src)["items"] if c["cellId"] == cell["cellId"])
        self.assertEqual(c_now["status"], "untested")
        sc = calibration_scorecard(self.store)
        self.assertIn("lazy-worker", sc["unresolvedLazyActors"])
        fin = finish_campaign(self.store, src, depth="standard")
        self.assertFalse(fin["finished"])
        self.assertTrue(any("CAUGHT_LAZY" in b for b in fin["blockers"]))

        # Diligent challenger catches the mutant on a new trap -> CALIBRATED_CAUGHT_MUTANT
        trap2 = create_calibration_trap(self.store, src, file_path="decoder.c", force_mutant=True, actor="rigorous-challenger")
        g2 = grade_calibration(self.store, trap2["calibrationId"], verdict="bug-found", cited_line=6, actor="rigorous-challenger", notes="free(tmp) dropped on error return")
        self.assertEqual(g2["outcome"], "CALIBRATED_CAUGHT_MUTANT")
        self.assertTrue(g2["calibrationPassed"])

        # Trace depthMetrics records calibration stats
        tr = trace_report(self.store)
        self.assertEqual(tr["depthMetrics"]["calibrationsPassed"], 1)
        self.assertEqual(tr["depthMetrics"]["calibrationsCaughtLazy"], 1)

    # ------------------------------------------------------------------
    # CLI Parser smoke check for all new v2.3 commands & flags
    # ------------------------------------------------------------------
    def test_v23_cli_verbs_parse(self) -> None:
        parser = build_parser()
        for argv in (
            ["--campaign", str(self.campaign), "assume", "--symbol", "s->dep", "--precondition", "!= NULL", "--site", "a.c:1"],
            ["--campaign", str(self.campaign), "model", "--category", "lock_order", "--subject", "core", "--rule", "L1 -> L2"],
            ["--campaign", str(self.campaign), "model", "--card"],
            ["--campaign", str(self.campaign), "model", "--slices", "--source", str(self.root)],
            ["--campaign", str(self.campaign), "schedule", "--source", str(self.root), "--fold-tier-c"],
            ["--campaign", str(self.campaign), "spec", "--source-ref", "RFC 9113", "--modality", "MUST NOT", "--rule-text", "reject"],
            ["--campaign", str(self.campaign), "calibrate-slice", "--source", str(self.root)],
            ["--campaign", str(self.campaign), "probe", "--driver", "d.c", "--io-fault", "--arch-32", "--fast-forward", "--soak-ops", "10000"],
        ):
            self.assertIsNotNone(parser.parse_args(argv))


if __name__ == "__main__":
    unittest.main()
