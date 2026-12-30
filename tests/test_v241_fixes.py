"""Focused regression tests for all 6 Krineon v2.4.1 fixes (P0-A..P0-C, P1-A..P1-C)."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from krineon.cli import MAX_HUNT_BURST_MINUTES, build_parser, main as cli_main
from krineon.discovery.budgeted_hunt import run_budgeted_hunt
from krineon.discovery.fuzz_build import build_fuzzer
from krineon.discovery.probe import promote_probe_to_target, run_probe
from krineon.discovery.research_loop import (
    MAX_SUBSYSTEM_LOC,
    add_notebook_entry,
    advance_epoch,
    epoch_status,
    production_files,
    push_tension,
    record_territory_map,
    submit_subsystem_challenge,
    submit_tension,
)
from krineon.discovery.surfaces import depth_report, discover_surfaces, finish_campaign, seed_ledger
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore
from krineon.store.coverage import audit_ledger, mark_cells
from krineon.store.lifecycle import record_review


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@krineon.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Krineon Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


def _has_clang_cov() -> bool:
    return bool(shutil.which("clang") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"))


def _has_libfuzzer() -> bool:
    clang = shutil.which("clang")
    if not clang:
        return False
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "f.c"
        out = Path(td) / "f"
        src.write_text("#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){(void)d;(void)n;return 0;}\n", encoding="utf-8")
        r = subprocess.run([clang, "-fsanitize=fuzzer,address", str(src), "-o", str(out)], capture_output=True)
        return r.returncode == 0


class V241FixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v241-")
        self.root = Path(self._tmp.name)
        self.campaign = self.root / "campaign"
        self.store = CampaignStore(self.campaign)
        self.kernel = ProofKernel(self.campaign)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(["--compact", "--campaign", str(self.campaign), *argv])
        return code, out.getvalue(), err.getvalue()

    # ------------------------------------------------------------------
    # P0-A: No calibrate-slice deadlock on `finish --depth exhaustive` & no classify_risk_tier auto-folding
    # ------------------------------------------------------------------
    def test_p0_a_exhaustive_finish_has_no_calibrate_slice_deadlock_and_no_risk_tier_autofold(self) -> None:
        src = self.root / "exh-repo"
        (src / "core").mkdir(parents=True)
        (src / "core" / "version_getter.c").write_text(
            'const char *get_version(void) {\n    return "2.4.1";\n}\n',
            encoding="utf-8",
        )
        (src / "core" / "parser.c").write_text(
            "int parse_pkt(int x) {\n    if (x < 0) return -1;\n    return x;\n}\n",
            encoding="utf-8",
        )
        _git_init(src)
        disc = discover_surfaces(self.store, src)
        for s in disc["surfaces"]:
            self.assertNotIn("riskTier", s, "discover_surfaces must not run regex classify_risk_tier auto-tagging")
            self.assertNotIn("autoFoldable", s)

        seed_ledger(self.store, src)
        # Complete Epoch 1, 2, 3 cleanly without ever touching removed `calibrate-slice`
        for frel, end_ln in (("core/version_getter.c", 3), ("core/parser.c", 4)):
            record_territory_map(
                self.store,
                source_root=src,
                file_path=frel,
                start_line=1,
                end_line=end_ln,
                actor="worker-a",
                invariants="bounded pure function with no global mutations",
                state_flow="caller input arguments -> constant or validated return",
            )
        add_notebook_entry(self.store, module="core", category="invariant", subject="bounds", note="negative x rejected", site="core/parser.c:2", source_root=src, actor="worker-a")
        t1 = push_tension(self.store, title="Parser boundary check", site="core/parser.c:2", second_site="core/version_getter.c:2", question="Can negative x reach callers?", source_root=src, actor="worker-a")
        self.assertTrue(advance_epoch(self.store, src)["advanced"])

        for idx in (1, 2, 3):
            self.store.upsert_node(
                f"HYP-exh-{idx}",
                "hypothesis",
                fingerprint=f"hyp-exh-{idx}",
                payload={
                    "stage": "hypothesize",
                    "title": f"Cross-layer thesis {idx}",
                    "crossModule": True,
                    "producer": {"filePath": "core/parser.c", "line": 2},
                    "consumer": {"filePath": "core/version_getter.c", "line": 2},
                    "experiments": [{"experimentId": f"EXP-exh-{idx}", "status": "REACHED_SAFE", "targetReached": True}],
                },
            )
            self.store.upsert_node(
                f"EXP-exh-{idx}",
                "experiment",
                fingerprint=f"exp-exh-{idx}",
                payload={
                    "stage": "experiment",
                    "origin": "ai-bespoke",
                    "actor": "worker-a",
                    "hypothesisId": f"HYP-exh-{idx}",
                    "targetReached": True,
                    "reached": True,
                    "executedLinesByFile": {"core/parser.c": [1, 2, 3], "core/version_getter.c": [1, 2, 3]},
                    "touchedFiles": ["core/parser.c", "core/version_getter.c"],
                },
            )
        submit_tension(self.store, tension_id=t1["tensionId"], worker="worker-a", resolution="falsified-safe", evidence="EXP-exh-1", guards=("core/parser.c:2-2",), notes="verified", source_root=src)
        self.assertTrue(advance_epoch(self.store, src)["advanced"])

        self.store.upsert_node(
            "EXP-chal-exh",
            "experiment",
            fingerprint="exp-chal-exh",
            payload={
                "stage": "experiment",
                "origin": "ai-bespoke",
                "actor": "challenger-1",
                "targetReached": True,
                "reached": True,
                "executedLinesByFile": {"core/parser.c": [1, 2, 3], "core/version_getter.c": [1, 2, 3]},
                "touchedFiles": ["core/parser.c", "core/version_getter.c"],
            },
        )
        submit_subsystem_challenge(self.store, subsystem="core", challenger="challenger-1", verdict="ATTEST_DEEP", counter_experiment="EXP-chal-exh", notes="counter-experiment held", source_root=src)

        ev = self.store.put_blob(b"challenger reviewed")
        for c in audit_ledger(self.store, src)["items"]:
            if c["surfaceKind"] == "codebase":
                mark_cells(self.store, surfaces=[c["surfaceId"]], bug_classes=[c["bugClass"]], status="waived", actor="worker-a", notes="scoped", source_root=src)
            else:
                g = f"{c['filePath']}:2-2"
                mark_cells(self.store, surfaces=[c["surfaceId"]], bug_classes=[c["bugClass"]], status="clean", actor="worker-a", notes="verified", evidence=["EXP-exh-1"], guards=[g], source_root=src)
                record_review(self.store, c["cellId"], review_kind="challenge-clean", reviewer="challenger-1", originator="worker-a", outcome="confirmed", evidence_sha256=ev, notes="held")

        drep = depth_report(self.store, src, depth="exhaustive")
        self.assertEqual(drep["depthBlockers"], [])
        fin = finish_campaign(self.store, src, depth="exhaustive")
        self.assertTrue(fin["finished"], f"finish --depth exhaustive deadlocked: {fin['blockers']}")

    # ------------------------------------------------------------------
    # P0-B: `probe --link libfoo.a` & `--source-file` must NOT glob unrelated repo C/C++ files
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for P0-B archive link test")
    def test_p0_b_probe_link_archive_and_source_file_skip_unrelated_repo_sources(self) -> None:
        src = self.root / "cmake-multi"
        (src / "lib").mkdir(parents=True)
        (src / "src").mkdir(parents=True)
        (src / "build" / "lib").mkdir(parents=True)

        (src / "lib" / "good.c").write_text(
            "int good_add(int a, int b) {\n    if (a < 0) return -1;\n    return a + b;\n}\n",
            encoding="utf-8",
        )
        # Deliberately uncompilable optional daemon C++ file in `src/` (simulating shrpx_*.cc with missing libev/OpenSSL)
        (src / "src" / "shrpx_broken_daemon.cc").write_text(
            "#include <nonexistent_tls_libev_header_xyz.h>\nint broken_daemon(void) { return MISSING_SYMBOL; }\n",
            encoding="utf-8",
        )
        _git_init(src)

        # Build build/lib/libgood.a with coverage flags
        obj = src / "build" / "lib" / "good.o"
        ar_path = src / "build" / "lib" / "libgood.a"
        subprocess.run(["clang", "-g", "-O0", "-fprofile-instr-generate", "-fcoverage-mapping", "-c", str(src / "lib" / "good.c"), "-o", str(obj)], check=True)
        subprocess.run(["ar", "rcs", str(ar_path), str(obj)], check=True)

        drv = self.root / "drv_good.c"
        drv.write_text(
            textwrap.dedent(
                """\
                #include <stdio.h>
                extern int good_add(int a, int b);
                int main(void) {
                    int c = getchar();
                    return good_add(c == EOF ? 1 : c, 2) > 0 ? 0 : 1;
                }
                """
            ),
            encoding="utf-8",
        )

        # 1. With --link build/lib/libgood.a, probe MUST succeed without compiling src/shrpx_broken_daemon.cc!
        pr = run_probe(
            self.store,
            driver_file=drv,
            source_root=src,
            input_bytes=b"A",
            link_args=("build/lib/libgood.a",),
        )
        self.assertEqual(pr["exitCode"], 0, f"probe --link libgood.a failed: {pr}")
        self.assertTrue(any(k.endswith("good.c") for k in (pr.get("executedLines") or {})))

        # 2. With explicit --source-file lib/good.c, probe also succeeds without touching shrpx_broken_daemon.cc!
        pr2 = run_probe(
            self.store,
            driver_file=drv,
            source_root=src,
            input_bytes=b"B",
            source_files=("lib/good.c",),
        )
        self.assertEqual(pr2["exitCode"], 0, f"probe --source-file failed: {pr2}")

        # 3. `probe --promote` with --link build/lib/libgood.a also skips shrpx_broken_daemon.cc and passes baseline!
        prom = promote_probe_to_target(
            self.store,
            self.kernel,
            driver_file=drv,
            source_root=src,
            spec_id="ai-good-archive",
            revision="HEAD",
            sanitizer="address",
            link_args=("build/lib/libgood.a",),
            baseline_bytes=b"A",
        )
        self.assertTrue(prom["preflight"]["ok"], f"promote with .a failed: {prom}")

    # ------------------------------------------------------------------
    # P0-C: Challenger rubber-stamp loopholes closed
    # ------------------------------------------------------------------
    def test_p0_c_challenger_cannot_reuse_originator_exp_wrong_subsystem_or_zero_line_probe(self) -> None:
        src = self.root / "chal-repo"
        (src / "http2").mkdir(parents=True)
        (src / "utils").mkdir(parents=True)
        (src / "http2" / "frame.c").write_text("int decode_frame(int x) { return x + 1; }\n", encoding="utf-8")
        (src / "utils" / "hex.c").write_text("int to_hex(int x) { return x & 0xf; }\n", encoding="utf-8")

        record_territory_map(
            self.store,
            source_root=src,
            file_path="http2/frame.c",
            start_line=1,
            end_line=1,
            actor="worker-a",
            invariants="frame decoder increments validated opcode safely",
            state_flow="wire opcode integer -> incremented frame code",
        )

        # Worker A's own experiment on http2/frame.c
        self.store.upsert_node(
            "EXP-workera-1",
            "experiment",
            fingerprint="wa-1",
            payload={"actor": "worker-a", "targetReached": True, "executedLinesByFile": {"http2/frame.c": [1]}},
        )
        # Challenger's experiment that ONLY touched utils/hex.c (wrong subsystem!)
        self.store.upsert_node(
            "EXP-chal-wrongsub",
            "experiment",
            fingerprint="wc-1",
            payload={"actor": "challenger-1", "targetReached": True, "executedLinesByFile": {"utils/hex.c": [1]}},
        )
        # Challenger's probe with 0 executed lines (crashed / failed build)
        self.store.upsert_node(
            "PRB-chal-empty",
            "probe",
            fingerprint="pc-empty",
            payload={"actor": "challenger-1", "executedLines": {}},
        )
        # Challenger's legitimate probe inside http2/frame.c
        self.store.upsert_node(
            "PRB-chal-good",
            "probe",
            fingerprint="pc-good",
            payload={"actor": "challenger-1", "executedLines": {"http2/frame.c": [1]}},
        )

        # 1. Reusing Worker A's EXP-* -> REJECTED
        with self.assertRaisesRegex(ValueError, "not challenger"):
            submit_subsystem_challenge(self.store, subsystem="http2", challenger="challenger-1", verdict="ATTEST_DEEP", counter_experiment="EXP-workera-1", notes="reused", source_root=src)

        # 2. Experiment hitting utils/hex.c for http2 subsystem -> REJECTED
        with self.assertRaisesRegex(ValueError, "none of which belong to subsystem"):
            submit_subsystem_challenge(self.store, subsystem="http2", challenger="challenger-1", verdict="ATTEST_DEEP", counter_experiment="EXP-chal-wrongsub", notes="wrong sub", source_root=src)

        # 3. 0-line PRB-* -> REJECTED
        with self.assertRaisesRegex(ValueError, "0 executed lines"):
            submit_subsystem_challenge(self.store, subsystem="http2", challenger="challenger-1", verdict="ATTEST_DEEP", counter_experiment="PRB-chal-empty", notes="empty probe", source_root=src)

        # 4. Challenger's own probe hitting http2/frame.c -> ACCEPTED
        ok = submit_subsystem_challenge(self.store, subsystem="http2", challenger="challenger-1", verdict="ATTEST_DEEP", counter_experiment="PRB-chal-good", notes="verified http2 frame", source_root=src)
        self.assertEqual(ok["verdict"], "ATTEST_DEEP")

    # ------------------------------------------------------------------
    # P1-A: <=2,500 LoC prefix-grouped subsystems + substantive map record + per-subsystem Epoch 1 gate
    # ------------------------------------------------------------------
    def test_p1_a_flat_large_directory_partitions_and_substantive_epoch1_enforced(self) -> None:
        src = self.root / "flat-lib"
        (src / "lib").mkdir(parents=True)
        # Create >2,500 LoC flat under `lib/` across two prefixes: nghttp2_session* and nghttp2_hd*
        (src / "lib" / "nghttp2_session.c").write_text("\n".join(f"int s_{i}(void) {{ return {i}; }}" for i in range(1600)) + "\n", encoding="utf-8")
        (src / "lib" / "nghttp2_hd.c").write_text("\n".join(f"int h_{i}(void) {{ return {i}; }}" for i in range(1600)) + "\n", encoding="utf-8")

        pfiles = production_files(src)
        by_sub: dict[str, int] = {}
        for f in pfiles:
            by_sub[f["subsystem"]] = by_sub.get(f["subsystem"], 0) + f["lines"]
        self.assertGreaterEqual(len(by_sub), 2, f"flat >2500 LoC lib/ must split into prefix subsystems, got {by_sub}")
        for sub, loc in by_sub.items():
            self.assertLessEqual(loc, MAX_SUBSYSTEM_LOC, f"subsystem {sub} exceeded {MAX_SUBSYSTEM_LOC} LoC ({loc})")

        # 2-char stub on `map record` MUST be rejected
        with self.assertRaisesRegex(ValueError, "substantive architectural description"):
            record_territory_map(self.store, source_root=src, file_path="lib/nghttp2_session.c", start_line=1, end_line=100, actor="w1", invariants="ok", state_flow="ok")

        # Small 2-subsystem repo: 1 notebook + 1 tension in ONLY sub_a must NOT unlock Epoch 1!
        src2 = self.root / "two-subs"
        (src2 / "sub_a").mkdir(parents=True)
        (src2 / "sub_b").mkdir(parents=True)
        (src2 / "sub_a" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
        (src2 / "sub_b" / "b.c").write_text("int b(void) { return 2; }\n", encoding="utf-8")
        for frel in ("sub_a/a.c", "sub_b/b.c"):
            record_territory_map(
                self.store,
                source_root=src2,
                file_path=frel,
                start_line=1,
                end_line=1,
                actor="w1",
                invariants="pure constant return with no shared state",
                state_flow="void arguments -> constant integer status code",
            )
        add_notebook_entry(self.store, module="sub_a", category="invariant", subject="a", note="returns 1", site="sub_a/a.c:1", source_root=src2, actor="w1")
        push_tension(self.store, title="Check a", site="sub_a/a.c:1", question="Can a fail?", source_root=src2, actor="w1")
        ep1 = epoch_status(self.store, src2)
        self.assertFalse(ep1["epoch1Ready"], "Epoch 1 must block when sub_b lacks notebook & tension")
        self.assertTrue(any("sub_b" in b for b in ep1["epoch1Blockers"]))

    # ------------------------------------------------------------------
    # P1-B: `krineon tool` removed, `hunt` requires --tension/--hypothesis & budget <= 5 min, auto_solve=False
    # ------------------------------------------------------------------
    def test_p1_b_tool_removed_and_hunt_bounded_to_thesis_and_5min(self) -> None:
        parser = build_parser()
        sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
        choices = set(sub_actions[0].choices.keys())
        self.assertNotIn("tool", choices, "`krineon tool` backdoor must be removed from CLI")

        # CLI `hunt` without --tension or --hypothesis MUST fail (rc=2)
        rc_noten, _, err_noten = self._cli("hunt", "--spec-id", "ai-drv", "--budget-minutes", "2")
        self.assertEqual(rc_noten, 2)
        self.assertIn("--tension", err_noten)

        # CLI `hunt` with --budget-minutes > 5.0 MUST fail (rc=2)
        src = self.root / "hunt-gate"
        src.mkdir()
        (src / "a.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
        record_territory_map(
            self.store,
            source_root=src,
            file_path="a.c",
            start_line=1,
            end_line=1,
            actor="w1",
            invariants="trivial zero-return entrypoint with no inputs",
            state_flow="void arguments -> zero exit status code",
        )
        ten = push_tension(self.store, title="Test thesis", site="a.c:1", question="Does main crash?", source_root=src, actor="w1")
        rc_cap, _, err_cap = self._cli("hunt", "--spec-id", "ai-drv", "--tension", ten["tensionId"], "--budget-minutes", str(MAX_HUNT_BURST_MINUTES + 1))
        self.assertEqual(rc_cap, 2)
        self.assertIn("must be in (0, 5.0]", err_cap)

        # Inspect default parameters of run_budgeted_hunt
        import inspect
        sig = inspect.signature(run_budgeted_hunt)
        self.assertIs(sig.parameters["auto_solve"].default, False)
        self.assertIs(sig.parameters["allow_native_auto_targets"].default, False)

    # ------------------------------------------------------------------
    # P1-C: 512 KB `kr_socketpair_feed()` zero truncation + `KR_SCOPED_FAULTS` + persistent libFuzzer auto-disarm
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for P1-C SDK physics tests")
    def test_p1_c_socketpair_512kb_no_truncation_and_scoped_faults_auto_disarm(self) -> None:
        src = self.root / "sdk-p1c"
        src.mkdir()
        (src / "helper.c").write_text("int id_fn(int x) { return x; }\n", encoding="utf-8")
        _git_init(src)

        # 1. 512 KB payload through kr_socketpair_feed() (> SO_SNDBUF) MUST deliver all 524,288 bytes intact!
        drv_sp = self.root / "drv_sp_512k.c"
        drv_sp.write_text(
            textwrap.dedent(
                """\
                #include "krineon_fuzz.h"
                #include <stdlib.h>
                #include <unistd.h>
                int main(void) {
                    const size_t total = 512 * 1024;
                    uint8_t *src = (uint8_t *)malloc(total);
                    if (!src) return 2;
                    for (size_t i = 0; i < total; i++) src[i] = (uint8_t)((i * 31u + 7u) & 0xffu);
                    int rfd = -1;
                    ssize_t fed = kr_socketpair_feed(src, total, &rfd, NULL);
                    if (fed != (ssize_t)total || rfd < 0) { free(src); return 3; }
                    size_t got = 0;
                    uint8_t chunk[8192];
                    for (;;) {
                        ssize_t r = read(rfd, chunk, sizeof(chunk));
                        if (r < 0) { if (errno == EINTR) continue; close(rfd); free(src); return 4; }
                        if (r == 0) break;
                        for (ssize_t j = 0; j < r; j++) {
                            if (chunk[j] != src[got + (size_t)j]) { close(rfd); free(src); return 5; }
                        }
                        got += (size_t)r;
                    }
                    close(rfd);
                    free(src);
                    return got == total ? 0 : 6;
                }
                """
            ),
            encoding="utf-8",
        )
        p_sp = run_probe(self.store, driver_file=drv_sp, source_root=src, input_bytes=b"x")
        self.assertEqual(p_sp["exitCode"], 0, f"512KB kr_socketpair_feed truncated or failed: {p_sp}")

        # 2. KR_SCOPED_FAULTS() automatically disarms leaked OOM on early return
        drv_sc = self.root / "drv_scoped.c"
        drv_sc.write_text(
            textwrap.dedent(
                """\
                #include "krineon_fuzz.h"
                #include <stdlib.h>
                static int helper_early_return(void) {
                    KR_SCOPED_FAULTS();
                    kr_oom_set(1, 1);
                    kr_oom_arm();
                    void *p = malloc(32);
                    if (!p) return -1; /* early return WITHOUT manual disarm! */
                    free(p);
                    return 0;
                }
                int main(void) {
                    if (helper_early_return() != -1) return 10;
                    /* Must be auto-disarmed now: subsequent malloc must succeed! */
                    void *ok = malloc(64);
                    if (!ok) return 11;
                    free(ok);
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        p_sc = run_probe(self.store, driver_file=drv_sc, source_root=src, input_bytes=b"x", oom_inject=True)
        self.assertEqual(p_sc["exitCode"], 0, f"KR_SCOPED_FAULTS failed to disarm OOM on early return: {p_sc}")

        # 3. Persistent LLVMFuzzerTestOneInput with leaked kr_oom_arm() auto-disarms via __wrap_LLVMFuzzerTestOneInput!
        if _has_libfuzzer():
            drv_lf = self.root / "drv_lf_leak.c"
            drv_lf.write_text(
                textwrap.dedent(
                    """\
                    #include "krineon_fuzz.h"
                    #include <stdlib.h>
                    int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
                        (void)data; (void)size;
                        /* Intentionally arm OOM and return WITHOUT disarming! */
                        kr_oom_set(1, 2);
                        kr_oom_arm();
                        void *p = malloc(16);
                        if (!p) return 0;
                        free(p);
                        return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            prom = promote_probe_to_target(
                self.store,
                self.kernel,
                driver_file=drv_lf,
                source_root=src,
                spec_id="ai-lf-autodisarm",
                revision="HEAD",
                sanitizer="undefined",
                oom_inject=True,
                baseline_bytes=b"abcd",
            )
            self.assertTrue(prom["nativeFuzzerEntry"])
            fb = build_fuzzer(self.kernel.registry.get("ai-lf-autodisarm"), self.kernel, OracleId.UBSAN_FAULT, self.root / "fb-autodisarm")
            self.assertIsNotNone(fb.binary, f"build_fuzzer with oom_inject failed: {fb.reasons}")
            # Run 50 persistent iterations inside libFuzzer: without auto-disarm, libFuzzer's own C++ allocator would die on iter 1!
            run_lf = subprocess.run([str(fb.binary), "-runs=50"], capture_output=True, text=True, timeout=30)
            self.assertEqual(run_lf.returncode, 0, f"libFuzzer crashed due to leaked OOM arming: {run_lf.stderr[-400:]}")


if __name__ == "__main__":
    unittest.main()
