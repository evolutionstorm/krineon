"""End-to-end tests for Krineon v2.4: Researcher-Referee Contract (P0-1..P0-5 & P1-1..P1-4)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from krineon.cli import build_parser
from krineon.discovery.budgeted_hunt import run_budgeted_hunt
from krineon.discovery.hypotheses import run_experiment
from krineon.discovery.probe import promote_probe_to_target, run_probe
from krineon.discovery.research_loop import (
    MAX_CHUNK_LINES,
    add_notebook_entry,
    advance_epoch,
    build_subsystem_challenge_packet,
    claim_tension,
    epoch_status,
    justify_skip_file,
    list_tensions,
    push_tension,
    record_territory_map,
    submit_subsystem_challenge,
    submit_tension,
    territory_status,
)
from krineon.discovery.surfaces import finish_campaign, seed_ledger
from krineon.kernel import IngressSpec, KernelError, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore
from krineon.store.coverage import add_surface, audit_ledger, mark_cells

REPO_ROOT = Path(__file__).resolve().parents[1]
RETIRED_SCANNER_VERBS = (
    "prepass",
    "variants",
    "mine-invariants",
    "compose",
    "harness",
    "explore-flow",
    "differential",
    "topology",
    "solve",
    "questions",
    "schedule",
    "calibrate-slice",
)


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@krineon.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Krineon Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)


def _has_clang_cov() -> bool:
    return bool(shutil.which("clang") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"))


class ResearcherRefereeV24Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v24-")
        self.root = Path(self._tmp.name)
        self.campaign = self.root / "campaign"
        self.store = CampaignStore(self.campaign)
        self.kernel = ProofKernel(self.campaign)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # P0-1: Hard-remove all programmatic scanner/auto-harness verbs & restrict hunt to AI-authored targets
    # ------------------------------------------------------------------
    def test_p0_1_retired_scanner_verbs_removed_and_hunt_blocks_auto_smoke(self) -> None:
        parser = build_parser()
        sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
        choices = set(sub_actions[0].choices.keys())

        for retired in RETIRED_SCANNER_VERBS:
            self.assertNotIn(retired, choices, f"retired programmatic verb {retired!r} must be hard-removed from CLI")
        for required in ("probe", "hunt", "map", "notebook", "queue", "run-experiment", "challenge", "epoch", "verify", "finish"):
            self.assertIn(required, choices)

        # `hunt` MUST reject any TargetSpec tagged origin="auto-smoke"
        src = self.root / "auto-smoke-repo"
        src.mkdir()
        (src / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
        _git_init(src)
        auto_spec = TargetSpec(
            spec_id="auto-smoke-tgt",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(src),
            revision="HEAD",
            build_command=("cc", "main.c", "-o", "{out}/target"),
            ingress=IngressSpec(kind="stdin"),
            metadata={"origin": "auto-smoke"},
        )
        self.kernel.registry.register(auto_spec)
        with self.assertRaisesRegex(KernelError, "strictly restricted to AI-authored targets"):
            run_budgeted_hunt(self.store, self.kernel, ["auto-smoke-tgt"], oracle_id=OracleId.ASAN_FAULT, max_rounds=1)

    # ------------------------------------------------------------------
    # P0-2: Territory Read-and-Decomposition Odometer (<=300-line cap, skip review, stale invalidation)
    # ------------------------------------------------------------------
    def test_p0_2_territory_odometer_300_line_cap_and_skip_challenge(self) -> None:
        src = self.root / "terr-repo"
        (src / "core").mkdir(parents=True)
        # 350-line production file + generated table file
        body = "\n".join(f"int fn_{i}(int x) {{ return x + {i}; }}" for i in range(1, 351)) + "\n"
        (src / "core" / "big.c").write_text(body, encoding="utf-8")
        (src / "core" / "tables.c").write_text("const int k_table[4] = {1, 2, 3, 4};\n", encoding="utf-8")

        st0 = territory_status(self.store, src)
        self.assertEqual(st0["totalProductionFiles"], 2)
        self.assertEqual(st0["unmappedCode"], 351)

        # >300-line whole-file skim MUST be refused!
        with self.assertRaisesRegex(ValueError, f"<= {MAX_CHUNK_LINES} lines"):
            record_territory_map(
                self.store,
                source_root=src,
                file_path="core/big.c",
                start_line=1,
                end_line=350,
                actor="worker-a",
                invariants="pure arithmetic functions without global state",
                state_flow="caller integer input -> pure arithmetic return",
            )

        # Two bounded <=300-line chunks cover core/big.c completely
        record_territory_map(
            self.store,
            source_root=src,
            file_path="core/big.c",
            start_line=1,
            end_line=200,
            actor="worker-a",
            invariants="pure arithmetic fn_1..fn_200 without globals",
            state_flow="caller integer input -> pure arithmetic return",
        )
        record_territory_map(
            self.store,
            source_root=src,
            file_path="core/big.c",
            start_line=201,
            end_line=350,
            actor="worker-a",
            invariants="pure arithmetic fn_201..fn_350 without globals",
            state_flow="caller integer input -> pure arithmetic return",
        )
        justify_skip_file(
            self.store,
            source_root=src,
            file_path="core/tables.c",
            actor="worker-a",
            reason="pure constant lookup table",
        )
        st1 = territory_status(self.store, src)
        self.assertEqual(st1["unmappedCode"], 0)
        self.assertEqual(st1["mappedPct"], 100.0)
        self.assertEqual(len(st1["unchallengedSkips"]), 1)

        # Editing line 50 invalidates chunk 1-200 automatically!
        (src / "core" / "big.c").write_text(body.replace("return x + 50;", "return x + 51;"), encoding="utf-8")
        st2 = territory_status(self.store, src)
        self.assertEqual(st2["unmappedCode"], 200)
        self.assertTrue(st2["staleMaps"])

    # ------------------------------------------------------------------
    # P0-3, P0-4, P1-2: AI Blackboard + Tension Queue + Execution-Reach Odometer + Probe --promote
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for execution-reach odometer test")
    def test_p0_3_p0_4_p1_2_notebook_queue_reach_odometer_and_probe_promote(self) -> None:
        src = self.root / "two-mod"
        (src / "parser").mkdir(parents=True)
        (src / "store").mkdir(parents=True)
        (src / "parser" / "frame.c").write_text(
            textwrap.dedent(
                """\
                #include <stddef.h>
                int parse_hdr(const unsigned char *b, size_t n, int *out_sz) {
                    if (n < 4) return -1;
                    if (b[0] != 'M' || b[1] != 'G') return -2;
                    *out_sz = (int)b[2];
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        (src / "store" / "ring.c").write_text(
            textwrap.dedent(
                """\
                #include <stddef.h>
                int commit_ring(int sz) {
                    if (sz < 8) return 0;
                    if (sz > 32) return -1;
                    return sz * 2;
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)

        # Compound AI mental model in notebook
        add_notebook_entry(
            self.store,
            module="parser",
            category="ownership",
            subject="frame_buf",
            note="caller owns input buffer; parse_hdr returns 0 on valid magic 'MG'",
            site="parser/frame.c:4",
            source_root=src,
            actor="worker-a",
        )

        # Map both endpoints before pushing cross-file tension (v2.5 P0-1 Mapped-Both-Ends gate)
        record_territory_map(
            self.store,
            source_root=src,
            file_path="parser/frame.c",
            start_line=1,
            end_line=7,
            actor="worker-a",
            invariants="validates length >= 4 and magic bytes before writing out_sz",
            state_flow="raw wire buffer -> parsed frame size output pointer",
        )
        record_territory_map(
            self.store,
            source_root=src,
            file_path="store/ring.c",
            start_line=1,
            end_line=6,
            actor="worker-a",
            invariants="rejects ring commit sizes above thirty two bytes",
            state_flow="parsed frame size -> doubled ring commit length",
        )

        # Push cross-file tension onto durable queue
        ten = push_tension(
            self.store,
            title="Unchecked header size flows into ring commit",
            site="parser/frame.c:5",
            second_site="store/ring.c:4",
            question="Can crafted header size >32 bypass commit_ring bounds check?",
            source_root=src,
            actor="worker-a",
        )
        self.assertTrue(ten["tensionId"].startswith("TENSION-"))

        # Fresh stateless subagent claims tension -> Notebook card auto-injected!
        claimed = claim_tension(self.store, worker="worker-fresh-1", source_root=src)
        self.assertTrue(claimed["claimed"])
        self.assertEqual(claimed["tensionId"], ten["tensionId"])
        self.assertIn("frame_buf", claimed["notebookCard"])

        # AI writes its own 15-line bespoke micro-driver
        drv = self.root / "ai_driver.c"
        drv.write_text(
            textwrap.dedent(
                """\
                #include <stdio.h>
                extern int parse_hdr(const unsigned char *b, size_t n, int *out_sz);
                extern int commit_ring(int sz);
                int main(void) {
                    unsigned char buf[64];
                    size_t n = fread(buf, 1, sizeof(buf), stdin);
                    int sz = 0;
                    if (parse_hdr(buf, n, &sz) != 0) return 0;
                    return commit_ring(sz) < 0 ? 0 : 0;
                }
                """
            ),
            encoding="utf-8",
        )

        # Run #1: shallow input hits magic guard at line 4 -> reached == False + blockedAt!
        exp1 = run_experiment(
            self.store,
            tension_id=ten["tensionId"],
            harness_file=drv,
            source_root=src,
            input_bytes=b"BAD!",
        )
        self.assertFalse(exp1["reached"])
        self.assertEqual(exp1["status"], "INCONCLUSIVE_UNREACHED")
        self.assertIsNotNone(exp1["blockedAt"])

        # Attempting to close TENSION-* with an unreached experiment MUST fail!
        with self.assertRaisesRegex(ValueError, "reached=False"):
            submit_tension(
                self.store,
                tension_id=ten["tensionId"],
                worker="worker-fresh-1",
                resolution="falsified-safe",
                evidence=exp1["experimentId"],
                guards=("store/ring.c:4-4",),
                notes="tried bad input, didn't crash",
                source_root=src,
            )

        # Run #2: AI adapts input to satisfy magic 'MG' + sz=16 -> reached == True!
        exp2 = run_experiment(
            self.store,
            tension_id=ten["tensionId"],
            harness_file=drv,
            source_root=src,
            input_bytes=b"MG\x10\x00",
        )
        self.assertTrue(exp2["reached"])
        self.assertEqual(exp2["status"], "REACHED_SAFE")
        self.assertTrue(all(sh["reached"] for sh in exp2["siteHits"]))

        # Closing TENSION-* with reached==True EXP-* + --guard succeeds!
        closed = submit_tension(
            self.store,
            tension_id=ten["tensionId"],
            worker="worker-fresh-1",
            resolution="falsified-safe",
            evidence=exp2["experimentId"],
            guards=("store/ring.c:4-4",),
            notes="verified sz > 32 guard reached and enforced",
            source_root=src,
        )
        self.assertEqual(closed["status"], "resolved")

        # P1-2: Promote AI-authored micro-driver via `probe --promote` into an `origin='ai-bespoke'` TargetSpec for `hunt`
        prom = promote_probe_to_target(
            self.store,
            self.kernel,
            driver_file=drv,
            source_root=src,
            spec_id="ai-ring-fuzz",
            revision="HEAD",
            sanitizer="address",
            baseline_bytes=b"MG\x10\x00",
            actor="worker-fresh-1",
        )
        self.assertEqual(prom["origin"], "ai-bespoke")
        self.assertTrue(prom["preflight"]["ok"])
        spec = self.kernel.registry.get("ai-ring-fuzz")
        self.assertEqual(spec.metadata["origin"], "ai-bespoke")

    # ------------------------------------------------------------------
    # P0-5: Ban prose-only clean & --surface all bulk waivers
    # ------------------------------------------------------------------
    def test_p0_5_ban_prose_clean_and_surface_all_waivers(self) -> None:
        s1 = add_surface(self.store, kind="codebase", name="whole codebase")["surfaceId"]
        s2 = add_surface(self.store, kind="native", name="mod", file_path="a.c")["surfaceId"]
        prose = self.store.put_blob(b"read it, looks clean")
        # Prose-only blob rejected even on codebase surface
        with self.assertRaisesRegex(ValueError, "executable dynamic evidence"):
            mark_cells(self.store, surfaces=[s1], bug_classes=["data-exposure"], status="clean", actor="a", notes="ok", evidence=[prose])
        # --surface all bulk waiver unconditionally banned
        with self.assertRaisesRegex(ValueError, "--surface all bulk waivers are banned"):
            mark_cells(self.store, surfaces=["all"], bug_classes=["oauth"], status="waived", actor="a", notes="skip all")
        self.assertTrue(s2)

    # ------------------------------------------------------------------
    # P1-1 & P1-3: Mandatory Originator-Disjoint Challenger + 3 Exploration Epochs -> Finish
    # ------------------------------------------------------------------
    def test_p1_1_and_p1_3_challenger_reject_shallow_attest_deep_and_3_epochs(self) -> None:
        src = self.root / "epoch-repo"
        (src / "core").mkdir(parents=True)
        (src / "core" / "auth.c").write_text(
            "int check_role(int r) {\n    if (r < 0) return -1;\n    return r;\n}\n",
            encoding="utf-8",
        )
        _git_init(src)
        seed_ledger(self.store, src)

        # Epoch 1: finish is locked, epoch --advance fails until territory + notebook + tension exist
        self.assertFalse(epoch_status(self.store, src)["epoch1Ready"])
        self.assertFalse(advance_epoch(self.store, src)["advanced"])
        self.assertFalse(finish_campaign(self.store, src)["finished"])

        # Complete Epoch 1 artifacts
        record_territory_map(
            self.store,
            source_root=src,
            file_path="core/auth.c",
            start_line=1,
            end_line=4,
            actor="worker-a",
            invariants="rejects negative role before dispatch",
            state_flow="caller integer role -> validated role return",
        )
        add_notebook_entry(self.store, module="core", category="invariant", subject="role", note="must be >= 0", site="core/auth.c:2", source_root=src, actor="worker-a")
        t1 = push_tension(self.store, title="Negative role check", site="core/auth.c:2", question="Can r wrap?", source_root=src, actor="worker-a")

        # Advance Epoch 1 -> Epoch 2
        adv12 = advance_epoch(self.store, src)
        self.assertTrue(adv12["advanced"])
        self.assertEqual(adv12["currentEpoch"], 2)
        # Epoch 2 -> 3 still blocked while tension is open!
        self.assertFalse(advance_epoch(self.store, src)["advanced"])

        # Record a reached:true experiment and close T1
        self.store.upsert_node(
            "EXP-e2-001",
            "experiment",
            fingerprint="e2-001",
            payload={"stage": "experiment", "origin": "ai-bespoke", "targetReached": True, "reached": True, "executedLinesByFile": {"core/auth.c": [1, 2, 3]}, "touchedFiles": ["core/auth.c"]},
        )
        submit_tension(self.store, tension_id=t1["tensionId"], worker="worker-a", resolution="falsified-safe", evidence="EXP-e2-001", guards=("core/auth.c:2-2",), notes="checked", source_root=src)

        # Advance Epoch 2 -> Epoch 3
        adv23 = advance_epoch(self.store, src)
        self.assertTrue(adv23["advanced"])
        self.assertEqual(adv23["currentEpoch"], 3)

        # Finish STILL blocked because subsystem `core` has not been challenged!
        fin_pre = finish_campaign(self.store, src)
        self.assertFalse(fin_pre["finished"])
        self.assertTrue(any("ATTEST_DEEP" in b for b in fin_pre["blockers"]))

        # Challenger packet exposes blind-read files + originators
        pkt = build_subsystem_challenge_packet(self.store, subsystem="core", source_root=src)
        self.assertIn("worker-a", pkt["originators"])
        self.assertTrue(pkt["phase1BlindReadFiles"])

        # Originator CANNOT challenge own subsystem!
        with self.assertRaisesRegex(ValueError, "originator-disjoint"):
            submit_subsystem_challenge(
                self.store,
                subsystem="core",
                challenger="worker-a",
                verdict="ATTEST_DEEP",
                counter_experiment="EXP-e2-001",
                notes="self-rubber-stamp",
                source_root=src,
            )

        # Disjoint Challenger issues REJECT_SHALLOW -> pushes new TENSION-* & reverts Epoch 3 -> Epoch 2!
        rej = submit_subsystem_challenge(
            self.store,
            subsystem="core",
            challenger="challenger-1",
            verdict="REJECT_SHALLOW",
            new_tensions=("core/auth.c:3|Upper bound role overflow|What if r > MAX_ROLE?",),
            notes="Worker A never checked upper bound of role",
            source_root=src,
        )
        self.assertEqual(len(rej["pushedTensions"]), 1)
        self.assertEqual(epoch_status(self.store, src)["currentEpoch"], 2)
        self.assertEqual(len(list_tensions(self.store, status="open")), 1)

        # Resolve the challenger's new tension, re-advance to Epoch 3, and pass ATTEST_DEEP with counter-experiment
        submit_tension(self.store, tension_id=rej["pushedTensions"][0], worker="worker-b", resolution="falsified-safe", evidence="EXP-e2-001", guards=("core/auth.c:2-3",), notes="verified upper bound", source_root=src)
        self.assertTrue(advance_epoch(self.store, src)["advanced"])
        self.store.upsert_node("PRB-chal-1", "probe", fingerprint="chal-1", payload={"origin": "ai-bespoke", "actor": "challenger-1", "executedLines": {"core/auth.c": [1, 2, 3]}})
        att = submit_subsystem_challenge(
            self.store,
            subsystem="core",
            challenger="challenger-1",
            verdict="ATTEST_DEEP",
            counter_experiment="PRB-chal-1",
            notes="counter-probe failed to break role guard",
            source_root=src,
        )
        self.assertEqual(att["verdict"], "ATTEST_DEEP")

        # Mark ledger cells decided, then finish unlocks!
        for c in audit_ledger(self.store, src)["items"]:
            if c["surfaceKind"] == "codebase":
                mark_cells(self.store, surfaces=[c["surfaceId"]], bug_classes=[c["bugClass"]], status="waived", actor="worker-a", notes="scoped", source_root=src)
            else:
                mark_cells(self.store, surfaces=[c["surfaceId"]], bug_classes=[c["bugClass"]], status="clean", actor="worker-a", notes="verified", evidence=["EXP-e2-001"], guards=["core/auth.c:2-2"], source_root=src)
        fin_ok = finish_campaign(self.store, src)
        self.assertTrue(fin_ok["finished"], f"unexpected blockers: {fin_ok['blockers']}")
        self.assertEqual(fin_ok["epoch"]["currentEpoch"], 3)
        self.assertEqual(fin_ok["territory"]["unmappedCode"], 0)

    # ------------------------------------------------------------------
    # 4 Composable Runtime-Physics Building Blocks:
    # krineon_fuzz.h SDK (OOM/IO/desocket/invariant) + CustomMutator + build-context + mutationRejectionOdometer
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for krineon_fuzz.h SDK & CustomMutator tests")
    def test_v24_runtime_physics_sdk_custom_mutator_build_context_and_desocketing(self) -> None:
        from krineon.discovery.compile_ctx import extract_build_context
        from krineon.discovery.fuzz_build import build_fuzzer

        src = self.root / "sdk-repo"
        (src / "lib").mkdir(parents=True)
        (src / "build" / "gen").mkdir(parents=True)
        (src / "lib" / "proto.c").write_text(
            textwrap.dedent(
                """\
                #include <stdint.h>
                #include <stdlib.h>
                #include <unistd.h>
                int parse_from_fd(int fd) {
                    unsigned char buf[16];
                    ssize_t n = read(fd, buf, sizeof(buf));
                    if (n <= 0) return -1;
                    void *p = malloc(32);
                    if (!p) return -99;
                    free(p);
                    return (int)n;
                }
                """
            ),
            encoding="utf-8",
        )
        _git_init(src)

        # Block 1 & 4: Zero-boilerplate #include "krineon_fuzz.h" with OOM injection + in-process socketpair + wire export
        drv = self.root / "sdk_driver.c"
        drv.write_text(
            textwrap.dedent(
                """\
                #include "krineon_fuzz.h"
                extern int parse_from_fd(int fd);
                int main(void) {
                    unsigned char raw[64];
                    size_t n = fread(raw, 1, sizeof(raw), stdin);
                    kr_cursor_t c;
                    kr_cursor_init(&c, raw, n);
                    kr_oom_set(1, 1);
                    int rfd = -1;
                    if (kr_socketpair_feed((const uint8_t *)"HELLO", 5, &rfd, NULL) < 0) return 1;
                    kr_export_wire_replay((const uint8_t *)"HELLO", 5);
                    kr_oom_arm();
                    int rc = parse_from_fd(rfd);
                    kr_oom_disarm();
                    close(rfd);
                    kr_cursor_cleanup(&c);
                    return rc == -99 ? 55 : 0;
                }
                """
            ),
            encoding="utf-8",
        )
        wire_out = self.root / "exported_wire.bin"
        p_sdk = run_probe(
            self.store,
            driver_file=drv,
            source_root=src,
            input_bytes=b"1234",
            oom_inject=True,
            export_wire=wire_out,
        )
        self.assertEqual(p_sdk["exitCode"], 55, f"OOM hook + socketpair should return -99 -> 55, stderr={p_sdk['stderrTail']}")
        self.assertEqual(wire_out.read_bytes(), b"HELLO")

        # Block 2: First-class LLVMFuzzerTestOneInput + LLVMFuzzerCustomMutator (with kr_crc32) in BOTH probe AND hunt!
        cm_drv = self.root / "custom_mut_driver.c"
        cm_drv.write_text(
            textwrap.dedent(
                """\
                #include "krineon_fuzz.h"
                int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
                    if (size < 8) return 0;
                    uint32_t want = kr_crc32(data + 4, size - 4);
                    uint32_t got = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) | ((uint32_t)data[2] << 8) | (uint32_t)data[3];
                    if (want != got) return 0;
                    return 0;
                }
                size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed) {
                    if (max_size < 8) return size;
                    if (size < 8) size = 8;
                    data[4] = (uint8_t)(seed & 0xff);
                    uint32_t crc = kr_crc32(data + 4, size - 4);
                    data[0] = (uint8_t)(crc >> 24); data[1] = (uint8_t)(crc >> 16);
                    data[2] = (uint8_t)(crc >> 8);  data[3] = (uint8_t)crc;
                    return size;
                }
                """
            ),
            encoding="utf-8",
        )
        p_cm = run_probe(self.store, driver_file=cm_drv, source_root=src, input_bytes=b"\x00" * 8)
        self.assertEqual(p_cm["exitCode"], 0)
        prom_cm = promote_probe_to_target(
            self.store,
            self.kernel,
            driver_file=cm_drv,
            source_root=src,
            spec_id="ai-crc-mutator",
            revision="HEAD",
            sanitizer="address",
            baseline_bytes=b"\x00" * 8,
        )
        self.assertTrue(prom_cm["nativeFuzzerEntry"])
        self.assertTrue(prom_cm["hasCustomMutator"])

        # Verify build_fuzzer builds native libFuzzer preserving LLVMFuzzerCustomMutator!
        fb = build_fuzzer(self.kernel.registry.get("ai-crc-mutator"), self.kernel, OracleId.ASAN_FAULT, self.root / "fb-cm")
        self.assertIsNotNone(fb.binary, f"native custom-mutator fuzzer failed: {fb.reasons}")
        self.assertEqual(fb.strategy, "native-libfuzzer-custom-mutator")

        # Block 3: build-context extracts compile_commands.json flags, generated headers, and static .a archives
        (src / "build" / "gen" / "config.h").write_text("#define HAVE_NGHTTP2 1\n", encoding="utf-8")
        (src / "build" / "libproto.a").write_bytes(b"!<arch>\n")
        import json
        (src / "build" / "compile_commands.json").write_text(
            json.dumps(
                [
                    {
                        "directory": str((src / "build").resolve()),
                        "file": str((src / "lib" / "proto.c").resolve()),
                        "arguments": ["clang", "-DHAVE_SSL=1", "-I../lib", "-Igen", "-c", "../lib/proto.c"],
                    }
                ]
            ),
            encoding="utf-8",
        )
        bctx = extract_build_context(src, file_path="lib/proto.c")
        self.assertIn("-DHAVE_SSL=1", bctx["semanticFlags"])
        self.assertTrue(any(a.endswith("libproto.a") for a in bctx["staticArchives"]))
        self.assertTrue(any("gen" in inc for inc in bctx["generatedIncludeDirs"]))


if __name__ == "__main__":
    unittest.main()
