"""Neutral local regression tests for Krineon v2.8 precision gates (4 upgrades)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from krineon.discovery.microscopes import cpg_index, cpg_query
from krineon.discovery.probe import detect_http_header_differential, run_probe
from krineon.discovery.research_loop import (
    add_notebook_entry,
    claim_tension,
    epoch_status,
    production_files,
    push_tension,
    record_territory_map,
    set_campaign_scope,
    submit_tension,
)
from krineon.kernel import ProofKernel
from krineon.store import CampaignStore


def _seed_reached_exp(store: CampaignStore, exp_id: str, *, actor: str, file_path: str, lines: list[int], probe_id: str = "", tension_id: str = "") -> None:
    store.upsert_node(
        exp_id,
        "experiment",
        fingerprint=exp_id,
        payload={
            "actor": actor,
            "targetReached": True,
            "status": "REACHED_SAFE",
            "tensionId": tension_id or None,
            "probeId": probe_id or None,
            "touchedFiles": [file_path],
            "executedLinesByFile": {file_path: lines},
        },
    )


class KrineonV28PrecisionGatesTests(unittest.TestCase):
    def test_upgrade1_exhaust_all_consumers_gate_on_confirmed_primitive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v28-cons-") as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "core").mkdir(parents=True)
            (src / "core" / "carrier.py").write_text(
                "def read_carrier(ctx):\n"
                "    return ctx.get('args')\n\n"
                "def consumer_render(ctx):\n"
                "    return read_carrier(ctx)\n\n"
                "def consumer_resume(ctx):\n"
                "    return read_carrier(ctx)\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "camp") as store:
                m = record_territory_map(
                    store,
                    source_root=src,
                    file_path="core/carrier.py",
                    start_line=1,
                    end_line=8,
                    actor="worker-a",
                    invariants="carrier must retain validated scope across every consumer",
                    state_flow="read_carrier feeds both consumer_render and consumer_resume",
                )
                cpg_index(store, source_root=src, actor="worker-a")
                q = cpg_query(
                    store,
                    from_map=m["mapId"],
                    kind="callers",
                    target="read_carrier",
                    source_root=src,
                    actor="worker-a",
                )
                cq_id = q["observationId"]
                t = push_tension(
                    store,
                    title="Carrier key omits scope parameter",
                    site="core/carrier.py:1",
                    second_site="core/carrier.py:4",
                    module="core",
                    question="Does omitting scope leak across any caller of read_carrier?",
                    source_root=src,
                    actor="worker-a",
                )
                _seed_reached_exp(store, "EXP-prim", actor="worker-a", file_path="core/carrier.py", lines=[1, 2, 4, 5], tension_id=t["tensionId"])
                sub = submit_tension(
                    store,
                    tension_id=t["tensionId"],
                    worker="worker-a",
                    resolution="confirmed-primitive",
                    evidence="EXP-prim",
                    produces=("guard-bypass",),
                    apparent_limit="Only tested inside consumer_render with benign local state",
                    notes="scope omission confirmed in carrier",
                    source_root=src,
                )
                esc_id = sub["escalationTensionId"]

                claimed = claim_tension(store, worker="worker-b", tension_id=esc_id, source_root=src)
                self.assertTrue(claimed["exhaustAllConsumersRequired"])
                self.assertIn("EXHAUST-ALL-CONSUMERS GATE", claimed["subagentDirective"])

                _seed_reached_exp(store, "EXP-c1", actor="worker-b", file_path="core/carrier.py", lines=[4, 5], tension_id=esc_id)
                _seed_reached_exp(store, "EXP-c2", actor="worker-b", file_path="core/carrier.py", lines=[7, 8], tension_id=esc_id)

                rubric = {
                    "rubric_authority": "Checked authority-bearing tokens and bound handles inside carrier arguments.",
                    "rubric_two_principal": "Modeled isolated Account B setup opened by Account A across separate sessions.",
                    "rubric_desync": "Verified visible target matches executed handler across both consumer paths.",
                }

                # (a) Refused without --consumer-query
                with self.assertRaises(ValueError) as cm_no_q:
                    submit_tension(
                        store,
                        tension_id=esc_id,
                        worker="worker-b",
                        resolution="condition-blocked",
                        evidence="EXP-c1",
                        guards=("core/carrier.py:1-2",),
                        notes="tried one scenario only",
                        source_root=src,
                        **rubric,
                    )
                self.assertIn("--consumer-query", str(cm_no_q.exception))

                # (b) Refused after testing only 1 of 2 CPG callers
                with self.assertRaises(ValueError) as cm_one:
                    submit_tension(
                        store,
                        tension_id=esc_id,
                        worker="worker-b",
                        resolution="condition-blocked",
                        evidence="EXP-c1",
                        guards=("core/carrier.py:1-2",),
                        consumer_query=cq_id,
                        consumers_tested=("consumer_render|EXP-c1",),
                        notes="only tested render path",
                        source_root=src,
                        **rubric,
                    )
                self.assertIn("Exhaust-All-Consumers", str(cm_one.exception))

                # (c) Succeeds once EVERY distinct CPG consumer is tested with reached EXP-*
                ok = submit_tension(
                    store,
                    tension_id=esc_id,
                    worker="worker-b",
                    resolution="condition-blocked",
                    evidence="EXP-c1",
                    guards=("core/carrier.py:1-2",),
                    consumer_query=cq_id,
                    consumers_tested=("consumer_render|EXP-c1", "consumer_resume|EXP-c2"),
                    notes="exhausted both render and resume consumers dynamically",
                    source_root=src,
                    **rubric,
                )
                self.assertEqual(ok["resolution"], "condition-blocked")
                self.assertEqual(len(ok["consumerExhaustion"]["testedConsumers"]), 2)

    def test_upgrade2_cross_boundary_wire_quota_on_multi_dir_scopes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v28-wire-") as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "server").mkdir(parents=True)
            (src / "client").mkdir(parents=True)
            (src / "server" / "emit.py").write_text("def emit_frame(x):\n    return x\n", encoding="utf-8")
            (src / "client" / "recv.py").write_text("def recv_frame(y):\n    return y\n", encoding="utf-8")

            with CampaignStore(root / "camp") as store:
                set_campaign_scope(store, scope_dirs=("server", "client"))
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="server/emit.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="server frame serialization must encode canonical cache key",
                    state_flow="emit_frame serializes state across wire boundary to client",
                )
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="client/recv.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="client cache stores frame keyed by server-declared scope",
                    state_flow="recv_frame decodes wire payload into client segment store",
                )
                add_notebook_entry(store, module="server", category="invariant", subject="emit", note="emits framed headers", site="server/emit.py:1", source_root=src)
                add_notebook_entry(store, module="client", category="invariant", subject="recv", note="decodes framed headers", site="client/recv.py:1", source_root=src)

                # Push 4 single-side tensions (0% cross-boundary) -> Epoch 1 MUST block on 30% wire quota!
                for idx in range(4):
                    side = "server/emit.py:1" if idx < 3 else "client/recv.py:1"
                    mod = "server" if idx < 3 else "client"
                    push_tension(
                        store,
                        title=f"Single-side check {idx}",
                        site=side,
                        module=mod,
                        question=f"Does local check {idx} validate inputs?",
                        source_root=src,
                        actor="worker-a",
                    )

                st_bad = epoch_status(store, src)
                self.assertTrue(st_bad["crossBoundaryQuota"]["active"])
                self.assertFalse(st_bad["crossBoundaryQuota"]["satisfied"])
                self.assertFalse(st_bad["epoch1Ready"])
                self.assertTrue(any("Cross-Boundary Wire Quota" in b for b in st_bad["epoch1Blockers"]))

                # Push 2 cross-boundary tensions (server -> client): 2/6 = 33.3% >= 30% -> quota satisfied!
                for idx in range(2):
                    push_tension(
                        store,
                        title=f"Wire desync {idx}",
                        site="server/emit.py:1",
                        second_site="client/recv.py:1",
                        module="server",
                        question=f"Can producer frame {idx} confuse consumer cache lookup?",
                        source_root=src,
                        actor="worker-a",
                    )

                st_ok = epoch_status(store, src)
                self.assertTrue(st_ok["crossBoundaryQuota"]["satisfied"])
                self.assertGreaterEqual(st_ok["crossBoundaryQuota"]["actualPct"], 30.0)
                self.assertTrue(st_ok["epoch1Ready"], st_ok["epoch1Blockers"])

    def test_upgrade3_zero_map_credit_for_non_shipped_tooling_directories(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v28-noship-") as tmp:
            root = Path(tmp)
            src = root / "src"
            for rel in (
                "runtime/core.py",
                "bench/perf.py",
                "benchmarks/suite.py",
                "evals/grade.py",
                "examples/sample.py",
                "codemod/rewrite.js",
                "codemods/migrate.ts",
                "packages/sub/examples/demo.py",
            ):
                p = src / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x = 1\ny = 2\n", encoding="utf-8")

            listed = [f["filePath"] for f in production_files(src)]
            self.assertEqual(listed, ["runtime/core.py"])

            with CampaignStore(root / "camp") as store:
                for blocked in (
                    "bench/perf.py",
                    "benchmarks/suite.py",
                    "evals/grade.py",
                    "examples/sample.py",
                    "codemod/rewrite.js",
                    "codemods/migrate.ts",
                    "packages/sub/examples/demo.py",
                ):
                    with self.assertRaises(ValueError) as cm:
                        record_territory_map(
                            store,
                            source_root=src,
                            file_path=blocked,
                            start_line=1,
                            end_line=2,
                            actor="worker-a",
                            invariants="attempting to claim map credit on tooling directory",
                            state_flow="tooling script runs outside shipped production code",
                        )
                    self.assertIn("0 map credit", str(cm.exception))

    def test_upgrade4_multi_tier_compose_probe_nudge_blocks_standalone_header_closure(self) -> None:
        # 1. Direct detector check on duplicate headers / CL+TE
        raw_dup = b"POST /api HTTP/1.1\r\nHost: a.local\r\nHost: b.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        detected, reasons = detect_http_header_differential(raw_dup, "", "", mode="python-trace")
        self.assertTrue(detected)
        self.assertGreaterEqual(len(reasons), 2)
        det_compose, _ = detect_http_header_differential(raw_dup, "", "", mode="compose-multi-tier")
        self.assertFalse(det_compose)

        # 2. End-to-end standalone probe -> nudge -> standalone closure blocked -> unblocked by compose-multi-tier probe
        with tempfile.TemporaryDirectory(prefix="krineon-v28-hdr-") as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "http").mkdir(parents=True)
            (src / "http" / "parser.py").write_text(
                "def parse_req(raw: bytes) -> int:\n"
                "    return len(raw)\n",
                encoding="utf-8",
            )
            drv = root / "drv.py"
            drv.write_text(
                "import sys\n"
                "from http.parser import parse_req\n"
                "data = open(sys.argv[1], 'rb').read()\n"
                "print('duplicate-header accepted len=', parse_req(data))\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "camp") as store:
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="http/parser.py",
                    start_line=1,
                    end_line=2,
                    actor="worker-a",
                    invariants="duplicate framing headers must be rejected identically across tiers",
                    state_flow="raw bytes enter parse_req without duplicate header check",
                )
                t = push_tension(
                    store,
                    title="Duplicate Host and CL/TE framing permissiveness",
                    site="http/parser.py:1",
                    module="http",
                    question="Does standalone parser accept duplicate Host and CL+TE headers?",
                    source_root=src,
                    actor="worker-a",
                )
                kernel = ProofKernel(root / "state")
                prb = run_probe(
                    store,
                    kernel,
                    driver_file=drv,
                    source_root=src,
                    input_bytes=raw_dup,
                    question_id=t["tensionId"],
                    actor="worker-a",
                )
                self.assertTrue(prb["headerDifferentialDetected"])
                self.assertTrue(prb["requiresComposeProbe"])
                self.assertIn("--compose-file", prb["multiTierComposeNudge"])

                _seed_reached_exp(
                    store,
                    "EXP-hdr01",
                    actor="worker-a",
                    file_path="http/parser.py",
                    lines=[1, 2],
                    probe_id=prb["probeId"],
                    tension_id=t["tensionId"],
                )

                # Standalone closure MUST be blocked until tested behind a reverse proxy via probe --compose-file!
                with self.assertRaises(ValueError) as cm_blk:
                    submit_tension(
                        store,
                        tension_id=t["tensionId"],
                        worker="worker-a",
                        resolution="falsified-safe",
                        evidence="EXP-hdr01",
                        guards=("http/parser.py:1-2",),
                        notes="standalone parser did not crash on duplicate headers",
                        source_root=src,
                    )
                self.assertIn("standalone-server closure blocked", str(cm_blk.exception))
                self.assertIn("--compose-file", str(cm_blk.exception))

                # Recording a multi-tier compose probe unlocks closure!
                store.upsert_node(
                    "PRB-compose01",
                    "probe",
                    fingerprint="PRB-compose01",
                    payload={
                        "mode": "compose-multi-tier",
                        "actor": "worker-a",
                        "questionId": t["tensionId"],
                        "executedLines": {"http/parser.py": [1, 2]},
                    },
                )
                closed = submit_tension(
                    store,
                    tension_id=t["tensionId"],
                    worker="worker-a",
                    resolution="falsified-safe",
                    evidence="EXP-hdr01",
                    guards=("http/parser.py:1-2",),
                    compose_probe="PRB-compose01",
                    notes="verified behind reverse proxy; proxy strictly rejected duplicate headers",
                    source_root=src,
                )
                self.assertEqual(closed["status"], "resolved")
                self.assertEqual(closed["composeProbeId"], "PRB-compose01")


if __name__ == "__main__":
    unittest.main()
