"""Tests for artifact, live-lab, lifecycle, interface, concurrency, trace, and doctor upgrades."""

from __future__ import annotations

import json
import io
import os
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import ArtifactError, ingest_artifact, inventory_interfaces
from krineon.export import atomic_export, retract_export
from krineon.export.common import select_verdicts
from krineon.runtime import inspect_process_root_file, record_trace, run_doctor, trace_report
from krineon.store import CampaignStore, RevisionConflict, current_lifecycle, record_review, transition_lifecycle


class PlatformGapClosuresTests(unittest.TestCase):
    def test_artifact_ingestion_is_bounded_confined_and_emits_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "sample.jar"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("app/Main.java", "class Main {}\n")
                zf.writestr("vendor/libc.so.6", b"runtime")
            result = ingest_artifact(archive, root / "out", restore=True)
            self.assertEqual(result["artifact"]["memberCount"], 2)
            self.assertEqual(result["restoration"]["restoredCount"], 1)
            self.assertEqual(result["restoration"]["excludedCount"], 1)
            self.assertTrue((root / "out" / "artifact-manifest.json").is_file())

            bad = root / "bad.zip"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("../escape", b"x")
            with self.assertRaises(ArtifactError):
                ingest_artifact(bad, root / "bad-out")

    def test_interface_inventory_accounts_every_discovered_or_unresolved_item(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "web.xml").write_text(
                "<web-app><servlet-mapping><url-pattern>/admin/*</url-pattern></servlet-mapping></web-app>",
                encoding="utf-8",
            )
            (root / "service.proto").write_text(
                "service Jobs { rpc Restart (Req) returns (Resp); }\n", encoding="utf-8"
            )
            (root / "broken.xml").write_text("<broken>", encoding="utf-8")
            with zipfile.ZipFile(root / "nested.war", "w") as outer:
                inner_bytes = io.BytesIO()
                with zipfile.ZipFile(inner_bytes, "w") as inner:
                    inner.writestr("META-INF/web.xml", "<web-app><url-pattern>/nested</url-pattern></web-app>")
                outer.writestr("lib/routes.jar", inner_bytes.getvalue())
            result = inventory_interfaces(root, shard_size=1)
            self.assertTrue(result["noSilentDrop"])
            self.assertEqual(result["discoveredCount"], 3)
            self.assertEqual(result["unresolvedCount"], 1)
            dispositions = [item["disposition"] for shard in result["shards"] for item in shard["items"]]
            self.assertEqual(sorted(dispositions), ["expanded", "expanded", "expanded", "unresolved"])

    def test_sqlite_wal_busy_timeout_and_revision_cas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "campaign"
            with CampaignStore(campaign) as first:
                self.assertEqual(first.conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
                self.assertEqual(first.conn.execute("PRAGMA busy_timeout").fetchone()[0], 10000)
                node = first.upsert_node("N", "observation", payload={"value": 1})
                self.assertEqual(node["revision"], 1)
                updated = first.upsert_node("N", "observation", payload={"value": 2}, expected_revision=1)
                self.assertEqual(updated["revision"], 2)
                with self.assertRaises(RevisionConflict):
                    first.upsert_node("N", "observation", payload={"value": 3}, expected_revision=1)
            with CampaignStore(campaign, read_only=True) as readonly:
                self.assertEqual(readonly.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0], 1)

    def test_lifecycle_cascades_staleness_and_review_must_be_disjoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with CampaignStore(Path(tmp) / "campaign") as store:
                store.upsert_node("A", "lead", payload={"originator": "alice"})
                store.upsert_node("B", "lead", payload={"originator": "bob"})
                store.link("B", "A", "depends_on")
                transition_lifecycle(store, "A", "DYNAMIC_EXISTS", actor="alice", reason="reproduced")
                transition_lifecycle(store, "B", "DYNAMIC_EXISTS", actor="bob", reason="composed")
                withdrawn = transition_lifecycle(store, "A", "WITHDRAWN", actor="alice", reason="bad fixture")
                self.assertEqual(withdrawn["cascaded"], ["B"])
                self.assertEqual(current_lifecycle(store, "B")["payload"]["state"], "STALE")
                with self.assertRaises(ValueError):
                    record_review(
                        store,
                        "A",
                        review_kind="blind-replay",
                        reviewer="alice",
                        originator="alice",
                        outcome="confirmed",
                        evidence_sha256="a" * 64,
                        notes="same reviewer",
                    )

    def test_trace_unknown_is_not_zero_and_duplicate_contexts_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with CampaignStore(Path(tmp) / "campaign") as store:
                record_trace(store, {"callId": "1", "name": "scan", "startedAt": "2026-01-01T00:00:00Z", "durationMs": 10, "status": "ok", "inputBytes": 12, "outputBytes": 4, "tokenUsage": None, "contextSha256": "x"})
                record_trace(store, {"callId": "2", "name": "scan", "startedAt": "2026-01-01T00:00:01Z", "durationMs": 20, "status": "retry", "inputBytes": 12, "outputBytes": 5, "tokenUsage": 7, "contextSha256": "x"})
                report = trace_report(store)
                self.assertIsNone(report["metering"]["tokenUsage"])
                self.assertEqual(report["metering"]["inputBytes"], 24)
                self.assertEqual(report["duplicateContexts"], {"x": 2})
                self.assertEqual(report["reworkLoops"], {"scan": 2})

    def test_doctor_sqlite_and_live_proc_root_inspection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_doctor(Path(tmp), min_free_gib=0)
            self.assertTrue(result["sqlite"]["wal"])
            self.assertFalse(result["sqlite"]["walResetVersionSafe"])
            self.assertTrue(result["disk"]["ok"])
            probe = Path(tmp) / "live-config.txt"
            probe.write_text("service-ready=true\n", encoding="utf-8")
            inspected = inspect_process_root_file(os.getpid(), str(probe), max_bytes=128 * 1024)
            self.assertEqual(inspected["data"], b"service-ready=true\n")

    def test_retraction_moves_export_and_lifecycle_vetoes_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export = root / "report.md"
            atomic_export(export, b"report\n")
            moved = retract_export(export, finding_id="VRD-test", actor="reviewer", reason="refuted")
            self.assertFalse(export.exists())
            self.assertEqual(Path(moved["retracted"]).read_bytes(), b"report\n")
            self.assertIn("refuted", Path(moved["reasonFile"]).read_text())

            with CampaignStore(root / "campaign") as store:
                receipt = {
                    "derivationSha256": "d" * 64,
                    "status": "confirmed",
                    "proofTier": "stock-build",
                    "trustBoundary": "remote",
                    "targetSpecId": "target",
                    "oracleId": "asan-fault",
                }
                verdict = store.record_receipt(receipt)
                self.assertEqual(len(select_verdicts(store)), 1)
                transition_lifecycle(store, verdict["id"], "REFUTED", actor="reviewer", reason="bad premise")
                self.assertEqual(select_verdicts(store), [])


if __name__ == "__main__":
    unittest.main()
