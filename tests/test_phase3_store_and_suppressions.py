"""Phase 3 neutral unit tests for single CAS, 4-table DAG store, and snippet-hashed suppressions."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.store import (
    CASStore,
    CASStoreError,
    CampaignStore,
    find_active_suppression,
    hash_source_snippet,
    link_nodes,
    list_logical_tables,
    search_nodes,
)


class SingleCasAndDagStoreTests(unittest.TestCase):
    def test_single_cas_root_layout_and_integrity_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "campaign"
            cas = CASStore(root)
            digest, blob_path = cas.put(b"deterministic-record-bytes")
            self.assertEqual(
                cas.relative_path_for(digest),
                f"store/blobs/sha256/{digest[:2]}/{digest}",
            )
            self.assertEqual(cas.get(digest), b"deterministic-record-bytes")

            # Tampering with stored file fails closed on read
            blob_path.chmod(0o644)
            blob_path.write_bytes(b"corrupted-bytes")
            with self.assertRaises(CASStoreError):
                cas.get(digest)

    def test_campaign_store_enforces_at_most_six_logical_tables_and_fts_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "campaign"
            with CampaignStore(root) as store:
                tables = list_logical_tables(store.conn)
                self.assertLessEqual(len(tables), 6, f"Expected <=6 tables, got {tables}")
                self.assertEqual(
                    set(tables),
                    {"blobs", "nodes", "edges", "verdicts", "schema_migrations", "nodes_fts"},
                )

                blob_sha = store.put_blob(b'{"note":"parser bounds check"}', media_type="application/json")
                store.upsert_node(
                    "LEAD-001",
                    "lead",
                    fingerprint="fp-1",
                    payload={"title": "length validation review", "filePath": "src/parser.c"},
                    blob_sha256=blob_sha,
                )
                store.upsert_node(
                    "WIT-001",
                    "witness",
                    fingerprint="fp-2",
                    payload={"title": "sample input bytes"},
                )
                link_nodes(store.conn, "WIT-001", "LEAD-001", "tests")
                store.conn.commit()

                hits = search_nodes(store.conn, '"length validation"')
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["id"], "LEAD-001")

    def test_cross_campaign_suppression_auto_invalidates_when_snippet_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src_root = base / "src_repo"
            src_root.mkdir()
            source_file = src_root / "module.c"
            source_file.write_text(
                "int helper(int x) {\n"
                "    return x + 1;\n"
                "}\n",
                encoding="utf-8",
            )

            with CampaignStore(base / "campaign") as store:
                sup_node = store.suppress(
                    oracle_id="asan-fault",
                    file_path="module.c",
                    justification="reviewed benign path in helper",
                    source_root=src_root,
                    start_line=1,
                    end_line=3,
                    author="engineer-a",
                )
                self.assertEqual(sup_node["kind"], "suppression")
                expected_hash = hash_source_snippet(src_root, "module.c", start_line=1, end_line=3)
                self.assertEqual(sup_node["payload"]["snippetSha256"], expected_hash)

                # Unmodified snippet -> suppression is active
                active = find_active_suppression(
                    store.conn,
                    oracle_id="asan-fault",
                    file_path="module.c",
                    source_root=src_root,
                )
                self.assertIsNotNone(active)
                assert active is not None
                self.assertTrue(active["active"])
                self.assertFalse(active["stale"])

                # Modify the source snippet -> suppression automatically invalidates
                source_file.write_text(
                    "int helper(int x) {\n"
                    "    return x * 2;\n"
                    "}\n",
                    encoding="utf-8",
                )
                after_edit = find_active_suppression(
                    store.conn,
                    oracle_id="asan-fault",
                    file_path="module.c",
                    source_root=src_root,
                )
                self.assertIsNone(after_edit)
                statuses = store.list_suppressions(source_root=src_root)
                self.assertEqual(len(statuses), 1)
                self.assertFalse(statuses[0]["active"])
                self.assertTrue(statuses[0]["stale"])
                self.assertNotEqual(
                    statuses[0]["recordedSnippetSha256"],
                    statuses[0]["currentSnippetSha256"],
                )


if __name__ == "__main__":
    unittest.main()
