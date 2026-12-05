"""Canonical content-addressed DAG and full-text index.

This schema is deliberately additive.  Existing campaign tables remain
readable while producers migrate to four stable concepts: blobs, nodes, edges,
and verdicts.  Schema migrations are transactional and versioned.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from typing import Any


SCHEMA_VERSION = 1


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def initialize(connection: sqlite3.Connection) -> None:
    """Install the canonical schema and its FTS index idempotently."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS canonical_schema_migrations (
          version INTEGER PRIMARY KEY,
          applied_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS canonical_blobs (
          sha256 TEXT PRIMARY KEY,
          size INTEGER NOT NULL,
          media_type TEXT NOT NULL,
          storage_path TEXT,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS canonical_nodes (
          node_id TEXT PRIMARY KEY,
          node_kind TEXT NOT NULL,
          title TEXT NOT NULL DEFAULT '',
          body TEXT NOT NULL DEFAULT '',
          blob_sha256 TEXT REFERENCES canonical_blobs(sha256),
          campaign_epoch TEXT NOT NULL DEFAULT '',
          attributes_json TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS canonical_edges (
          source_id TEXT NOT NULL REFERENCES canonical_nodes(node_id) ON DELETE CASCADE,
          edge_kind TEXT NOT NULL,
          target_id TEXT NOT NULL REFERENCES canonical_nodes(node_id) ON DELETE CASCADE,
          attributes_json TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          PRIMARY KEY(source_id, edge_kind, target_id)
        );
        CREATE TABLE IF NOT EXISTS canonical_verdicts (
          verdict_id TEXT PRIMARY KEY,
          node_id TEXT NOT NULL REFERENCES canonical_nodes(node_id) ON DELETE CASCADE,
          outcome TEXT NOT NULL,
          reason TEXT NOT NULL,
          reviewer TEXT NOT NULL,
          evidence_sha256 TEXT,
          created_at TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS canonical_nodes_fts USING fts5(
          node_id UNINDEXED, title, body, content='canonical_nodes', content_rowid='rowid'
        );
        CREATE TRIGGER IF NOT EXISTS canonical_nodes_ai AFTER INSERT ON canonical_nodes BEGIN
          INSERT INTO canonical_nodes_fts(rowid,node_id,title,body)
          VALUES (new.rowid,new.node_id,new.title,new.body);
        END;
        CREATE TRIGGER IF NOT EXISTS canonical_nodes_ad AFTER DELETE ON canonical_nodes BEGIN
          INSERT INTO canonical_nodes_fts(canonical_nodes_fts,rowid,node_id,title,body)
          VALUES ('delete',old.rowid,old.node_id,old.title,old.body);
        END;
        CREATE TRIGGER IF NOT EXISTS canonical_nodes_au AFTER UPDATE ON canonical_nodes BEGIN
          INSERT INTO canonical_nodes_fts(canonical_nodes_fts,rowid,node_id,title,body)
          VALUES ('delete',old.rowid,old.node_id,old.title,old.body);
          INSERT INTO canonical_nodes_fts(rowid,node_id,title,body)
          VALUES (new.rowid,new.node_id,new.title,new.body);
        END;
        """
    )
    connection.execute(
        "INSERT OR IGNORE INTO canonical_schema_migrations(version,applied_at) VALUES(?,?)",
        (SCHEMA_VERSION, _now()),
    )
    connection.commit()


def put_blob(
    connection: sqlite3.Connection,
    payload: bytes,
    *,
    media_type: str = "application/octet-stream",
    storage_path: str | None = None,
) -> str:
    digest = hashlib.sha256(payload).hexdigest()
    connection.execute(
        "INSERT OR IGNORE INTO canonical_blobs VALUES(?,?,?,?,?)",
        (digest, len(payload), media_type, storage_path, _now()),
    )
    return digest


def upsert_node(
    connection: sqlite3.Connection,
    node_id: str,
    node_kind: str,
    *,
    title: str = "",
    body: str = "",
    blob_sha256: str | None = None,
    campaign_epoch: str = "",
    attributes: dict[str, Any] | None = None,
) -> None:
    now = _now()
    connection.execute(
        """INSERT INTO canonical_nodes
           (node_id,node_kind,title,body,blob_sha256,campaign_epoch,attributes_json,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?,?,?)
           ON CONFLICT(node_id) DO UPDATE SET
             node_kind=excluded.node_kind,title=excluded.title,body=excluded.body,
             blob_sha256=excluded.blob_sha256,campaign_epoch=excluded.campaign_epoch,
             attributes_json=excluded.attributes_json,updated_at=excluded.updated_at""",
        (
            node_id,
            node_kind,
            title,
            body,
            blob_sha256,
            campaign_epoch,
            _json(attributes or {}),
            now,
            now,
        ),
    )


def link_nodes(
    connection: sqlite3.Connection,
    source_id: str,
    edge_kind: str,
    target_id: str,
    *,
    attributes: dict[str, Any] | None = None,
) -> None:
    connection.execute(
        "INSERT OR REPLACE INTO canonical_edges VALUES(?,?,?,?,?)",
        (source_id, edge_kind, target_id, _json(attributes or {}), _now()),
    )


def record_verdict(
    connection: sqlite3.Connection,
    verdict_id: str,
    node_id: str,
    outcome: str,
    reason: str,
    reviewer: str,
    *,
    evidence_sha256: str | None = None,
) -> None:
    connection.execute(
        "INSERT OR REPLACE INTO canonical_verdicts VALUES(?,?,?,?,?,?,?)",
        (verdict_id, node_id, outcome, reason, reviewer, evidence_sha256, _now()),
    )


def search_nodes(connection: sqlite3.Connection, query: str, limit: int = 20) -> list[dict[str, Any]]:
    rows = connection.execute(
        """SELECT n.node_id,n.node_kind,n.title,n.body,n.attributes_json
           FROM canonical_nodes_fts f JOIN canonical_nodes n ON n.rowid=f.rowid
           WHERE canonical_nodes_fts MATCH ? ORDER BY rank LIMIT ?""",
        (query, max(1, min(limit, 200))),
    ).fetchall()
    return [
        {
            "nodeId": row[0],
            "kind": row[1],
            "title": row[2],
            "body": row[3],
            "attributes": json.loads(row[4]),
        }
        for row in rows
    ]
