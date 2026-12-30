"""Single 4-table canonical DAG store (+ schema_migrations + nodes_fts) and suppressions.

Schema (<= 6 logical tables total):
  1. blobs(sha256 PRIMARY KEY, size, media_type, created_at)
  2. nodes(id PRIMARY KEY, kind, fingerprint, payload_json, blob_sha256, created_at)
  3. edges(src_id, dst_id, relation, PRIMARY KEY(src_id, dst_id, relation))
  4. verdicts(id PRIMARY KEY, derivation_id, status, proof_tier, trust_boundary, receipt_blob_sha256, created_at)
  5. schema_migrations(version PRIMARY KEY, applied_at)
  6. nodes_fts (FTS5 index over node id, kind, fingerprint, payload_json)

Supports cross-campaign suppressions as `kind='suppression'` nodes keyed on
`(oracle_id, file_path, snippet_sha256)` with automatic invalidation whenever
the underlying snippet SHA-256 changes. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from krineon.kernel.exclusions import check_finding_exclusions, format_rejection_summary, is_dev_server_only_path
from krineon.kernel.spec import KernelError
from krineon.store.cas import CASStore

SCHEMA_VERSION = 3
SQLITE_WAL_RESET_SAFE = ((3, 44, 6), (3, 50, 7), (3, 51, 3))


class RevisionConflict(RuntimeError):
    """Raised when an optimistic node update observes a stale revision."""


def _wal_reset_version_safe(version: tuple[int, int, int]) -> bool:
    return version >= SQLITE_WAL_RESET_SAFE[2] or any(
        version[:2] == fixed[:2] and version >= fixed for fixed in SQLITE_WAL_RESET_SAFE[:2]
    )

VALID_NODE_KINDS = frozenset(
    {
        "target_spec",
        "lead",
        "witness",
        "run",
        "patch",
        "suppression",
        "observation",
        "hypothesis",
        "experiment",
        "probe",
        "question",
        "assumption",
        "model_card",
        "spec_rule",
        "calibration_trap",
        "territory_map",
        "notebook_entry",
        "tension",
        "subsystem_challenge",
        "epoch_state",
        "primitive",
        "chain",
        "dependency_cache",
        "isolated_checkout",
        "artifact_inventory",
        "restoration_manifest",
        "interface_inventory",
        "scan_gap",
        "finding_lifecycle",
        "lifecycle_event",
        "review_attestation",
        "execution_trace",
        "coverage_surface",
        "coverage_cell",
        "campaign_closure",
    }
)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def normalize_snippet(text: str) -> str:
    """Normalize line endings and trailing whitespace before hashing a source snippet."""
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
    return "\n".join(lines).strip()


def hash_source_snippet(
    source_root: Path,
    file_path: str,
    *,
    start_line: int | None = None,
    end_line: int | None = None,
) -> str | None:
    """Compute SHA-256 of a normalized source file or 1-based line range; returns None if missing."""
    root = source_root.expanduser().resolve()
    rel = Path(file_path)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    candidate = (root / rel).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    if not candidate.is_file() or candidate.is_symlink():
        return None
    raw = candidate.read_text(encoding="utf-8", errors="replace")
    if start_line is not None:
        lines = raw.splitlines()
        lo = max(1, int(start_line))
        hi = lo if end_line is None else min(len(lines), int(end_line))
        if lo > hi or lo > len(lines):
            return None
        snippet = "\n".join(lines[lo - 1 : hi])
    else:
        snippet = raw
    return hashlib.sha256(normalize_snippet(snippet).encode("utf-8")).hexdigest()


def suppression_fingerprint(oracle_id: str, file_path: str, snippet_sha256: str) -> str:
    """Deterministic fingerprint for a suppression key `(oracle_id, file_path, snippet_sha256)`."""
    canonical = f"{oracle_id.strip().lower()}|{file_path.strip()}|{snippet_sha256.strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def initialize(connection: sqlite3.Connection) -> None:
    """Install the 4-table canonical DAG schema (+ schema_migrations + nodes_fts)."""
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA synchronous = NORMAL")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          applied_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS blobs (
          sha256 TEXT PRIMARY KEY,
          size INTEGER NOT NULL,
          media_type TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nodes (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          fingerprint TEXT NOT NULL DEFAULT '',
          payload_json TEXT NOT NULL DEFAULT '{}',
          blob_sha256 TEXT REFERENCES blobs(sha256),
          revision INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
        CREATE INDEX IF NOT EXISTS idx_nodes_fingerprint ON nodes(fingerprint);
        CREATE TABLE IF NOT EXISTS edges (
          src_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
          dst_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
          relation TEXT NOT NULL,
          PRIMARY KEY(src_id, dst_id, relation)
        );
        CREATE TABLE IF NOT EXISTS verdicts (
          id TEXT PRIMARY KEY,
          derivation_id TEXT NOT NULL,
          status TEXT NOT NULL,
          proof_tier TEXT NOT NULL,
          trust_boundary TEXT NOT NULL,
          receipt_blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_verdicts_derivation ON verdicts(derivation_id);
        CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
          id UNINDEXED,
          kind,
          fingerprint,
          payload_json,
          content='nodes',
          content_rowid='rowid'
        );
        CREATE TRIGGER IF NOT EXISTS nodes_ai AFTER INSERT ON nodes BEGIN
          INSERT INTO nodes_fts(rowid, id, kind, fingerprint, payload_json)
          VALUES (new.rowid, new.id, new.kind, new.fingerprint, new.payload_json);
        END;
        CREATE TRIGGER IF NOT EXISTS nodes_ad AFTER DELETE ON nodes BEGIN
          INSERT INTO nodes_fts(nodes_fts, rowid, id, kind, fingerprint, payload_json)
          VALUES ('delete', old.rowid, old.id, old.kind, old.fingerprint, old.payload_json);
        END;
        CREATE TRIGGER IF NOT EXISTS nodes_au AFTER UPDATE ON nodes BEGIN
          INSERT INTO nodes_fts(nodes_fts, rowid, id, kind, fingerprint, payload_json)
          VALUES ('delete', old.rowid, old.id, old.kind, old.fingerprint, old.payload_json);
          INSERT INTO nodes_fts(rowid, id, kind, fingerprint, payload_json)
          VALUES (new.rowid, new.id, new.kind, new.fingerprint, new.payload_json);
        END;
        """
    )
    node_columns = {
        str(row[1]) for row in connection.execute("PRAGMA table_info(nodes)").fetchall()
    }
    if "revision" not in node_columns:
        connection.execute("ALTER TABLE nodes ADD COLUMN revision INTEGER NOT NULL DEFAULT 0")
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?)",
        (SCHEMA_VERSION, _now()),
    )
    connection.commit()


def list_logical_tables(connection: sqlite3.Connection) -> list[str]:
    """Return user/virtual tables excluding SQLite FTS5 internal shadow tables (`nodes_fts_*`)."""
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    return [row[0] for row in rows if not row[0].startswith("nodes_fts_")]


def put_blob(
    connection: sqlite3.Connection,
    payload: bytes,
    *,
    media_type: str = "application/octet-stream",
    cas: CASStore | None = None,
) -> str:
    if cas is not None:
        digest, _ = cas.put(payload)
    else:
        digest = hashlib.sha256(payload).hexdigest()
    connection.execute(
        "INSERT OR IGNORE INTO blobs(sha256, size, media_type, created_at) VALUES (?, ?, ?, ?)",
        (digest, len(payload), media_type, _now()),
    )
    return digest


def upsert_node(
    connection: sqlite3.Connection,
    node_id: str,
    kind: str,
    *,
    fingerprint: str = "",
    payload: dict[str, Any] | None = None,
    blob_sha256: str | None = None,
    expected_revision: int | None = None,
) -> dict[str, Any]:
    now = _now()
    payload_dict = dict(payload or {})
    current = connection.execute(
        "SELECT revision FROM nodes WHERE id = ?", (node_id,)
    ).fetchone()
    if expected_revision is not None:
        actual = int(current[0]) if current is not None else 0
        if actual != int(expected_revision):
            raise RevisionConflict(
                f"node {node_id!r} revision conflict: expected {expected_revision}, observed {actual}"
            )
    if current is None:
        revision = 1
        connection.execute(
            """INSERT INTO nodes
               (id, kind, fingerprint, payload_json, blob_sha256, revision, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (node_id, kind, fingerprint, _json(payload_dict), blob_sha256, revision, now),
        )
    else:
        revision = int(current[0]) + 1
        cursor = connection.execute(
            """UPDATE nodes SET kind = ?, fingerprint = ?, payload_json = ?,
               blob_sha256 = ?, revision = ? WHERE id = ? AND revision = ?""",
            (
                kind,
                fingerprint,
                _json(payload_dict),
                blob_sha256,
                revision,
                node_id,
                int(current[0]),
            ),
        )
        if cursor.rowcount != 1:
            raise RevisionConflict(f"node {node_id!r} changed during update")
    return {
        "id": node_id,
        "kind": kind,
        "fingerprint": fingerprint,
        "payload": payload_dict,
        "blobSha256": blob_sha256,
        "revision": revision,
        "createdAt": now,
    }


def get_node(connection: sqlite3.Connection, node_id: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT id, kind, fingerprint, payload_json, blob_sha256, revision, created_at FROM nodes WHERE id = ?",
        (node_id,),
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row[0],
        "kind": row[1],
        "fingerprint": row[2],
        "payload": json.loads(row[3]),
        "blobSha256": row[4],
        "revision": row[5],
        "createdAt": row[6],
    }


def list_nodes(connection: sqlite3.Connection, *, kind: str | None = None) -> list[dict[str, Any]]:
    if kind is not None:
        rows = connection.execute(
            "SELECT id, kind, fingerprint, payload_json, blob_sha256, revision, created_at FROM nodes WHERE kind = ? ORDER BY created_at, id",
            (kind,),
        ).fetchall()
    else:
        rows = connection.execute(
            "SELECT id, kind, fingerprint, payload_json, blob_sha256, revision, created_at FROM nodes ORDER BY created_at, id"
        ).fetchall()
    return [
        {
            "id": row[0],
            "kind": row[1],
            "fingerprint": row[2],
            "payload": json.loads(row[3]),
            "blobSha256": row[4],
            "revision": row[5],
            "createdAt": row[6],
        }
        for row in rows
    ]


def link_nodes(connection: sqlite3.Connection, src_id: str, dst_id: str, relation: str) -> None:
    connection.execute(
        "INSERT OR IGNORE INTO edges(src_id, dst_id, relation) VALUES (?, ?, ?)",
        (src_id, dst_id, relation),
    )


def list_edges(
    connection: sqlite3.Connection,
    *,
    src_id: str | None = None,
    dst_id: str | None = None,
    relation: str | None = None,
) -> list[dict[str, str]]:
    clauses: list[str] = []
    params: list[Any] = []
    if src_id is not None:
        clauses.append("src_id = ?")
        params.append(src_id)
    if dst_id is not None:
        clauses.append("dst_id = ?")
        params.append(dst_id)
    if relation is not None:
        clauses.append("relation = ?")
        params.append(relation)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = connection.execute(
        f"SELECT src_id, dst_id, relation FROM edges{where} ORDER BY src_id, dst_id, relation",
        params,
    ).fetchall()
    return [{"srcId": r[0], "dstId": r[1], "relation": r[2]} for r in rows]


def _sandbox_kind_from_receipt(receipt: dict[str, Any]) -> str:
    kinds: list[str] = []

    def _add(val: Any) -> None:
        text = str(val or "").strip()
        if text and text not in kinds:
            kinds.append(text)

    _add(receipt.get("sandboxKind"))
    telemetry = receipt.get("telemetryBlobs")
    if isinstance(telemetry, dict):
        for run in telemetry.get("witnessRuns") or []:
            if isinstance(run, dict):
                _add(run.get("sandboxKind"))
        baseline = telemetry.get("baseline")
        if isinstance(baseline, dict):
            _add(baseline.get("sandboxKind"))
    return ",".join(kinds) if kinds else "unknown"


def record_verdict(
    connection: sqlite3.Connection,
    verdict_id: str,
    *,
    derivation_id: str,
    status: str,
    proof_tier: str,
    trust_boundary: str,
    receipt_blob_sha256: str,
) -> dict[str, Any]:
    now = _now()
    connection.execute(
        """INSERT OR REPLACE INTO verdicts
           (id, derivation_id, status, proof_tier, trust_boundary, receipt_blob_sha256, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (verdict_id, derivation_id, status, proof_tier, trust_boundary, receipt_blob_sha256, now),
    )
    return {
        "id": verdict_id,
        "derivationId": derivation_id,
        "status": status,
        "proofTier": proof_tier,
        "trustBoundary": trust_boundary,
        "receiptBlobSha256": receipt_blob_sha256,
        "createdAt": now,
    }


def list_verdicts(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = connection.execute(
        """SELECT id, derivation_id, status, proof_tier, trust_boundary, receipt_blob_sha256, created_at
           FROM verdicts ORDER BY created_at, id"""
    ).fetchall()
    return [
        {
            "id": row[0],
            "derivationId": row[1],
            "status": row[2],
            "proofTier": row[3],
            "trustBoundary": row[4],
            "receiptBlobSha256": row[5],
            "createdAt": row[6],
        }
        for row in rows
    ]


def search_nodes(connection: sqlite3.Connection, query: str, limit: int = 20) -> list[dict[str, Any]]:
    rows = connection.execute(
        """SELECT n.id, n.kind, n.fingerprint, n.payload_json, n.blob_sha256, n.created_at
           FROM nodes_fts f JOIN nodes n ON n.rowid = f.rowid
           WHERE nodes_fts MATCH ? ORDER BY rank LIMIT ?""",
        (query, max(1, min(limit, 200))),
    ).fetchall()
    return [
        {
            "id": row[0],
            "kind": row[1],
            "fingerprint": row[2],
            "payload": json.loads(row[3]),
            "blobSha256": row[4],
            "createdAt": row[5],
        }
        for row in rows
    ]


def upsert_suppression(
    connection: sqlite3.Connection,
    *,
    oracle_id: str,
    file_path: str,
    snippet_sha256: str,
    justification: str,
    author: str = "reviewer",
    kind_label: str = "inSource",
    start_line: int | None = None,
    end_line: int | None = None,
) -> dict[str, Any]:
    """Store a cross-campaign suppression as a `kind='suppression'` DAG node."""
    fp = suppression_fingerprint(oracle_id, file_path, snippet_sha256)
    node_id = f"SUP-{fp[:16]}"
    payload: dict[str, Any] = {
        "oracleId": oracle_id.strip().lower(),
        "filePath": file_path.strip(),
        "snippetSha256": snippet_sha256.strip().lower(),
        "justification": justification.strip(),
        "author": author.strip(),
        "suppressionKind": kind_label,
        "startLine": start_line,
        "endLine": end_line,
    }
    return upsert_node(connection, node_id, "suppression", fingerprint=fp, payload=payload)


def evaluate_suppression(
    suppression_node: dict[str, Any],
    *,
    source_root: Path | None = None,
    current_snippet_sha256: str | None = None,
) -> dict[str, Any]:
    """Check whether a suppression node is active or invalidated by a snippet hash change."""
    payload = suppression_node.get("payload", {})
    recorded = str(payload.get("snippetSha256") or "").lower()
    actual = current_snippet_sha256.lower() if current_snippet_sha256 else None
    if actual is None and source_root is not None:
        actual = hash_source_snippet(
            source_root,
            str(payload.get("filePath") or ""),
            start_line=payload.get("startLine"),
            end_line=payload.get("endLine"),
        )
    if actual is None:
        # Without source_root or explicit hash, treat recorded hash as active unless file vanished
        active = source_root is None
        stale = not active
    else:
        active = actual == recorded
        stale = not active
    return {
        "nodeId": suppression_node["id"],
        "oracleId": payload.get("oracleId"),
        "filePath": payload.get("filePath"),
        "startLine": payload.get("startLine"),
        "endLine": payload.get("endLine"),
        "recordedSnippetSha256": recorded,
        "currentSnippetSha256": actual,
        "active": active,
        "stale": stale,
        "justification": payload.get("justification", ""),
        "author": payload.get("author", ""),
        "suppressionKind": payload.get("suppressionKind", "inSource"),
    }


def _line_range_matches(
    payload: dict[str, Any],
    query_line: int | None,
) -> bool:
    if query_line is None:
        return True
    s_line = payload.get("startLine")
    e_line = payload.get("endLine")
    if s_line is None:
        return True
    lo = int(s_line)
    hi = lo if e_line is None else int(e_line)
    return lo <= int(query_line) <= hi


def find_active_suppression(
    connection: sqlite3.Connection,
    *,
    oracle_id: str,
    file_path: str,
    source_root: Path | None = None,
    current_snippet_sha256: str | None = None,
    start_line: int | None = None,
) -> dict[str, Any] | None:
    """Return the first active (non-stale) suppression matching `(oracle_id, file_path[, start_line])`."""
    norm_oracle = oracle_id.strip().lower()
    norm_path = file_path.strip()
    for node in list_nodes(connection, kind="suppression"):
        payload = node["payload"]
        if str(payload.get("oracleId", "")).lower() != norm_oracle:
            continue
        if str(payload.get("filePath", "")).strip() != norm_path:
            continue
        if not _line_range_matches(payload, start_line):
            continue
        checked = evaluate_suppression(
            node,
            source_root=source_root,
            current_snippet_sha256=current_snippet_sha256,
        )
        if checked["active"]:
            return checked
    return None


class CampaignStore:
    """Unified campaign persistence backed by 1 CAS root + 1 SQLite DB (<=6 tables)."""

    def __init__(self, campaign_root: Path, *, read_only: bool = False) -> None:
        self.root = campaign_root.expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.cas = CASStore(self.root)
        self.db_path = self.root / "store" / "krineon.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.read_only = bool(read_only)
        if self.read_only:
            self.conn = sqlite3.connect(
                f"file:{self.db_path}?mode=ro",
                uri=True,
                timeout=10.0,
                isolation_level=None,
            )
            self.conn.execute("PRAGMA query_only = ON")
            self.conn.execute("PRAGMA busy_timeout = 10000")
        else:
            self.conn = sqlite3.connect(
                str(self.db_path), timeout=10.0, isolation_level=None
            )
            self.conn.execute("PRAGMA busy_timeout = 10000")
            self.conn.execute("PRAGMA journal_mode = WAL")
            initialize(self.conn)

    @contextmanager
    def write_transaction(self):
        """Serialize a bounded write batch and roll it back atomically on failure."""
        if self.read_only:
            raise RuntimeError("campaign store was opened read-only")
        nested = self.conn.in_transaction
        if not nested:
            self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            if not nested and self.conn.in_transaction:
                self.conn.rollback()
            raise
        else:
            if not nested and self.conn.in_transaction:
                self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> CampaignStore:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def put_blob(self, data: bytes, *, media_type: str = "application/octet-stream") -> str:
        with self.write_transaction():
            digest = put_blob(self.conn, data, media_type=media_type, cas=self.cas)
        return digest

    def get_blob(self, digest: str) -> bytes:
        return self.cas.get(digest)

    def upsert_node(
        self,
        node_id: str,
        kind: str,
        *,
        fingerprint: str = "",
        payload: dict[str, Any] | None = None,
        blob_sha256: str | None = None,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        with self.write_transaction():
            node = upsert_node(
                self.conn,
                node_id,
                kind,
                fingerprint=fingerprint,
                payload=payload,
                blob_sha256=blob_sha256,
                expected_revision=expected_revision,
            )
        return node

    def link(self, src_id: str, dst_id: str, relation: str) -> None:
        with self.write_transaction():
            link_nodes(self.conn, src_id, dst_id, relation)

    def link_if_exists(self, src_id: str, dst_id: str, relation: str) -> bool:
        """Create a DAG edge only if both endpoint nodes currently exist."""
        found = self.conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE id IN (?, ?)",
            (src_id, dst_id),
        ).fetchone()[0]
        if int(found) < (1 if src_id == dst_id else 2):
            return False
        with self.write_transaction():
            link_nodes(self.conn, src_id, dst_id, relation)
        return True

    def list_edges(
        self,
        *,
        src_id: str | None = None,
        dst_id: str | None = None,
        relation: str | None = None,
    ) -> list[dict[str, str]]:
        return list_edges(self.conn, src_id=src_id, dst_id=dst_id, relation=relation)

    def record_receipt(self, receipt: dict[str, Any], *, file_path: str = "", start_line: int | None = None) -> dict[str, Any]:
        raw = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        blob_sha = self.put_blob(raw, media_type="application/json")
        deriv_id = str(receipt.get("derivationSha256") or blob_sha)
        verdict_id = f"VRD-{deriv_id[:16]}"
        run_node_id = f"DRV-{deriv_id[:16]}"
        target_spec_id = str(receipt.get("targetSpecId") or "")
        oracle_id = str(receipt.get("oracleId") or "")
        sandbox_kind = _sandbox_kind_from_receipt(receipt)
        self.upsert_node(
            run_node_id,
            "run",
            fingerprint=deriv_id,
            payload={
                "targetSpecId": target_spec_id or None,
                "oracleId": oracle_id or None,
                "status": receipt.get("status"),
                "proofTier": receipt.get("proofTier"),
                "trustBoundary": receipt.get("trustBoundary"),
                "sandboxKind": sandbox_kind,
                "filePath": file_path,
                "startLine": start_line,
            },
            blob_sha256=blob_sha,
        )
        verdict = record_verdict(
            self.conn,
            verdict_id,
            derivation_id=deriv_id,
            status=str(receipt.get("status") or ""),
            proof_tier=str(receipt.get("proofTier") or ""),
            trust_boundary=str(receipt.get("trustBoundary") or ""),
            receipt_blob_sha256=blob_sha,
        )
        self.conn.commit()
        if target_spec_id:
            self.link_if_exists(run_node_id, f"SPEC-{target_spec_id}", "verifies_target")
        telemetry = receipt.get("telemetryBlobs")
        witness_sha = (
            str(telemetry.get("witnessSha256") or "").strip().lower()
            if isinstance(telemetry, dict)
            else ""
        )
        if witness_sha:
            wit_node_id = f"WIT-{witness_sha[:16]}"
            self.upsert_node(
                wit_node_id,
                "witness",
                fingerprint=witness_sha,
                payload={
                    "sha256": witness_sha,
                    "targetSpecId": target_spec_id or None,
                    "oracleId": oracle_id or None,
                },
            )
            self.link_if_exists(run_node_id, wit_node_id, "uses_witness")
        return verdict

    def suppress(
        self,
        *,
        oracle_id: str,
        file_path: str,
        justification: str,
        source_root: Path | None = None,
        snippet_sha256: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
        author: str = "reviewer",
    ) -> dict[str, Any]:
        digest = snippet_sha256
        if not digest:
            if source_root is None:
                raise ValueError("either source_root or snippet_sha256 is required")
            digest = hash_source_snippet(source_root, file_path, start_line=start_line, end_line=end_line)
            if not digest:
                raise ValueError(f"could not hash snippet for {file_path!r} under {source_root}")
        node = upsert_suppression(
            self.conn,
            oracle_id=oracle_id,
            file_path=file_path,
            snippet_sha256=digest,
            justification=justification,
            author=author,
            start_line=start_line,
            end_line=end_line,
        )
        self.conn.commit()
        norm_oracle = oracle_id.strip().lower()
        norm_path = file_path.strip()
        for run in list_nodes(self.conn, kind="run"):
            rp = run.get("payload") or {}
            if (
                str(rp.get("oracleId") or "").lower() == norm_oracle
                and str(rp.get("filePath") or "").strip() == norm_path
                and _line_range_matches(
                    {"startLine": start_line, "endLine": end_line},
                    rp.get("startLine") if isinstance(rp.get("startLine"), int) else None,
                )
            ):
                self.link_if_exists(node["id"], run["id"], "suppresses")
        return node

    def list_suppressions(self, *, source_root: Path | None = None) -> list[dict[str, Any]]:
        return [
            evaluate_suppression(node, source_root=source_root)
            for node in list_nodes(self.conn, kind="suppression")
        ]

    def record_lead(
        self,
        *,
        title: str,
        summary: str,
        severity: str = "Medium",
        confidence: str = "conditional",
        file_path: str = "",
        start_line: int | None = None,
        oracle_hint: str = "",
        blocker: str = "",
        spec_id: str = "",
        author: str = "worker",
        evidence_digests: list[str] | None = None,
        demonstrated_facts: list[str] | None = None,
        deployment_assumptions: list[str] | None = None,
        matched_controls: dict[str, Any] | None = None,
        requires: list[str] | None = None,
        produces: list[str] | None = None,
        depends_on: list[str] | None = None,
    ) -> dict[str, Any]:
        """Persist a structured unverified/conditional security lead in the DAG store."""
        if not title.strip() or not summary.strip():
            raise ValueError("record_lead requires non-empty title and summary")
        valid_severities = {"Critical", "High", "Medium", "Low", "Info"}
        if severity not in valid_severities:
            raise ValueError(f"lead severity must be one of {sorted(valid_severities)}")
        valid_conf = {"source-backed", "conditional", "partial-repro"}
        if confidence not in valid_conf:
            raise ValueError(f"lead confidence must be one of {sorted(valid_conf)}")
        from krineon.store.chains import capability_list, link_dependencies  # chains builds on this module

        needs, gives = capability_list(requires), capability_list(produces)

        facts = [str(f).strip() for f in (demonstrated_facts or []) if str(f).strip()]
        assumptions = [str(a).strip() for a in (deployment_assumptions or []) if str(a).strip()]
        controls = dict(matched_controls or {})
        combined_text = f"{title}. {summary}. {blocker}. {' '.join(facts)} {' '.join(assumptions)}"
        exclusions = check_finding_exclusions(
            dev_server_only=bool(file_path and is_dev_server_only_path(file_path)),
            notes=combined_text,
        )
        if exclusions:
            raise KernelError(format_rejection_summary(exclusions))

        fp_src = f"worker-lead|{title.strip()}|{file_path.strip()}|{start_line or 0}|{oracle_hint.strip()}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()
        node_id = f"LEAD-W-{fp[:14]}"
        payload: dict[str, Any] = {
            "stage": "worker-lead",
            "title": title.strip(),
            "summary": summary.strip(),
            "severity": severity,
            "confidence": confidence,
            "filePath": file_path.strip(),
            "startLine": start_line,
            "oracleId": oracle_hint.strip(),
            "blocker": blocker.strip(),
            "specId": spec_id.strip(),
            "author": author.strip() or "worker",
            "evidenceDigests": list(evidence_digests or []),
            "demonstratedFacts": facts,
            "deploymentAssumptions": assumptions,
            "matchedControls": controls,
            "requires": needs,
            "produces": gives,
        }
        blob_sha = self.put_blob(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            media_type="application/json",
        )
        node = self.upsert_node(
            node_id,
            "lead",
            fingerprint=fp,
            payload=payload,
            blob_sha256=blob_sha,
        )
        link_dependencies(self, node_id, depends_on or [])
        if spec_id.strip():
            self.link_if_exists(node_id, f"SPEC-{spec_id.strip()}", "targets")
        if file_path.strip():
            norm_path = file_path.strip()
            norm_oracle = oracle_hint.strip().lower()
            for run in list_nodes(self.conn, kind="run"):
                rp = run.get("payload") or {}
                if str(rp.get("filePath") or "").strip() != norm_path:
                    continue
                if norm_oracle and str(rp.get("oracleId") or "").lower() != norm_oracle:
                    continue
                self.link_if_exists(node_id, run["id"], "related_run")
        for dig in evidence_digests or []:
            norm_dig = str(dig or "").strip().lower()
            if not norm_dig:
                continue
            rows = self.conn.execute(
                "SELECT id FROM nodes WHERE lower(fingerprint) = ? OR lower(blob_sha256) = ?",
                (norm_dig, norm_dig),
            ).fetchall()
            for row in rows:
                if row[0] != node_id:
                    self.link_if_exists(node_id, str(row[0]), "cites_artifact")
        return node

    def list_worker_leads(self) -> list[dict[str, Any]]:
        """Return structured worker/analyst leads recorded via `record_lead`."""
        return [
            node
            for node in list_nodes(self.conn, kind="lead")
            if (node.get("payload") or {}).get("stage") == "worker-lead"
        ]

    def summary(self) -> dict[str, Any]:
        node_counts = dict(
            self.conn.execute("SELECT kind, COUNT(*) FROM nodes GROUP BY kind").fetchall()
        )
        verdict_counts = dict(
            self.conn.execute("SELECT status, COUNT(*) FROM verdicts GROUP BY status").fetchall()
        )
        blob_count = int(self.conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0])
        edge_count = int(self.conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0])
        return {
            "campaign": str(self.root),
            "dbPath": str(self.db_path),
            "casRoot": str(self.cas.blobs_root),
            "schemaVersion": SCHEMA_VERSION,
            "sqlite": {
                "version": sqlite3.sqlite_version,
                "walResetVersionSafe": _wal_reset_version_safe(sqlite3.sqlite_version_info),
            },
            "tables": list_logical_tables(self.conn),
            "blobs": blob_count,
            "edges": edge_count,
            "nodesByKind": node_counts,
            "verdictsByStatus": verdict_counts,
        }
