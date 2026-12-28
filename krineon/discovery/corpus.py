"""The fuzzing corpus kept in the store, so that a later hunt starts where the last one ended."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from krineon.store import CampaignStore

_MAX_FILES = 20_000


def _node_id(key: str) -> str:
    return f"OBS-CORPUS-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}"


def load_corpus(store: CampaignStore, key: str) -> list[bytes]:
    """The inputs that earlier hunts kept for ``key``: a target, or one fuzz function of it."""
    row = store.conn.execute("SELECT blob_sha256 FROM nodes WHERE id = ?", (_node_id(key),)).fetchone()
    if row is None or not row[0]:
        return []
    blobs: list[bytes] = []
    try:
        for digest in json.loads(store.get_blob(str(row[0])).decode("utf-8"))[:_MAX_FILES]:
            blobs.append(store.get_blob(str(digest)))
    except (OSError, ValueError, KeyError):
        pass  # a pruned blob only costs seeds
    return blobs


def write_corpus(folder: Path, blobs: list[bytes]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for blob in blobs:
        name = hashlib.sha1(blob, usedforsecurity=False).hexdigest()  # libFuzzer's own naming
        (folder / name).write_bytes(blob)


def save_corpus(store: CampaignStore, key: str, folder: Path, digests: dict[str, str]) -> None:
    """Store every new file of ``folder``. ``digests`` maps the file names already stored to their blobs."""
    for item in sorted(folder.iterdir()):
        if item.is_file() and item.name not in digests:
            digests[item.name] = store.put_blob(item.read_bytes())
    kept = sorted(set(digests.values()))[:_MAX_FILES]
    manifest = store.put_blob(json.dumps(kept).encode("utf-8"), media_type="application/json")
    payload = {"category": "hunt_corpus", "specId": key, "entries": len(kept)}
    store.upsert_node(_node_id(key), "observation", fingerprint=manifest, payload=payload, blob_sha256=manifest)
