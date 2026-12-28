"""Coverage ledger: every entry point x bug class is untested, clean, vulnerable or waived.

A cell only leaves ``untested`` with evidence, and falls back to ``untested`` when that
evidence stops holding: the verdict was retracted, or the reviewed file changed.
Scanner output is never evidence, because a pattern match is not a review.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from krineon.kernel.exclusions import check_finding_exclusions
from krineon.kernel.spec import OracleId as O
from krineon.store.dag import CampaignStore, get_node, hash_source_snippet, list_nodes, list_verdicts
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index

CELL_STATUSES = ("untested", "clean", "vulnerable", "waived")
SURFACE_KINDS = ("web", "parser", "native", "kernel", "codebase")  # codebase: one row for design-wide classes
_REVIEWED_KINDS = frozenset({"run", "witness", "review_attestation"})
_CLOSURE_ID = "CLOSE-CAMPAIGN"


@dataclass(frozen=True)
class BugClass:
    """One ledger column: which oracles can prove it, where it applies, and how to hunt it."""

    class_id: str
    surfaces: tuple[str, ...]
    oracles: tuple[O, ...]
    guide: str


_PATTERNS = "references/variant-patterns.md"
BUG_CLASSES: dict[str, BugClass] = {
    item.class_id: item
    for item in (
        BugClass("access-control", ("web",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION, O.WEB_STATE_LEAK), "references/profile-web.md"),
        BugClass("browser-trust", ("codebase",), (O.WEB_XSS, O.WEB_AUTHZ_MUTATION), _PATTERNS),
        BugClass("cache-poisoning", ("web",), (O.WEB_CACHE_POISONING,), "references/profile-web.md"),
        BugClass(
            "command-injection", ("web", "native"), (O.WEB_SERVER_RCE, O.NATIVE_COMMAND_EXEC), "references/profile-control-plane.md"
        ),
        BugClass("confused-deputy", ("codebase",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION, O.WEB_SSRF_OOB), _PATTERNS),
        BugClass("data-exposure", ("codebase",), (O.WEB_CROSS_TENANT_READ, O.WEB_STATE_LEAK), _PATTERNS),
        BugClass("denial-of-service", ("web", "parser"), (O.WEB_DOS, O.WEB_COST_AMPLIFICATION), "references/profile-web.md"),
        BugClass(
            "deserialization",
            ("web", "parser"),
            (O.WEB_SERVER_RCE, O.NATIVE_COMMAND_EXEC, O.NATIVE_PATH_ESCAPE, O.WEB_DOS),
            "references/bug-classes/deserialization.md",
        ),
        BugClass("exposed-management", ("codebase",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION, O.WEB_SERVER_RCE), _PATTERNS),
        BugClass("jwt", ("web",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION), "references/bug-classes/jwt.md"),
        BugClass("llm-trust", ("codebase",), (O.WEB_SSRF_OOB, O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION), _PATTERNS),
        BugClass(
            "memory-safety",
            ("native", "kernel"),
            (O.ASAN_FAULT, O.UBSAN_FAULT, O.CONTROLLED_PC, O.KASAN_SPLAT),
            "references/profile-native.md",
        ),
        BugClass("oauth", ("web",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION), "references/bug-classes/oauth.md"),
        BugClass(
            "parser-differential",
            ("codebase",),
            (O.WEB_AUTHZ_MUTATION, O.WEB_CROSS_TENANT_READ, O.WEB_SSRF_OOB, O.NATIVE_INTEGRITY_BYPASS),
            _PATTERNS,
        ),
        BugClass(
            "path-traversal",
            ("web", "parser", "native"),
            (O.NATIVE_PATH_ESCAPE, O.NATIVE_INTEGRITY_BYPASS),
            "references/profile-native.md",
        ),
        BugClass(
            "prototype-pollution",
            ("web", "parser"),
            (O.WEB_SERVER_RCE, O.WEB_AUTHZ_MUTATION, O.WEB_XSS, O.WEB_DOS),
            "references/bug-classes/prototype-pollution.md",
        ),
        BugClass(
            "race-condition",
            ("web", "native", "kernel"),
            (
                O.WEB_LIMIT_BYPASS,
                O.WEB_INTERFERENCE,
                O.WEB_STATE_LEAK,
                O.WEB_AUTHZ_MUTATION,
                O.WEB_CROSS_TENANT_READ,
                O.NATIVE_PATH_ESCAPE,
                O.NATIVE_INTEGRITY_BYPASS,
                O.KCSAN_RACE,
            ),
            "references/bug-classes/race-condition.md",
        ),
        BugClass("request-smuggling", ("web",), (O.WEB_REQUEST_SMUGGLING,), "references/http-protocol-harness.md"),
        BugClass("sandbox-escape", ("codebase",), (O.WEB_SERVER_RCE, O.NATIVE_COMMAND_EXEC, O.NATIVE_PATH_ESCAPE), _PATTERNS),
        BugClass("sql-injection", ("web",), (O.WEB_SQL_INJECTION,), "references/profile-web.md"),
        BugClass("ssrf", ("web",), (O.WEB_SSRF_OOB,), "references/profile-web.md"),
        BugClass(
            "template-injection", ("web",), (O.WEB_SERVER_RCE, O.WEB_XSS), "references/bug-classes/template-injection.md"
        ),
        BugClass("xss", ("web",), (O.WEB_XSS,), "references/profile-web.md"),
        BugClass("xxe", ("web", "parser"), (O.WEB_SSRF_OOB, O.WEB_DOS), "references/bug-classes/xxe.md"),
    )
}


def _digest(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _cell_id(surface_id: str, class_id: str) -> str:
    return f"CELL-{_digest(surface_id, class_id)[:16]}"


def _known_class(class_id: str) -> BugClass:
    if class_id not in BUG_CLASSES:
        raise ValueError(f"unknown bug class {class_id!r}; expected one of {', '.join(BUG_CLASSES)}")
    return BUG_CLASSES[class_id]


def surface_key(kind: str, name: str, file_path: str = "") -> str:
    return f"SURF-{_digest(kind, name.strip(), file_path.strip())[:14]}"


def add_surface(
    store: CampaignStore,
    *,
    kind: str,
    name: str,
    file_path: str = "",
    spec_id: str = "",
    extra_classes: Iterable[str] = (),
) -> dict[str, Any]:
    """Add one entry point with a cell per applicable bug class. Existing cells are kept."""
    if kind not in SURFACE_KINDS:
        raise ValueError(f"surface kind must be one of {', '.join(SURFACE_KINDS)}")
    if not name.strip():
        raise ValueError("a coverage surface needs a name")
    extras = [_known_class(class_id).class_id for class_id in extra_classes]
    classes = sorted({c.class_id for c in BUG_CLASSES.values() if kind in c.surfaces} | set(extras))
    surface_id = surface_key(kind, name, file_path)
    with store.write_transaction():
        created = get_node(store.conn, surface_id) is None
        if created:
            store.upsert_node(
                surface_id,
                "coverage_surface",
                fingerprint=surface_id,
                payload={"kind": kind, "name": name.strip(), "filePath": file_path.strip(), "specId": spec_id},
            )
        for class_id in classes:
            cell_id = _cell_id(surface_id, class_id)
            if get_node(store.conn, cell_id) is None:
                store.upsert_node(
                    cell_id,
                    "coverage_cell",
                    fingerprint=cell_id,
                    payload={"surfaceId": surface_id, "bugClass": class_id, "status": "untested", "history": []},
                )
                store.link(cell_id, surface_id, "covers")
    return {"surfaceId": surface_id, "created": created, "bugClasses": classes}


def standing_verdicts(store: CampaignStore) -> dict[str, dict[str, Any]]:
    """Receipts of confirmed verdicts that were not withdrawn, refuted or rejected, by verdict id."""
    lifecycles = lifecycle_index(store)
    valid: dict[str, dict[str, Any]] = {}
    for verdict in list_verdicts(store.conn):
        ids = (str(verdict["id"]), str(verdict["derivationId"]))
        if verdict["status"] != "confirmed" or any(lifecycles.get(i) in INVALIDATING_STATES for i in ids):
            continue
        receipt = json.loads(store.get_blob(str(verdict["receiptBlobSha256"])))
        if (receipt.get("differentialMatrix") or {}).get("rejected") or check_finding_exclusions(receipt=receipt):
            continue
        valid[ids[0]] = receipt
    return valid


def _valid_verdicts(store: CampaignStore) -> dict[str, str]:
    return {verdict_id: str(receipt.get("oracleId") or "") for verdict_id, receipt in standing_verdicts(store).items()}


def _proving(evidence: Iterable[str], class_id: str, valid: dict[str, str]) -> list[str]:
    wanted = {oracle.value for oracle in BUG_CLASSES[class_id].oracles}
    return [item for item in evidence if valid.get(item) in wanted]


def _resolve_evidence(store: CampaignStore, item: str) -> str:
    """Accept a stored blob, a verdict, or a node someone produced on purpose."""
    ref = item.strip()
    if any(ref == verdict["id"] for verdict in list_verdicts(store.conn)):
        return ref
    node = get_node(store.conn, ref)
    if node is not None:
        analyst_lead = node["kind"] == "lead" and (node.get("payload") or {}).get("stage") == "worker-lead"
        if node["kind"] in _REVIEWED_KINDS or analyst_lead:
            return ref
        raise ValueError(f"{ref} is {node['kind']} output from a scan, which is not evidence of a review")
    row = store.conn.execute("SELECT size FROM blobs WHERE sha256 = ?", (ref.lower(),)).fetchone()
    if row is None:
        raise ValueError(f"evidence {ref!r} is not a verdict, node or blob of this campaign")
    if not int(row[0]):
        raise ValueError(f"evidence blob {ref} is empty")
    return ref.lower()


def mark_cells(
    store: CampaignStore,
    *,
    surfaces: Iterable[str],
    bug_classes: Iterable[str],
    status: str,
    actor: str,
    notes: str,
    evidence: Iterable[str] = (),
    source_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Decide cells. ``all`` only waives, for one side at a time, and only touches untested cells."""
    if status not in CELL_STATUSES:
        raise ValueError(f"coverage status must be one of {', '.join(CELL_STATUSES)}")
    if not actor.strip() or not notes.strip():
        raise ValueError("every coverage decision needs an actor and notes")
    wanted_surfaces, wanted_classes = list(surfaces), list(bug_classes)
    wildcard = "all" in wanted_surfaces or "all" in wanted_classes
    if wildcard and status != "waived":
        raise ValueError("'all' may only be waived: clean and vulnerable are decided cell by cell")
    if "all" in wanted_surfaces and "all" in wanted_classes:
        raise ValueError("waive one bug class or one surface at a time: a whole ledger cannot be waived at once")
    for class_id in wanted_classes:
        if class_id != "all":
            _known_class(class_id)
    proof = [_resolve_evidence(store, item) for item in evidence]
    if status == "clean" and not proof:
        raise ValueError("clean requires evidence of what was tested")

    valid = _valid_verdicts(store)
    nodes = {node["id"]: node for node in list_nodes(store.conn, kind="coverage_cell")}
    known = {node["id"]: node["payload"] for node in list_nodes(store.conn, kind="coverage_surface")}
    selected = []
    for surface_id in known if "all" in wanted_surfaces else wanted_surfaces:
        if surface_id not in known:
            raise ValueError(f"unknown coverage surface: {surface_id}")
        for class_id in BUG_CLASSES if "all" in wanted_classes else wanted_classes:
            node = nodes.get(_cell_id(surface_id, class_id))
            if node is not None:
                selected.append(node)
            elif not wildcard:
                raise ValueError(f"{surface_id} has no {class_id} cell; add it with `coverage add --bug-class {class_id}`")

    updated: list[dict[str, Any]] = []
    with store.write_transaction():
        for node in selected:
            cell = node["payload"]
            class_id, surface = cell["bugClass"], known[cell["surfaceId"]]
            current = _effective(store, cell, surface, valid, source_root)[0]
            if wildcard and current != "untested":
                continue
            label = f"{surface['name']} x {class_id}"
            if current == "vulnerable" and status != "vulnerable":
                raise ValueError(f"{label} has a standing confirmed verdict; retract it before changing the cell")
            proving = _proving(proof, class_id, valid)
            if status == "vulnerable" and not proving:
                oracles = ", ".join(o.value for o in BUG_CLASSES[class_id].oracles)
                raise ValueError(f"{label} needs a confirmed verdict from one of: {oracles}")
            if status == "clean" and proving:
                raise ValueError(f"{label} cannot be clean: {proving[0]} confirms it is vulnerable")
            past = {k: cell[k] for k in ("status", "actor", "notes", "evidence") if k in cell}
            file_path = str(surface.get("filePath") or "")
            digest = hash_source_snippet(source_root, file_path) if source_root and file_path else None
            payload = {
                "surfaceId": cell["surfaceId"],
                "bugClass": class_id,
                "status": status,
                "actor": actor.strip(),
                "notes": notes.strip(),
                "evidence": proof,
                "sourceSha256": digest,
                "history": [*cell["history"], past],
            }
            store.upsert_node(node["id"], "coverage_cell", fingerprint=node["id"], payload=payload)
            updated.append({"cellId": node["id"], "surface": surface["name"], "bugClass": class_id, "status": status})
    return updated


def _effective(
    store: CampaignStore, cell: dict[str, Any], surface: dict[str, Any], valid: dict[str, str], source_root: Path | None
) -> tuple[str, str]:
    """Return the status that still holds, and why a decided cell reopened."""
    status = str(cell["status"])
    if status == "vulnerable" and not _proving(cell.get("evidence") or [], cell["bugClass"], valid):
        return "untested", "its confirmed verdict no longer stands"
    if status == "clean" and cell.get("sourceSha256") and source_root is not None:
        if hash_source_snippet(source_root, surface["filePath"]) != cell["sourceSha256"]:
            return "untested", "the reviewed file changed"
    return status, ""


def audit_ledger(store: CampaignStore, source_root: Path | None = None) -> dict[str, Any]:
    """Evaluate every cell. ``ledgerSha256`` identifies the decisions a campaign was finished with."""
    valid = _valid_verdicts(store)
    surfaces = {node["id"]: node["payload"] for node in list_nodes(store.conn, kind="coverage_surface")}
    counts = dict.fromkeys(CELL_STATUSES, 0)
    cells: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="coverage_cell"):
        cell = node["payload"]
        surface = surfaces[cell["surfaceId"]]
        status, reopened = _effective(store, cell, surface, valid, source_root)
        counts[status] += 1
        item = {
            "cellId": node["id"],
            "surfaceId": cell["surfaceId"],
            "surface": surface["name"],
            "filePath": surface["filePath"],
            "bugClass": cell["bugClass"],
            "status": status,
            "actor": cell.get("actor", ""),
            "notes": cell.get("notes", ""),
            "evidence": cell.get("evidence", []),
        }
        cells.append({**item, "reopened": reopened} if reopened else item)
    cells.sort(key=lambda item: (item["surface"], item["filePath"], item["bugClass"]))
    state = [[c["cellId"], c["status"], c["notes"], c["evidence"]] for c in sorted(cells, key=lambda c: c["cellId"])]
    return {
        "surfaces": len(surfaces),
        "cells": len(cells),
        "counts": counts,
        "ledgerSha256": hashlib.sha256(json.dumps(state).encode("utf-8")).hexdigest(),
        "items": cells,
    }


def record_closure(store: CampaignStore, ledger: dict[str, Any], source_root: Path | None) -> dict[str, Any]:
    payload = {
        "ledgerSha256": ledger["ledgerSha256"],
        "counts": ledger["counts"],
        "source": str(source_root) if source_root else "",
    }
    return store.upsert_node(_CLOSURE_ID, "campaign_closure", fingerprint=ledger["ledgerSha256"], payload=payload)


def coverage_status(store: CampaignStore) -> dict[str, Any]:
    """Short summary. A finished campaign reopens as soon as any ledger decision changes."""
    closure = (get_node(store.conn, _CLOSURE_ID) or {}).get("payload") or {}
    source = Path(closure["source"]) if closure.get("source") else None
    ledger = audit_ledger(store, source if source and source.is_dir() else None)
    return {
        "surfaces": ledger["surfaces"],
        "cells": ledger["cells"],
        "counts": ledger["counts"],
        "finished": bool(closure) and closure["ledgerSha256"] == ledger["ledgerSha256"],
    }
