"""Entry-point discovery for the coverage ledger, and the fail-closed finish gate."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from krineon.discovery.blindspots import TEST_PATH_RE, resolve_source_root
from krineon.discovery.cleanroom import list_cleanroom_files
from krineon.discovery.compose import _ROUTE_PATTERNS
from krineon.discovery.chains import plan_chains
from krineon.store.chains import undecided_chains
from krineon.store import CampaignStore, list_nodes
from krineon.store.coverage import BUG_CLASSES, add_surface, audit_ledger, record_closure, surface_key

_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_SCANNED_EXTS = _JS_EXTS | {".py", ".go", ".rs"}
_MAX_FILE_BYTES = 1_000_000
_APP_FILE_RE = re.compile(r"(?:^|/)app/(?:(.*)/)?(route|page)\.[jt]sx?$")
_PAGES_FILE_RE = re.compile(r"(?:^|/)pages/((?!_)(?:.+/)?[^/_][^/]*)\.[jt]sx?$")
_PROXY_RE = re.compile(r"(?:^|/)(?:middleware|proxy)\.[jt]s$")
_HTTP_EXPORT_RE = re.compile(
    r"export\s+(?:async\s+)?(?:function\s+|const\s+|let\s+|\{[^}]*?\b)(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b"
)
_USE_SERVER_RE = re.compile(r"""^\s*['"]use server['"]""", re.MULTILINE)
_PAGE_INPUT_RE = re.compile(
    r"\b(?:searchParams|params|useSearchParams|getServerSideProps|getInitialProps)\b|\b(?:cookies|headers|draftMode|useRouter)\(\)"
)
_PROXY_EXPORT_RE = re.compile(r"next/server|export\s+(?:default\s+)?(?:async\s+)?(?:function|const)\s+(?:middleware|proxy)\b")


def _next_route(folder: str) -> str:
    """URL of an App Router folder: route groups and parallel slots are not part of the path."""
    parts = [p for p in folder.split("/") if p and not (p.startswith("(") and p.endswith(")")) and not p.startswith("@")]
    return "/" + "/".join(parts)


def _file_surfaces(rel: str, text: str) -> list[str]:
    names: list[str] = []
    if Path(rel).suffix in _JS_EXTS:
        app, page = _APP_FILE_RE.search(rel), _PAGES_FILE_RE.search(rel)
        if app and app.group(2) == "route":
            methods = "|".join(sorted(set(_HTTP_EXPORT_RE.findall(text)))) or "ANY"
            names.append(f"{methods} {_next_route(app.group(1) or '')}")
        elif app and _PAGE_INPUT_RE.search(text):
            names.append(f"page {_next_route(app.group(1) or '')}")
        if page:
            route = "/" + re.sub(r"(?:^|/)index$", "", page.group(1))
            if route == "/api" or route.startswith("/api/"):
                names.append(f"ANY {route}")
            elif "[" in route or _PAGE_INPUT_RE.search(text):
                names.append(f"page {route}")
        if _PROXY_RE.search(rel) and _PROXY_EXPORT_RE.search(text):
            names.append("Next.js middleware")
        if _USE_SERVER_RE.search(text):
            names.append("server actions")
    for _, pattern in _ROUTE_PATTERNS:
        names += [f"route {route}" for route in pattern.findall(text) if "/" in route or route == "*"]
    return list(dict.fromkeys(names))


def discover_surfaces(store: CampaignStore, source_root: Path | None) -> dict[str, Any]:
    """List the entry points the ledger must account for: source routes and registered targets."""
    found: list[dict[str, str]] = []
    skipped: list[str] = []
    if source_root is not None:
        found.append({"kind": "codebase", "name": "whole codebase", "filePath": "", "specId": ""})
        listing = list_cleanroom_files(source_root)
        if listing.get("truncated"):
            skipped.append("the file listing was truncated")
        for rel in listing.get("files") or []:
            path = source_root / rel
            generated = any(part.startswith(".") for part in path.relative_to(source_root).parts)  # .next, .vercel
            if path.suffix not in _SCANNED_EXTS or generated or TEST_PATH_RE.search(rel):
                continue
            if path.stat().st_size > _MAX_FILE_BYTES:
                skipped.append(rel)
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            found += [{"kind": "web", "name": name, "filePath": rel, "specId": ""} for name in _file_surfaces(rel, text)]
    for node in list_nodes(store.conn, kind="target_spec"):
        spec = node.get("payload") or {}
        kind = {"web-contract": "web", "kernel-image": "kernel"}.get(str(spec.get("kind")), "native")
        if spec.get("ingress") in {"http-server", "http-steps"}:
            kind = "web"
        found.append({"kind": kind, "name": f"target {spec['specId']}", "filePath": "", "specId": str(spec["specId"])})
    return {"surfaces": found, "skipped": skipped}


def seed_ledger(store: CampaignStore, source_root: Path | None) -> dict[str, Any]:
    discovered = discover_surfaces(store, source_root)
    created = 0
    with store.write_transaction():
        for item in discovered["surfaces"]:
            created += add_surface(
                store, kind=item["kind"], name=item["name"], file_path=item["filePath"], spec_id=item["specId"]
            )["created"]
    return {"discovered": len(discovered["surfaces"]), "created": created, "skipped": discovered["skipped"]}


def _missing_surfaces(store: CampaignStore, found: list[dict[str, str]]) -> list[dict[str, str]]:
    known = {node["id"] for node in list_nodes(store.conn, kind="coverage_surface")}
    return [item for item in found if surface_key(item["kind"], item["name"], item["filePath"]) not in known]


def ledger_report(store: CampaignStore, source_root: Path | None, *, max_items: int = 40) -> dict[str, Any]:
    """Summarize the ledger, with the open cells first and how to work on each bug class."""
    ledger = audit_ledger(store, source_root)
    items = ledger.pop("items")
    open_cells = [item for item in items if item["status"] == "untested"]
    classes = sorted({item["bugClass"] for item in open_cells})
    return {
        **ledger,
        "openCells": len(open_cells),
        "open": open_cells[:max_items],
        "decided": [item for item in items if item["status"] != "untested"][:max_items],
        "bugClasses": {
            c: {"guide": BUG_CLASSES[c].guide, "oracles": [o.value for o in BUG_CLASSES[c].oracles]} for c in classes
        },
    }


def finish_campaign(store: CampaignStore, source_root: Path | None = None, *, max_items: int = 40) -> dict[str, Any]:
    """Close the campaign, or list every reason it cannot be closed. Anything missing is a refusal."""
    root = source_root
    if root is None:
        try:
            root = resolve_source_root(store, None)
        except ValueError:
            root = None
    specs = list_nodes(store.conn, kind="target_spec")
    black_box = bool(specs) and all((node.get("payload") or {}).get("kind") == "web-contract" for node in specs)
    discovered = discover_surfaces(store, root)
    missing = _missing_surfaces(store, discovered["surfaces"])
    report = ledger_report(store, root, max_items=max_items)

    blockers: list[str] = []
    if not report["cells"]:
        blockers.append("there is no coverage ledger: run `coverage seed`, then decide every cell")
    elif all((node.get("payload") or {}).get("kind") == "codebase" for node in list_nodes(store.conn, kind="coverage_surface")):
        blockers.append("the ledger has no entry point: add them with `coverage add`")
    if root is None and not black_box:
        blockers.append("the source could not be checked for missing entry points: pass --source")
    if missing:
        blockers.append(f"{len(missing)} entry point(s) are not in the ledger: run `coverage seed`")
    if report["openCells"]:
        blockers.append(f"{report['openCells']} of {report['cells']} cells are untested")
    plan_chains(store)
    undecided = undecided_chains(store)
    if undecided:
        blockers.append(
            f"{len(undecided)} possible chain(s) of confirmed bugs are open: run `chain verify` or `chain dismiss` ({', '.join(undecided[:5])})"
        )
    if not blockers:
        ledger = audit_ledger(store, root)
        record_closure(store, ledger, root)
    return {
        "stage": "finish",
        "finished": not blockers,
        "blockers": blockers,
        "missingSurfaces": missing[:max_items],
        "skippedFiles": discovered["skipped"][:max_items],
        "source": str(root) if root else None,
        **report,
    }
