"""Cross-Codebase Assumption-vs-Breaker Matching (ASSUME-*), Vertical Slices, & Cumulative Target Mental Model (krineon model).

Closes two meta-failure modes of stateless sliced auditing:
1. The "200-Line Slice" Blindspot: Any clean claim relying on an external precondition records a
   typed Global Assumption (``ASSUME-*``) bound to a symbol / ``struct.field``. Krineon scans every
   writer/mutator across the entire repository + ``prepass-cpg.json`` and spawns a repo-wide
   Contract-Breaker task. Falsifying an assumption automatically reopens dependent ``clean`` cells.
2. Stateless Worker Amnesia: Maintains a compact, evidence-backed Target Architecture & Invariant
   Card (``krineon model``) tracking ownership/refcount transfers, lock ordering, and trust/canonicalization
   states, automatically injecting a <=25-line card into slice & challenger packets and flagging contradictions.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded, list_cleanroom_files
from krineon.store.dag import CampaignStore, get_node, hash_source_snippet, list_edges, list_nodes

MODEL_CATEGORIES = ("ownership", "lock_order", "trust_state")
_SITE_RE = re.compile(r"^(.+):(\d+)$")
_CODE_EXTS = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".py", ".js", ".ts", ".jsx", ".tsx", ".java"})
_LOCK_ACQUIRE_RE = re.compile(
    r"\b(?:pthread_(?:mutex|rwlock)_(?:rd|wr)?lock|spin_lock|mutex_lock|acquire)\s*\(\s*&?\s*([A-Za-z_][\w.->]*)"
    r"|\b([A-Za-z_][\w.]*)\.(?:lock|rlock|acquire)\s*\("
)
_RAW_WIRE_RE = re.compile(r"\b(?:raw|untrusted|wire|req|body|header|payload|user_input|query)\w*", re.IGNORECASE)
_TRUSTED_SINK_RE = re.compile(r"\b(?:exec|system|popen|sql|query|open|fopen|unlink|render|eval|redirect|memcpy|strcpy)\w*\s*\(", re.IGNORECASE)


def _load_cpg(store: CampaignStore) -> dict[str, Any]:
    cpg_path = store.root / "cpg" / "prepass-cpg.json"
    if cpg_path.is_file():
        try:
            doc = json.loads(cpg_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return doc
        except (OSError, ValueError):
            pass
    return {}


def _parse_optional_site(raw: str, source_root: Path | None) -> dict[str, Any]:
    text = raw.strip()
    if not text:
        return {"filePath": "", "line": 0, "snippetSha256": None, "snippet": ""}
    m = _SITE_RE.match(text)
    if not m:
        raise ValueError(f"site {raw!r} must have format FILE:LINE")
    rel = m.group(1).strip().lstrip("./")
    ln = int(m.group(2))
    if ln < 1:
        raise ValueError("site line must be >= 1")
    digest = None
    snippet = ""
    if source_root is not None and source_root.is_dir():
        target = (source_root / rel).resolve()
        try:
            target.relative_to(source_root.resolve())
        except ValueError as exc:
            raise ValueError(f"site escapes source root: {rel!r}") from exc
        if target.is_file():
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            if 1 <= ln <= len(lines):
                lo, hi = max(1, ln - 1), min(len(lines), ln + 1)
                digest = hash_source_snippet(source_root, rel, start_line=lo, end_line=hi)
                snippet = lines[ln - 1].strip()[:160]
    return {"filePath": rel, "line": ln, "snippetSha256": digest, "snippet": snippet}


def _symbol_tokens(symbol: str) -> list[str]:
    """Extract normalized field/symbol tokens (e.g. 'stream->dep_prev' -> ['stream->dep_prev', 'dep_prev'])."""
    raw = symbol.strip()
    if not raw:
        return []
    parts = [p for p in re.split(r"(?:->|\.|::|,|\s)+", raw) if len(p) >= 2]
    tokens = [raw]
    for p in reversed(parts):
        if p not in tokens:
            tokens.append(p)
    return tokens


def find_symbol_writers(
    source_root: Path | None,
    symbol: str,
    *,
    exclude_file: str = "",
    max_hits: int = 40,
) -> list[dict[str, Any]]:
    """Find every repo-wide writer/mutator/free site touching ``symbol`` across all files, callbacks, and threads."""
    if source_root is None or not source_root.is_dir():
        return []
    tokens = _symbol_tokens(symbol)
    if not tokens:
        return []
    # Match assignments (x = ..., x += ..., x++), pointer deref writes, memset/bzero/free/delete/pop/clear/store
    leaf = re.escape(tokens[-1])
    full = re.escape(tokens[0])
    write_re = re.compile(
        rf"(?:(?:->|\.|::|\b){leaf}\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--))"
        rf"|(?:{full}\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--))"
        rf"|(?:\b(?:free|kfree|memset|bzero|memcpy|memmove|delete|erase|remove|pop|clear|reset|atomic_store\w*|store)\s*\([^)]*\b{leaf}\b)"
    )
    listing = list_cleanroom_files(source_root)
    writers: list[dict[str, Any]] = []
    for rel in listing.get("files") or ():
        if len(writers) >= max_hits:
            break
        p = source_root / rel
        if p.suffix.lower() not in _CODE_EXTS or not p.is_file() or is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="replace")[:262144].splitlines()
        except OSError:
            continue
        for ln, line in enumerate(lines, 1):
            st = line.strip()
            if not st or st.startswith(("//", "#", "/*", "*")):
                continue
            if write_re.search(st):
                writers.append(
                    {
                        "filePath": rel,
                        "line": ln,
                        "crossFile": bool(exclude_file and rel != exclude_file),
                        "code": st[:160],
                    }
                )
                if len(writers) >= max_hits:
                    break
    writers.sort(key=lambda w: (not w["crossFile"], w["filePath"], w["line"]))
    return writers


def record_assumption(
    store: CampaignStore,
    *,
    symbol: str,
    precondition: str,
    site: str = "",
    source_root: Path | None = None,
    cell_id: str = "",
    surface_id: str = "",
    actor: str = "ai",
) -> dict[str, Any]:
    """Record a typed Global Assumption (``ASSUME-*``) and auto-spawn a repo-wide Contract-Breaker task."""
    if not symbol.strip() or not precondition.strip():
        raise ValueError("assumption requires non-empty symbol and precondition")
    parsed_site = _parse_optional_site(site, source_root)
    fp = hashlib.sha256(f"{symbol.strip()}|{precondition.strip()}|{parsed_site['filePath']}:{parsed_site['line']}".encode("utf-8")).hexdigest()
    assume_id = f"ASSUME-{fp[:14]}"
    writers = find_symbol_writers(source_root, symbol, exclude_file=str(parsed_site["filePath"]))
    cross_file_writers = [w for w in writers if w["crossFile"]]

    # Spawn a repo-wide Contract-Breaker QUESTION-* task across all writers to the assumed symbol
    breaker_id = f"QUESTION-{hashlib.sha256(f'assumption-breaker:{assume_id}'.encode('utf-8')).hexdigest()[:14]}"
    writer_sites = [f"{w['filePath']}:{w['line']}" for w in writers[:10]]
    breaker_prompt = (
        f"Contract-Breaker for {assume_id} (`{symbol.strip()}`: {precondition.strip()}). "
        f"Found {len(writers)} repo-wide writer(s) ({len(cross_file_writers)} cross-file): "
        f"{', '.join(writer_sites[:6]) or 'none indexed statically — inspect callbacks/aliases'}. "
        f"Can ANY path across files, callbacks, error handlers, or threads falsify `{precondition.strip()}`?"
    )
    breaker_payload = {
        "stage": "assumption-breaker",
        "questionKind": "assumption-breaker",
        "priority": 94 if cross_file_writers else 88,
        "status": "open",
        "title": f"Break {assume_id}: {symbol.strip()}",
        "question": breaker_prompt,
        "assumptionId": assume_id,
        "symbol": symbol.strip(),
        "precondition": precondition.strip(),
        "sites": writer_sites or ([f"{parsed_site['filePath']}:{parsed_site['line']}"] if parsed_site["filePath"] else []),
        "writers": writers[:20],
        "filePath": writers[0]["filePath"] if writers else parsed_site["filePath"],
    }

    payload: dict[str, Any] = {
        "stage": "assume",
        "symbol": symbol.strip(),
        "precondition": precondition.strip(),
        "site": parsed_site,
        "filePath": parsed_site["filePath"],
        "status": "open",
        "cellId": cell_id.strip(),
        "surfaceId": surface_id.strip(),
        "actor": actor.strip() or "ai",
        "writerCount": len(writers),
        "crossFileWriterCount": len(cross_file_writers),
        "writers": writers[:20],
        "breakerQuestionId": breaker_id,
    }
    with store.write_transaction():
        store.upsert_node(assume_id, "assumption", fingerprint=fp, payload=payload)
        store.upsert_node(breaker_id, "question", fingerprint=breaker_id, payload=breaker_payload)
        store.link(breaker_id, assume_id, "challenges")
        if cell_id:
            store.link_if_exists(cell_id, assume_id, "assumes")
        if surface_id:
            store.link_if_exists(assume_id, surface_id, "targets")
    return {"assumptionId": assume_id, "breakerQuestion": {"questionId": breaker_id, **breaker_payload}, **payload}


def resolve_assumption(
    store: CampaignStore,
    assumption_id: str,
    *,
    outcome: str,
    evidence: str = "",
    actor: str = "ai",
    notes: str = "",
) -> dict[str, Any]:
    """Resolve an ``ASSUME-*`` as ``held`` or ``falsified``. Falsification auto-reopens dependent ``clean`` cells."""
    norm = outcome.strip().lower()
    if norm not in {"held", "falsified"}:
        raise ValueError("assumption outcome must be 'held' or 'falsified'")
    node = get_node(store.conn, assumption_id)
    if node is None or node.get("kind") != "assumption":
        raise ValueError(f"unknown assumption: {assumption_id!r}")
    payload = dict(node.get("payload") or {})
    payload["status"] = norm
    payload["resolvedBy"] = actor.strip() or "ai"
    payload["resolutionNotes"] = notes.strip()
    payload["resolutionEvidence"] = evidence.strip()

    reopened_cells: list[str] = []
    with store.write_transaction():
        store.upsert_node(assumption_id, "assumption", fingerprint=str(node.get("fingerprint") or assumption_id), payload=payload)
        bq = str(payload.get("breakerQuestionId") or "")
        if bq:
            qnode = get_node(store.conn, bq)
            if qnode is not None:
                qp = dict(qnode.get("payload") or {})
                qp["status"] = "answered"
                qp["resolution"] = norm
                store.upsert_node(bq, "question", fingerprint=bq, payload=qp)
            if evidence:
                store.link_if_exists(evidence.strip(), bq, "answers")
            else:
                store.link(assumption_id, bq, "answers")

        if norm == "falsified":
            # Find every coverage_cell relying on this assumption (via edge OR cell.payload['assumptions'] OR payload['cellId'])
            dep_ids: set[str] = set()
            if payload.get("cellId"):
                dep_ids.add(str(payload["cellId"]))
            for edge in list_edges(store.conn, dst_id=assumption_id, relation="assumes"):
                dep_ids.add(str(edge["srcId"]))
            for cnode in list_nodes(store.conn, kind="coverage_cell"):
                cp = cnode.get("payload") or {}
                if assumption_id in (cp.get("assumptions") or ()):
                    dep_ids.add(str(cnode["id"]))
            for cid in sorted(dep_ids):
                cnode = get_node(store.conn, cid)
                if cnode is None or cnode.get("kind") != "coverage_cell":
                    continue
                cp = dict(cnode.get("payload") or {})
                if cp.get("status") == "clean":
                    past = {k: cp[k] for k in ("status", "actor", "notes", "evidence", "guards", "assumptions") if k in cp}
                    cp.update(
                        {
                            "status": "untested",
                            "challengeVerified": False,
                            "reopenedByAssumption": assumption_id,
                            "notes": f"reopened: assumption {assumption_id} falsified by {actor.strip() or 'ai'}: {notes.strip()}",
                            "history": [*(cp.get("history") or []), past],
                        }
                    )
                    store.upsert_node(cid, "coverage_cell", fingerprint=cid, payload=cp)
                    reopened_cells.append(cid)

    return {"assumptionId": assumption_id, "reopenedCells": reopened_cells, **payload}


def list_assumptions(store: CampaignStore, *, open_only: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="assumption"):
        p = dict(node.get("payload") or {})
        if open_only and p.get("status") != "open":
            continue
        out.append({"assumptionId": node["id"], **p})
    out.sort(key=lambda a: (a.get("status") != "falsified", a.get("status") != "open", a["assumptionId"]))
    return out


# ---------------------------------------------------------------------------
# Cumulative Target Mental Model (`krineon model`)
# ---------------------------------------------------------------------------
def record_model_rule(
    store: CampaignStore,
    *,
    category: str,
    subject: str,
    rule: str,
    site: str = "",
    source_root: Path | None = None,
    actor: str = "ai",
) -> dict[str, Any]:
    """Record an evidence-backed rule in the Target Architecture & Invariant Card."""
    cat = category.strip().lower()
    if cat not in MODEL_CATEGORIES:
        raise ValueError(f"model category must be one of {', '.join(MODEL_CATEGORIES)}")
    if not subject.strip() or not rule.strip():
        raise ValueError("model rule requires non-empty subject and rule")
    parsed_site = _parse_optional_site(site, source_root)
    fp = hashlib.sha256(f"{cat}|{subject.strip()}|{rule.strip()}".encode("utf-8")).hexdigest()
    model_id = f"MODEL-{fp[:14]}"
    payload = {
        "stage": "model",
        "category": cat,
        "subject": subject.strip(),
        "rule": rule.strip(),
        "site": parsed_site,
        "filePath": parsed_site["filePath"],
        "actor": actor.strip() or "ai",
    }
    store.upsert_node(model_id, "model_card", fingerprint=fp, payload=payload)
    return {"modelId": model_id, **payload}


def list_model_rules(store: CampaignStore, *, category: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="model_card"):
        p = dict(node.get("payload") or {})
        if category and p.get("category") != category:
            continue
        out.append({"modelId": node["id"], **p})
    out.sort(key=lambda m: (str(m.get("category") or ""), str(m.get("subject") or ""), m["modelId"]))
    return out


def render_invariant_card(
    store: CampaignStore,
    *,
    symbols: tuple[str, ...] = (),
    file_path: str = "",
    max_lines: int = 25,
) -> str:
    """Render a compact <=25-line Type Invariant Card for automatic injection into slice & challenger packets."""
    rules = list_model_rules(store)
    assumptions = list_assumptions(store)
    if not rules and not assumptions:
        return ""
    wanted = {t.lower() for s in symbols for t in _symbol_tokens(s)}
    if file_path:
        wanted.add(Path(file_path).stem.lower())

    def _relevance(item: dict[str, Any]) -> tuple[int, str]:
        hay = f"{item.get('subject', '')} {item.get('symbol', '')} {item.get('rule', '')} {item.get('filePath', '')}".lower()
        score = sum(1 for tok in wanted if tok and tok in hay)
        return (-score, str(item.get("category") or item.get("status") or ""))

    lines: list[str] = ["# Target Mental Model & Invariant Card"]
    for cat, label in (("ownership", "Ownership/Refcount"), ("lock_order", "Lock Order"), ("trust_state", "Trust/Canonicalization")):
        cat_rules = sorted([r for r in rules if r.get("category") == cat], key=_relevance)
        if not cat_rules:
            continue
        lines.append(f"## {label}")
        for r in cat_rules:
            if len(lines) >= max_lines - 4:
                break
            loc = f" ({r['site']['filePath']}:{r['site']['line']})" if (r.get("site") or {}).get("filePath") else ""
            lines.append(f"- [{r['modelId']}] {r['subject']}: {r['rule']}{loc}")
    if assumptions and len(lines) < max_lines - 1:
        lines.append("## Active Global Assumptions")
        for a in sorted(assumptions, key=_relevance):
            if len(lines) >= max_lines:
                break
            lines.append(f"- [{a['assumptionId']}|{a['status']}] {a['symbol']}: {a['precondition']} ({a['writerCount']} writers)")
    return "\n".join(lines[:max_lines])


def check_model_contradictions(store: CampaignStore, source_root: Path | None) -> list[dict[str, Any]]:
    """Flag code sites that contradict recorded lock_order or trust_state Mental Model rules."""
    if source_root is None or not source_root.is_dir():
        return []
    rules = list_model_rules(store)
    lock_rules: list[tuple[str, list[str]]] = []
    trust_raw_symbols: list[tuple[str, str]] = []
    for r in rules:
        if r.get("category") == "lock_order":
            chain = [p.strip() for p in re.split(r"\s*(?:->|>|before)\s*", str(r.get("rule") or "")) if p.strip()]
            if len(chain) >= 2:
                lock_rules.append((r["modelId"], chain))
        elif r.get("category") == "trust_state":
            if "raw" in str(r.get("rule") or "").lower() or "untrusted" in str(r.get("rule") or "").lower():
                trust_raw_symbols.append((r["modelId"], str(r.get("subject") or "")))

    if not lock_rules and not trust_raw_symbols:
        return []

    contradictions: list[dict[str, Any]] = []
    listing = list_cleanroom_files(source_root)
    for rel in listing.get("files") or ():
        p = source_root / rel
        if p.suffix.lower() not in _CODE_EXTS or not p.is_file() or is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:262144]
        except OSError:
            continue
        lines = text.splitlines()

        # 1. Lock-order inversion check within 40-line windows
        if lock_rules:
            acquisitions: list[tuple[int, str]] = []
            for ln, line in enumerate(lines, 1):
                m = _LOCK_ACQUIRE_RE.search(line)
                if m:
                    lock_name = (m.group(1) or m.group(2) or "").strip()
                    if lock_name:
                        acquisitions.append((ln, lock_name))
            for mid, chain in lock_rules:
                order = {name.lower(): idx for idx, name in enumerate(chain)}
                for idx_a in range(len(acquisitions)):
                    ln_a, la = acquisitions[idx_a]
                    pos_a = next((v for k, v in order.items() if k in la.lower()), None)
                    if pos_a is None:
                        continue
                    for ln_b, lb in acquisitions[idx_a + 1 :]:
                        if ln_b - ln_a > 40:
                            break
                        pos_b = next((v for k, v in order.items() if k in lb.lower()), None)
                        if pos_b is not None and pos_b < pos_a:
                            cid = f"LEAD-MODEL-{hashlib.sha256(f'{mid}:{rel}:{ln_a}:{ln_b}'.encode()).hexdigest()[:14]}"
                            item = {
                                "leadId": cid,
                                "modelId": mid,
                                "kind": "lock-order-contradiction",
                                "filePath": rel,
                                "startLine": ln_a,
                                "summary": f"Lock order inversion in {rel}:{ln_a}->{ln_b}: acquires `{la}` before `{lb}` (contradicts {mid}: {' -> '.join(chain)})",
                            }
                            store.upsert_node(
                                cid,
                                "lead",
                                fingerprint=cid,
                                payload={"stage": "model-check", "ruleId": "model-lock-order-contradiction", "oracleId": "semantic-review", "priority": 88, **item},
                            )
                            contradictions.append(item)
                            break

        # 2. Raw/untrusted struct passed directly to a trusted sink without validation
        for mid, subj in trust_raw_symbols:
            leaf = _symbol_tokens(subj)[-1] if _symbol_tokens(subj) else ""
            if not leaf or leaf not in text:
                continue
            for ln, line in enumerate(lines, 1):
                if leaf in line and _TRUSTED_SINK_RE.search(line) and "validate" not in line.lower() and "sanitize" not in line.lower():
                    cid = f"LEAD-MODEL-{hashlib.sha256(f'{mid}:{rel}:{ln}'.encode()).hexdigest()[:14]}"
                    item = {
                        "leadId": cid,
                        "modelId": mid,
                        "kind": "trust-state-contradiction",
                        "filePath": rel,
                        "startLine": ln,
                        "summary": f"Untrusted symbol `{subj}` used directly in sensitive sink at {rel}:{ln} (contradicts {mid})",
                    }
                    store.upsert_node(
                        cid,
                        "lead",
                        fingerprint=cid,
                        payload={"stage": "model-check", "ruleId": "model-trust-contradiction", "oracleId": "semantic-review", "priority": 86, **item},
                    )
                    contradictions.append(item)
                    break
    return contradictions


# ---------------------------------------------------------------------------
# Vertical End-to-End Slices (Ingress -> Parser -> Transform -> Store -> Consumer)
# ---------------------------------------------------------------------------
_INGRESS_FN_RE = re.compile(r"(?:handle|route|serve|recv|read_frame|on_|api_|http_|do_|post_|get_|accept|main)", re.IGNORECASE)
_SINK_FN_RE = re.compile(r"(?:write|save|store|insert|delete|exec|query|send|emit|publish|enqueue|dispatch|free|memcpy|commit)", re.IGNORECASE)


def build_vertical_slices(
    store: CampaignStore,
    source_root: Path | None = None,
    *,
    max_slices: int = 12,
    max_depth: int = 6,
) -> list[dict[str, Any]]:
    """Synthesize vertical end-to-end data/lifecycle slices from ``prepass-cpg.json`` paired with the Mental Model card."""
    cpg = _load_cpg(store)
    edges = cpg.get("edges") or []
    module_files = cpg.get("moduleFiles") or {}
    fn_to_file: dict[str, str] = {}
    for rel, info in module_files.items():
        for fname in (info or {}).get("functions") or ():
            fn_to_file.setdefault(str(fname), str(rel))

    adj: dict[str, list[str]] = {}
    indeg: dict[str, int] = {}
    for edge in edges:
        if isinstance(edge, list) and len(edge) == 2:
            src, dst = str(edge[0]), str(edge[1])
            adj.setdefault(src, []).append(dst)
            indeg[dst] = indeg.get(dst, 0) + 1
            indeg.setdefault(src, 0)

    roots = sorted(
        [fn for fn in adj if indeg.get(fn, 0) == 0 or _INGRESS_FN_RE.search(fn)],
        key=lambda fn: (indeg.get(fn, 0) > 0, not bool(_INGRESS_FN_RE.search(fn)), fn),
    )

    slices: list[dict[str, Any]] = []
    seen_paths: set[tuple[str, ...]] = set()
    for root_fn in roots:
        if len(slices) >= max_slices:
            break
        stack: list[list[str]] = [[root_fn]]
        while stack and len(slices) < max_slices:
            path = stack.pop()
            last = path[-1]
            nxt = [c for c in adj.get(last, ()) if c not in path]
            is_sink = len(path) >= 3 and (not nxt or bool(_SINK_FN_RE.search(last)))
            if is_sink:
                key = tuple(path)
                if key not in seen_paths:
                    seen_paths.add(key)
                    files = list(dict.fromkeys(fn_to_file.get(f, "") for f in path if fn_to_file.get(f)))
                    card = render_invariant_card(store, symbols=tuple(path), file_path=files[0] if files else "")
                    slices.append(
                        {
                            "sliceId": f"VSLICE-{hashlib.sha256('->'.join(path).encode()).hexdigest()[:12]}",
                            "hops": path,
                            "hopCount": len(path),
                            "files": files,
                            "crossFile": len(files) >= 2,
                            "invariantCard": card,
                        }
                    )
                continue
            if len(path) < max_depth:
                for child in reversed(nxt[:4]):
                    stack.append([*path, child])
    slices.sort(key=lambda s: (not s["crossFile"], -s["hopCount"], s["sliceId"]))
    return slices[:max_slices]
