"""Autonomous DAG Solver & Promoter: closes the open loop from LEAD-* -> PRIM-* -> ProofKernel.verify_chain().

Two autonomous phases run at the end of ``hunt`` (or directly via ``krineon solve``):

1. **Direct & CPG-Bridged Lead Promotion**:
   - Auto-submits ``explore_flow`` leads carrying ``web-limit-bypass``, ``web-state-leak``,
     ``web-interference``, ``web-dos``, or ``web-cost-amplification`` witnesses directly to
     ``ProofKernel.verify()`` and records ``PRIM-*`` primitives for every confirmed verdict.
   - Maps ``rust-fuzz-panic``, ``go-fuzz-panic``, ``fuzz-slow-input``, and ``fuzz-memory-heavy-input``
     leads backward through ``prepass-cpg.json`` onto reachable HTTP routes on registered ``http-server``
     targets to prove ``web-dos`` or ``web-cost-amplification`` mechanically.

2. **Backward-Chaining ChainSpec Synthesis & Subset-Ablation Confirmation**:
   - Searches backward (depth 2..4) over ``Capability.satisfies()`` and CPG ``dataflowSlices``
     connecting standing primitives/leads (e.g., ``state-write`` / ``data-read`` / ``internal-request``
     into a downstream sink), synthesizes candidate ``ChainDerivation`` documents, and calls
     ``ProofKernel.verify_chain()`` so only chains where every link passes subset ablation are confirmed.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import ast
import base64
import json
import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from krineon.kernel import KernelError, OracleId, ProofKernel, TargetKind, VerdictStatus
from krineon.store import CampaignStore, list_nodes
from krineon.store.chains import CAPABILITIES, ORACLE_PRODUCES, Capability, record_primitive, save_chain
from krineon.store.coverage import standing_verdicts
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index

_DIRECT_WEB_ORACLES = frozenset(
    {
        OracleId.WEB_LIMIT_BYPASS.value,
        OracleId.WEB_STATE_LEAK.value,
        OracleId.WEB_INTERFERENCE.value,
        OracleId.WEB_DOS.value,
        OracleId.WEB_COST_AMPLIFICATION.value,
        OracleId.WEB_AUTHZ_MUTATION.value,
        OracleId.WEB_CROSS_TENANT_READ.value,
        OracleId.WEB_SQL_INJECTION.value,
        OracleId.WEB_SSRF_OOB.value,
        OracleId.WEB_CACHE_POISONING.value,
        OracleId.WEB_SERVER_RCE.value,
    }
)
_BRIDGE_LEAD_RULES = frozenset(
    {
        "rust-fuzz-panic",
        "go-fuzz-panic",
        "fuzz-slow-input",
        "fuzz-memory-heavy-input",
    }
)
_CALL_ROUTE_START_RE = re.compile(
    r"""\b(?:app|router|server|api|fastify|r|mux|e|g|route)\.(get|post|put|patch|delete|HandleFunc|Handle)\s*\(""",
    re.IGNORECASE,
)
_PY_STACKED_ROUTE_RE = re.compile(
    r"""@\s*[A-Za-z_][\w.]*\.(get|post|put|patch|delete|route)\s*\(\s*["'](/[^"'\s]*)["'][^)]*\)\s*(?:@[A-Za-z_][\w.]*(?:\([^)]*\))?\s*)*(?:async\s+)?def\s+([A-Za-z_]\w*)""",
    re.IGNORECASE | re.DOTALL,
)
_RUST_ATTR_ROUTE_RE = re.compile(
    r"""#\[\s*(get|post|put|patch|delete)\s*\(\s*"(/[^"\s]*)"[^)]*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)""",
    re.IGNORECASE | re.DOTALL,
)
_AXUM_ROUTE_RE = re.compile(
    r"""\.route\s*\(\s*"(/[^"\s]*)"\s*,\s*(get|post|put|patch|delete)\s*\(\s*(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)\s*\)""",
    re.IGNORECASE,
)
_ROUTE_PATH_ARG_RE = re.compile(r"""^\s*["'](?:(GET|POST|PUT|PATCH|DELETE)\s+)?(/[^"'\s]*)["']\s*$""", re.IGNORECASE)
_HANDLER_IDENT_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")
_HANDLER_WRAP_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\)$")
_ARROW_CALL_RE = re.compile(r"=>\s*(?:\{\s*(?:return\s+)?(?:await\s+)?)?(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\s*\(")
_TERMINAL_GOALS = (
    "code-exec",
    "file-write",
    "state-write",
    "data-read",
    "internal-request",
    "denial-of-service",
)


def _load_cpg_doc(store: CampaignStore) -> dict[str, Any]:
    """Load the latest unified prepass CPG (from disk or DAG observation)."""
    cpg_path = store.root / "cpg" / "prepass-cpg.json"
    if cpg_path.is_file():
        try:
            doc = json.loads(cpg_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return doc
        except (OSError, ValueError):
            pass
    for node in list_nodes(store.conn, kind="observation"):
        payload = node.get("payload") or {}
        if payload.get("category") == "cpg_evidence":
            return payload
    return {}


def _reverse_call_graph(cpg_doc: dict[str, Any]) -> dict[str, set[str]]:
    rev: dict[str, set[str]] = defaultdict(set)
    for pair in cpg_doc.get("edges") or ():
        if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] and pair[1]:
            rev[str(pair[1])].add(str(pair[0]))
    for sl in cpg_doc.get("dataflowSlices") or ():
        if isinstance(sl, dict) and sl.get("caller") and sl.get("callee"):
            rev[str(sl["callee"])].add(str(sl["caller"]))
    return rev


def _balanced_call_args(text: str, open_paren: int) -> str | None:
    """Return substring inside balanced ``(...)`` starting at ``open_paren``, ignoring strings."""
    depth = 0
    quote = ""
    escaped = False
    for i in range(open_paren, min(len(text), open_paren + 4096)):
        ch = text[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : i]
    return None


def _split_top_args(arg_text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    quote = ""
    escaped = False
    for ch in arg_text:
        if quote:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_handler_name(expr: str) -> str:
    """Extract the terminal handler function name from the last argument of a route registration."""
    raw = expr.strip()
    if not raw:
        return ""
    if _HANDLER_IDENT_RE.fullmatch(raw):
        return raw.rsplit(".", 1)[-1]
    if m := _HANDLER_WRAP_RE.fullmatch(raw):
        return m.group(1).rsplit(".", 1)[-1]
    if m := _ARROW_CALL_RE.search(raw):
        return m.group(1)
    # Strip `.bind(...)` suffix on JS/TS methods like `ctrl.handleUpload.bind(ctrl)`
    bind_m = re.match(r"^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.bind\s*\(", raw)
    if bind_m:
        return bind_m.group(1).rsplit(".", 1)[-1]
    return ""


def _extract_py_routes(text: str) -> dict[str, tuple[str, str]]:
    handlers: dict[str, tuple[str, str]] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        for m in _PY_STACKED_ROUTE_RE.finditer(text):
            meth = "POST" if m.group(1).lower() == "route" else m.group(1).upper()
            handlers[m.group(3)] = (meth, m.group(2))
        return handlers
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
                continue
            attr = dec.func.attr.lower()
            if attr not in {"get", "post", "put", "patch", "delete", "route"}:
                continue
            route_path = ""
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                route_path = dec.args[0].value
            else:
                for kw in dec.keywords:
                    if kw.arg in {"path", "rule"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        route_path = kw.value.value
                        break
            if not route_path.startswith("/"):
                continue
            if attr == "route":
                method = "GET"
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                        vals = [
                            str(el.value).upper()
                            for el in kw.value.elts
                            if isinstance(el, ast.Constant) and isinstance(el.value, str)
                        ]
                        if vals:
                            method = next((v for v in ("POST", "PUT", "PATCH", "DELETE", "GET") if v in vals), vals[0])
            else:
                method = attr.upper()
            handlers[node.name] = (method, route_path)
    return handlers


def _extract_route_handlers_from_text(text: str, suffix: str = "") -> dict[str, tuple[str, str]]:
    """Extract ``handler_name -> (METHOD, /path)`` across Python (stacked decorators), JS/TS middleware chains, Go, and Rust."""
    if suffix.lower() == ".py":
        return _extract_py_routes(text)
    handlers: dict[str, tuple[str, str]] = {}
    for m in _CALL_ROUTE_START_RE.finditer(text):
        arg_str = _balanced_call_args(text, m.end() - 1)
        if not arg_str:
            continue
        args = _split_top_args(arg_str)
        if len(args) < 2:
            continue
        pm = _ROUTE_PATH_ARG_RE.match(args[0])
        if not pm:
            continue
        verb = m.group(1)
        method = (pm.group(1) or ("POST" if verb.lower().startswith("handle") else verb)).upper()
        route_path = pm.group(2)
        # Skip middleware arguments (`app.post('/x', authMiddleware, validate, handler)`): use the terminal handler arg
        handler = _extract_handler_name(args[-1])
        if handler:
            handlers[handler] = (method, route_path)
    for m in _RUST_ATTR_ROUTE_RE.finditer(text):
        handlers[m.group(3)] = (m.group(1).upper(), m.group(2))
    for m in _AXUM_ROUTE_RE.finditer(text):
        handlers[m.group(3)] = (m.group(2).upper(), m.group(1))
    return handlers


def _route_handlers(source_root: Path) -> dict[str, tuple[str, str]]:
    """Map handler function name -> ``(METHOD, /path)`` for HTTP targets."""
    handlers: dict[str, tuple[str, str]] = {}
    if not source_root.is_dir():
        return handlers
    for path in sorted(source_root.rglob("*"))[:400]:
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:131072]
        except OSError:
            continue
        handlers.update(_extract_route_handlers_from_text(text, path.suffix))
    return handlers


def _find_reachable_route(
    target_fn: str,
    rev_graph: dict[str, set[str]],
    handlers: dict[str, tuple[str, str]],
    *,
    max_depth: int = 8,
) -> tuple[str, str, list[str]] | None:
    """BFS backward from ``target_fn`` through the CPG to find a reachable HTTP route handler."""
    short = target_fn.split("::")[-1].split(".")[-1].strip()
    if not short:
        return None
    queue: deque[tuple[str, list[str]]] = deque([(short, [short])])
    seen = {short}
    while queue:
        cur, chain = queue.popleft()
        if cur in handlers:
            method, route = handlers[cur]
            return method, route, list(reversed(chain))
        if len(chain) >= max_depth:
            continue
        for caller in sorted(rev_graph.get(cur, ())):
            if caller not in seen:
                seen.add(caller)
                queue.append((caller, [*chain, caller]))
    return None


def _build_bridged_http_witness(rule_id: str, method: str, route: str, raw_input: bytes) -> tuple[OracleId, bytes]:
    """Turn a panic or costly-input lead + reachable HTTP route into a ProofKernel web-dos / web-cost-amplification witness."""
    step: dict[str, Any] = {"method": method, "path": route}
    if method in {"POST", "PUT", "PATCH"}:
        try:
            text = raw_input.decode("utf-8")
            step["body"] = text
        except UnicodeDecodeError:
            step["bodyBase64"] = base64.b64encode(raw_input).decode("ascii")
    if rule_id in {"fuzz-slow-input", "fuzz-memory-heavy-input"}:
        benign_step: dict[str, Any] = {"method": method, "path": route}
        if method in {"POST", "PUT", "PATCH"}:
            benign_step["body"] = "ok"
        plan = {
            "costCheck": {
                "benignStep": benign_step,
                "attackStep": step,
                "minRatio": 8.0,
            }
        }
        return OracleId.WEB_COST_AMPLIFICATION, json.dumps(plan, sort_keys=True).encode("utf-8")
    plan = {"dosCheck": {"attackSteps": [step]}}
    return OracleId.WEB_DOS, json.dumps(plan, sort_keys=True).encode("utf-8")


def _lead_witness_bytes(store: CampaignStore, node: dict[str, Any]) -> bytes | None:
    payload = node.get("payload") or {}
    if isinstance(payload.get("witness"), dict):
        return json.dumps(payload["witness"], sort_keys=True).encode("utf-8")
    if isinstance(payload.get("witnessBase64"), str) and payload["witnessBase64"]:
        try:
            return base64.b64decode(payload["witnessBase64"])
        except Exception:
            return None
    blob_sha = str(node.get("blobSha256") or payload.get("witnessSha256") or payload.get("inputSha256") or "")
    if blob_sha:
        try:
            return store.get_blob(blob_sha)
        except Exception:
            return None
    return None


def _parse_caps(items: Any) -> list[Capability]:
    out: list[Capability] = []
    for raw in items or ():
        try:
            out.append(Capability.parse(str(raw)))
        except ValueError:
            continue
    return out


def _primitive_links(
    store: CampaignStore,
    kernel: ProofKernel,
    cpg_doc: dict[str, Any],
) -> list[dict[str, Any]]:
    """Collect candidate chain links from standing primitives and confirmed verdicts."""
    links: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    states = lifecycle_index(store)
    verdicts = standing_verdicts(store)

    def _witness_bytes_for(spec_id: str, witness_sha: str, payload: dict[str, Any]) -> bytes | None:
        if isinstance(payload.get("chainWitness"), dict):
            return json.dumps(payload["chainWitness"], sort_keys=True).encode("utf-8")
        if isinstance(payload.get("chainWitnessBase64"), str) and payload["chainWitnessBase64"]:
            try:
                return base64.b64decode(payload["chainWitnessBase64"])
            except Exception:
                pass
        for getter in (store.get_blob, kernel.blobs.get):
            if witness_sha:
                try:
                    return getter(witness_sha)
                except Exception:
                    continue
        return None

    for node in list_nodes(store.conn, kind="primitive"):
        if states.get(node["id"]) in INVALIDATING_STATES:
            continue
        p = node.get("payload") or {}
        spec_id = str(p.get("specId") or "")
        oracle_id = str(p.get("oracleId") or "")
        witness_sha = str(p.get("witnessSha256") or "")
        if not spec_id:
            continue
        raw = _witness_bytes_for(spec_id, witness_sha, p)
        if not raw:
            continue
        links.append(
            {
                "id": node["id"],
                "primitiveId": node["id"],
                "verdictId": str(p.get("verdictId") or ""),
                "specId": spec_id,
                "oracleId": oracle_id,
                "requires": _parse_caps(p.get("requires")),
                "produces": _parse_caps(p.get("produces") or ([ORACLE_PRODUCES[oracle_id]] if oracle_id in ORACLE_PRODUCES else [])),
                "captures": p.get("captures") or {},
                "controlBytes": base64.b64decode(p["controlBase64"]) if p.get("controlBase64") else None,
                "postcondition": str(p.get("postcondition") or ""),
                "witnessBytes": raw,
                "witnessSha256": witness_sha,
                "surface": str(p.get("surface") or ""),
                "function": str(p.get("function") or ""),
            }
        )
        seen_ids.add(str(p.get("verdictId") or node["id"]))

    # Also include leads explicitly carrying chain-link metadata (`specId`, `requires`/`produces`, witness)
    for node in list_nodes(store.conn, kind="lead"):
        if states.get(node["id"]) in INVALIDATING_STATES or node["id"] in seen_ids:
            continue
        p = node.get("payload") or {}
        if not (p.get("requires") or p.get("produces")):
            continue
        spec_id = str(p.get("specId") or "")
        if not spec_id:
            continue
        raw = _lead_witness_bytes(store, node)
        if not raw:
            continue
        links.append(
            {
                "id": node["id"],
                "primitiveId": "",
                "verdictId": "",
                "specId": spec_id,
                "oracleId": str(p.get("oracleId") or ""),
                "requires": _parse_caps(p.get("requires")),
                "produces": _parse_caps(p.get("produces")),
                "captures": p.get("captures") or {},
                "controlBytes": base64.b64decode(p["controlBase64"]) if p.get("controlBase64") else None,
                "postcondition": str(p.get("postcondition") or ""),
                "witnessBytes": raw,
                "witnessSha256": str(node.get("blobSha256") or ""),
                "surface": str(p.get("surface") or ""),
                "function": str(p.get("function") or ""),
            }
        )
    _ = verdicts, cpg_doc
    return links


def _backward_chain_search(
    links: list[dict[str, Any]],
    cpg_doc: dict[str, Any],
    *,
    max_depth: int = 4,
    max_candidates: int = 6,
) -> list[list[dict[str, Any]]]:
    """Bounded backward search over ``Capability.satisfies()`` + CPG ``dataflowSlices``."""
    cpg_pairs: set[tuple[str, str]] = set()
    for sl in cpg_doc.get("dataflowSlices") or ():
        if isinstance(sl, dict) and sl.get("caller") and sl.get("callee"):
            cpg_pairs.add((str(sl["caller"]), str(sl["callee"])))
    for pair in cpg_doc.get("edges") or ():
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            cpg_pairs.add((str(pair[0]), str(pair[1])))

    def _cpg_connected(upstream: dict[str, Any], downstream: dict[str, Any]) -> bool:
        ufn, dfn = upstream.get("function") or "", downstream.get("function") or ""
        return bool(ufn and dfn and ((ufn, dfn) in cpg_pairs or (dfn, ufn) in cpg_pairs))

    def _unmet_requirements(path: list[dict[str, Any]]) -> list[tuple[int, Capability]]:
        """Every step ``path[i]`` must have all ``requires`` satisfied by strictly earlier steps ``path[:i]``."""
        unmet: list[tuple[int, Capability]] = []
        produced_so_far: list[Capability] = []
        for idx, step in enumerate(path):
            for need in step["requires"]:
                if not any(prod.satisfies(need) for prod in produced_so_far):
                    unmet.append((idx, need))
            produced_so_far.extend(step["produces"])
        return unmet

    candidates: list[list[dict[str, Any]]] = []
    seen_keys: set[tuple[str, ...]] = set()
    visited_states: set[tuple[str, ...]] = set()

    # Start from any link that has explicit `requires` (or produces a high-impact terminal goal)
    sinks = sorted(
        [lk for lk in links if lk["requires"] or any(c.name in _TERMINAL_GOALS for c in lk["produces"])],
        key=lambda lk: (
            min((_TERMINAL_GOALS.index(c.name) for c in lk["produces"] if c.name in _TERMINAL_GOALS), default=99),
            -len(lk["requires"]),
            lk["id"],
        ),
    )

    for sink in sinks:
        if len(candidates) >= max_candidates:
            break
        queue: deque[list[dict[str, Any]]] = deque([[sink]])
        visited_states.add((sink["id"],))
        while queue and len(candidates) < max_candidates:
            path = queue.popleft()
            unmet = _unmet_requirements(path)
            if len(path) >= 2 and not unmet:
                key = tuple(step["id"] for step in path)
                if key not in seen_keys:
                    seen_keys.add(key)
                    candidates.append(path)
                continue
            if len(path) >= max_depth:
                continue
            used = {step["id"] for step in path}
            head = path[0]
            for cand in links:
                if cand["id"] in used:
                    continue
                if unmet:
                    helps = any(
                        any(prod.satisfies(need) for prod in cand["produces"])
                        for _, need in unmet
                    ) or (any(idx == 0 for idx, _ in unmet) and _cpg_connected(cand, head))
                else:
                    helps = _cpg_connected(cand, head)
                if not helps:
                    continue
                nxt = [cand, *path]
                nkey = tuple(step["id"] for step in nxt)
                if nkey not in visited_states:
                    visited_states.add(nkey)
                    queue.append(nxt)
    return candidates


def _build_chain_document(
    chain_links: list[dict[str, Any]],
    kernel: ProofKernel,
    *,
    repetitions: int = 2,
) -> dict[str, Any] | None:
    """Synthesize a pure-data ``ChainDerivation`` JSON document from an ordered list of links."""
    terminal = chain_links[-1]
    oracle_id = terminal.get("oracleId") or ""
    if oracle_id not in {o.value for o in OracleId}:
        # Infer terminal oracle from produced capability when omitted
        cap_to_oracle = {v: k for k, v in ORACLE_PRODUCES.items()}
        for cap in terminal.get("produces") or ():
            if cap.name in cap_to_oracle:
                oracle_id = cap_to_oracle[cap.name]
                break
    if oracle_id not in {o.value for o in OracleId}:
        return None

    steps: list[dict[str, Any]] = []
    needs_workspace = False
    for idx, lk in enumerate(chain_links, 1):
        try:
            spec = kernel.registry.get(lk["specId"])
        except KernelError:
            return None
        step_id = f"s{idx}"
        w_bytes: bytes = lk["witnessBytes"]
        if b".baseUrl}" in w_bytes or lk.get("postcondition") == "staged-write":
            needs_workspace = True
        step_doc: dict[str, Any] = {
            "stepId": step_id,
            "specId": spec.spec_id,
            "witnessBase64": base64.b64encode(w_bytes).decode("ascii"),
        }
        if lk.get("controlBytes") is not None:
            step_doc["controlBase64"] = base64.b64encode(lk["controlBytes"]).decode("ascii")
        if lk.get("captures"):
            step_doc["captures"] = lk["captures"]
            if any(isinstance(v, dict) and v.get("source") == "file" for v in lk["captures"].values()):
                needs_workspace = True
        if lk.get("postcondition"):
            step_doc["postcondition"] = lk["postcondition"]
        steps.append(step_doc)
    # If any step uses workspace-shared files or distinct specs sharing a state file, default to workspace topology
    if len({s["specId"] for s in steps}) >= 2:
        needs_workspace = True
    return {
        "terminalOracle": oracle_id,
        "sharedTopology": "workspace" if needs_workspace else "isolated",
        "repetitions": max(2, int(repetitions)),
        "steps": steps,
    }


def solve_and_promote_dag(
    store: CampaignStore,
    kernel: ProofKernel,
    *,
    source_root: Path | None = None,
    max_promotions: int = 12,
    max_chains: int = 6,
    repetitions: int = 2,
    require_sandbox: bool = False,
) -> dict[str, Any]:
    """Autonomously promote verifiable DAG leads to verdicts/primitives and verify multi-step chains."""
    states = lifecycle_index(store)
    cpg_doc = _load_cpg_doc(store)
    rev_graph = _reverse_call_graph(cpg_doc)
    existing_verdicts = standing_verdicts(store)
    already_promoted_keys: set[tuple[str, str, str]] = {
        (
            str(r.get("targetSpecId") or ""),
            str(r.get("oracleId") or ""),
            str((r.get("telemetryBlobs") or {}).get("witnessSha256") or ""),
        )
        for r in existing_verdicts.values()
    }

    # Index registered http-server specs so native/panic/cost leads can be bridged via CPG to reachable HTTP routes
    http_specs: list[tuple[str, Path]] = []
    for entry in kernel.registry.list_specs():
        try:
            sp = kernel.registry.get(str(entry["specId"]))
        except KernelError:
            continue
        if sp.kind == TargetKind.GIT_BUILD and sp.ingress.kind == "http-server":
            http_specs.append((sp.spec_id, Path(sp.source_uri).expanduser().resolve()))

    route_cache: dict[Path, dict[str, tuple[str, str]]] = {}
    if source_root is not None and source_root.is_dir():
        route_cache[source_root.resolve()] = _route_handlers(source_root.resolve())

    promoted_verdicts: list[dict[str, Any]] = []
    cpg_bridged: list[dict[str, Any]] = []
    primitives_recorded: list[str] = []
    promotions_attempted = 0

    leads = list_nodes(store.conn, kind="lead")
    leads.sort(key=lambda n: (-int((n.get("payload") or {}).get("priority") or 0), n["id"]))

    for lead in leads:
        if promotions_attempted >= max_promotions:
            break
        if states.get(lead["id"]) in INVALIDATING_STATES:
            continue
        payload = lead.get("payload") or {}
        rule_id = str(payload.get("ruleId") or "")
        oracle_str = str(payload.get("oracleId") or "")
        spec_id = str(payload.get("specId") or "")

        # 1A. Direct lead promotion (e.g. explore_flow leads carrying web-limit-bypass / web-state-leak / web-interference)
        if spec_id and oracle_str in _DIRECT_WEB_ORACLES and isinstance(payload.get("witness"), dict):
            witness_bytes = json.dumps(payload["witness"], sort_keys=True).encode("utf-8")
            w_sha = store.put_blob(witness_bytes)
            if (spec_id, oracle_str, w_sha) in already_promoted_keys:
                continue
            promotions_attempted += 1
            try:
                receipt = kernel.verify(
                    spec_id,
                    OracleId(oracle_str),
                    witness_bytes,
                    repetitions=repetitions,
                    require_sandbox=require_sandbox,
                ).to_dict()
            except Exception:
                continue
            row = store.record_receipt(receipt)
            store.link_if_exists(row["id"], lead["id"], "promotes")
            if receipt.get("status") == VerdictStatus.CONFIRMED.value:
                already_promoted_keys.add((spec_id, oracle_str, w_sha))
                rec_info: dict[str, Any] = {
                    "leadId": lead["id"],
                    "verdictId": row["id"],
                    "specId": spec_id,
                    "oracleId": oracle_str,
                    "ruleId": rule_id,
                    "proofTier": receipt.get("proofTier"),
                }
                if oracle_str in ORACLE_PRODUCES:
                    try:
                        prim = record_primitive(
                            store,
                            row["id"],
                            requires=payload.get("requires") or (),
                            produces=payload.get("produces") or (ORACLE_PRODUCES[oracle_str],),
                            surface=str(payload.get("surface") or rule_id),
                            notes=f"auto-promoted from {lead['id']}",
                        )
                        rec_info["primitiveId"] = prim["id"]
                        primitives_recorded.append(prim["id"])
                    except ValueError:
                        pass
                promoted_verdicts.append(rec_info)
            continue

        # 1B. CPG-bridged promotion: map panic / costly leads onto reachable HTTP route handlers
        if rule_id in _BRIDGE_LEAD_RULES and http_specs:
            fn_name = str(payload.get("function") or payload.get("what") or "").strip()
            raw_in = _lead_witness_bytes(store, lead)
            if not fn_name or not raw_in:
                continue
            for http_spec_id, http_src in http_specs:
                if source_root is not None and http_src != source_root.resolve():
                    continue
                if http_src not in route_cache:
                    route_cache[http_src] = _route_handlers(http_src)
                found = _find_reachable_route(fn_name, rev_graph, route_cache[http_src])
                if found is None:
                    continue
                method, route, call_chain = found
                bridge_oracle, bridge_witness = _build_bridged_http_witness(rule_id, method, route, raw_in)
                bw_sha = store.put_blob(bridge_witness)
                if (http_spec_id, bridge_oracle.value, bw_sha) in already_promoted_keys:
                    break
                promotions_attempted += 1
                try:
                    receipt = kernel.verify(
                        http_spec_id,
                        bridge_oracle,
                        bridge_witness,
                        repetitions=repetitions,
                        require_sandbox=require_sandbox,
                    ).to_dict()
                except Exception:
                    break
                row = store.record_receipt(receipt)
                store.link_if_exists(row["id"], lead["id"], "promotes")
                if receipt.get("status") == VerdictStatus.CONFIRMED.value:
                    already_promoted_keys.add((http_spec_id, bridge_oracle.value, bw_sha))
                    info = {
                        "leadId": lead["id"],
                        "verdictId": row["id"],
                        "specId": http_spec_id,
                        "oracleId": bridge_oracle.value,
                        "route": f"{method} {route}",
                        "cpgCallChain": call_chain,
                        "proofTier": receipt.get("proofTier"),
                    }
                    try:
                        prim = record_primitive(
                            store,
                            row["id"],
                            produces=(ORACLE_PRODUCES[bridge_oracle.value],),
                            surface=f"{method} {route}",
                            notes=f"CPG-bridged from {lead['id']} via {' -> '.join(call_chain)}",
                        )
                        info["primitiveId"] = prim["id"]
                        primitives_recorded.append(prim["id"])
                    except ValueError:
                        pass
                    cpg_bridged.append(info)
                break

    # 2. Chain verification: embedded multi-service ChainDerivations (e.g. topology-* leads) + backward-chaining synthesis
    chains_attempted = 0
    confirmed_chains: list[dict[str, Any]] = []
    refuted_chains: list[dict[str, Any]] = []
    seen_chain_docs: set[str] = set()

    for lead in leads:
        if chains_attempted >= max_chains:
            break
        if states.get(lead["id"]) in INVALIDATING_STATES:
            continue
        payload = lead.get("payload") or {}
        chain_doc = payload.get("chainDerivation")
        if not isinstance(chain_doc, dict) or not chain_doc.get("steps") or not chain_doc.get("terminalOracle"):
            continue
        doc_key = json.dumps(chain_doc, sort_keys=True)
        if doc_key in seen_chain_docs:
            continue
        seen_chain_docs.add(doc_key)
        doc_to_verify = {**chain_doc, "repetitions": max(2, int(repetitions))}
        chains_attempted += 1
        try:
            receipt = kernel.verify_chain(doc_to_verify, require_sandbox=require_sandbox).to_dict()
        except Exception as exc:
            refuted_chains.append({"links": [lead["id"]], "reason": str(exc)[:240]})
            continue
        row = store.record_receipt(receipt)
        store.link_if_exists(row["id"], lead["id"], "promotes")
        if receipt.get("status") == VerdictStatus.CONFIRMED.value:
            chain_node = save_chain(
                store,
                terminal_oracle=doc_to_verify["terminalOracle"],
                steps=[
                    {
                        "stepId": str(s.get("stepId") or f"s{i}"),
                        "specId": str(s.get("specId") or ""),
                        "leadId": lead["id"],
                    }
                    for i, s in enumerate(doc_to_verify["steps"], 1)
                ],
                verdictId=row["id"],
                status="confirmed",
                autoSolved=True,
                topologyRule=str(payload.get("ruleId") or ""),
            )
            store.link_if_exists(chain_node["id"], row["id"], "verified_by")
            store.link_if_exists(chain_node["id"], lead["id"], "verifies")
            confirmed_chains.append(
                {
                    "chainId": chain_node["id"],
                    "verdictId": row["id"],
                    "terminalOracle": doc_to_verify["terminalOracle"],
                    "links": [lead["id"]],
                    "ruleId": str(payload.get("ruleId") or ""),
                    "proofTier": receipt.get("proofTier"),
                    "derivationSha256": receipt.get("derivationSha256"),
                }
            )
        else:
            refuted_chains.append(
                {
                    "links": [lead["id"]],
                    "status": receipt.get("status"),
                    "reason": str(receipt.get("reason") or "")[:240],
                }
            )

    links = _primitive_links(store, kernel, cpg_doc)
    remaining_chain_budget = max(0, max_chains - chains_attempted)
    candidate_paths = (
        _backward_chain_search(links, cpg_doc, max_depth=4, max_candidates=remaining_chain_budget)
        if remaining_chain_budget > 0
        else []
    )

    for path in candidate_paths:
        chain_doc = _build_chain_document(path, kernel, repetitions=repetitions)
        if chain_doc is None:
            continue
        chains_attempted += 1
        try:
            receipt = kernel.verify_chain(chain_doc, require_sandbox=require_sandbox).to_dict()
        except Exception as exc:
            refuted_chains.append({"links": [lk["id"] for lk in path], "reason": str(exc)[:240]})
            continue
        row = store.record_receipt(receipt)
        if receipt.get("status") == VerdictStatus.CONFIRMED.value:
            chain_node = save_chain(
                store,
                terminal_oracle=chain_doc["terminalOracle"],
                steps=[
                    {
                        "stepId": s["stepId"],
                        "specId": s["specId"],
                        "primitiveId": lk.get("primitiveId") or None,
                        "witnessSha256": lk.get("witnessSha256") or "",
                    }
                    for s, lk in zip(chain_doc["steps"], path)
                ],
                verdictId=row["id"],
                status="confirmed",
                autoSolved=True,
            )
            store.link_if_exists(chain_node["id"], row["id"], "verified_by")
            confirmed_chains.append(
                {
                    "chainId": chain_node["id"],
                    "verdictId": row["id"],
                    "terminalOracle": chain_doc["terminalOracle"],
                    "links": [lk["id"] for lk in path],
                    "proofTier": receipt.get("proofTier"),
                    "derivationSha256": receipt.get("derivationSha256"),
                }
            )
        else:
            refuted_chains.append(
                {
                    "links": [lk["id"] for lk in path],
                    "status": receipt.get("status"),
                    "reason": str(receipt.get("reason") or "")[:240],
                }
            )

    return {
        "stage": "dag-solver",
        "promotionsAttempted": promotions_attempted,
        "promotedVerdicts": promoted_verdicts,
        "cpgBridgedVerdicts": cpg_bridged,
        "primitivesRecorded": primitives_recorded,
        "chainsAttempted": chains_attempted,
        "confirmedChains": confirmed_chains,
        "refutedChains": refuted_chains,
    }
