"""Flow exploration: which rules of a multi-step HTTP flow does the server really enforce?

``explore_flow`` replays one normal use of a server with steps dropped, swapped, repeated, sent by
another user and sent together, and then lets a second visitor use the same running server:

  - a step that is refused after N uses is sent more than N times at once (a limit that a race beats)
  - two different steps are sent at once. Their joint result must be the result of one order or the
    other, whatever the server does: anything else means that they interfered
  - a read that is sent while another step runs must show the state before or after that step
  - the next visitor, a stranger and visitors at the same moment must not receive what belongs to another one,
    also when they ask for it with the ID that the other one was given

Every finding is a lead, never a verdict. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import secrets
import string
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.dto_schema import extract_dto_schemas, match_route_dto
from krineon.discovery.semantic import _record_lead
from krineon.kernel import ExecutionRequest, KernelError, ProofKernel, TargetKind
from krineon.kernel.captures import capture_from_replies, plan_captures, plan_tokens
from krineon.kernel.drivers.http_lab import HttpReply, build_request, exchange, quote_path, send_group, substitute
from krineon.kernel.drivers.server import running_server
from krineon.store import CampaignStore

_WORKERS = 4
_VARIABLE_RE = re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b|\b[0-9a-fA-F]{8,}\b|\d+")
_LIMIT_PROBE = 24  # requests in sequence before a step counts as unlimited
_EXTRA_RACERS = 8  # requests beyond the limit in a race
_PAIR_RACES = 5
_VISITORS = 4  # how many use the server at the same moment
_READERS = 6  # reads spread over the time that a write takes
_SECRET_LENGTH = 20  # a random value this long may be meant as the only key to an object
_MIN_MARKER = 6  # a shorter value turns up by chance
_AUTH_HEADER_RE = re.compile(r"(?i)(?:auth|token|session|csrf|xsrf|api[-_]?key|secret|bearer|cookie)")

Order = tuple[Any, ...]  # step numbers; a nested tuple is sent at the same moment


@dataclass(frozen=True)
class _Reply:
    """What two answers are compared by. Numbers are kept apart: an ID may differ, a balance may matter."""

    status: int
    digest: str
    values: dict[str, str]
    text: str = field(default="", repr=False)  # headers and body, to look for another visitor's data
    body: str = field(default="", repr=False)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def like(self, other: _Reply) -> bool:
        return (self.status, self.digest) == (other.status, other.digest)

    def changes(self, other: _Reply, volatile: set[str]) -> list[str]:
        common = sorted(k for k in self.values.keys() & other.values.keys() if k not in volatile)
        return [f"{key}: {self.values[key]} -> {other.values[key]}" for key in common if self.values[key] != other.values[key]]


def _leaves(value: Any, path: str = "") -> dict[str, str]:
    if isinstance(value, dict):
        return {k: v for key, item in value.items() for k, v in _leaves(item, f"{path}/{key}").items()}
    if isinstance(value, list):
        return {k: v for index, item in enumerate(value) for k, v in _leaves(item, f"{path}/{index}").items()}
    text = json.dumps(value) if not isinstance(value, str) else value
    return {path or "/": text[:80]} if _VARIABLE_RE.search(text) else {}


def _signature(reply: HttpReply) -> _Reply:
    text = _VARIABLE_RE.sub("0", reply.body)
    try:
        values = _leaves(json.loads(reply.body))
    except ValueError:
        values = {f"number {i + 1}": v for i, v in enumerate(_VARIABLE_RE.findall(reply.body)[:200])}
    seen = "\n".join([*(f"{name}: {value}" for name, value in reply.headers), reply.body])
    return _Reply(reply.status, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16], values, seen, reply.body)


def _flat(order: Order) -> list[int]:
    return [i for item in order for i in (item if isinstance(item, tuple) else (item,))]


def _differences(a: list[_Reply], b: list[_Reply], volatile: set[tuple[int, str]]) -> list[str]:
    """How two answers to the same requests differ, ignoring values that differ between equal runs."""
    out: list[str] = []
    for position, (one, two) in enumerate(zip(a, b)):
        if one.status != two.status:
            out.append(f"HTTP {one.status} -> {two.status}")
        out += one.changes(two, {key for at, key in volatile if at == position})
        if not out and not one.like(two):
            out.append("a different answer")
    return out


@dataclass
class _Visit:
    """The replies of one visitor, and the values that belong to them."""

    replies: list[_Reply]
    captured: set[str]
    phase: str
    tokens: dict[str, str] = field(default_factory=dict)  # everything it was given, as later steps use it
    took: list[float] = field(default_factory=list)  # seconds for each reply


class _Session:
    """One visitor: a name that nobody else has, and the cookies and captures of each of its users."""

    def __init__(self) -> None:
        self.phase = secrets.token_hex(6)
        self.shared: dict[str, str] = {"{phase}": self.phase}
        self.own: dict[str, dict[str, str]] = defaultdict(dict)
        self.cookies: dict[str, dict[str, str]] = defaultdict(dict)
        self.replies: list[_Reply] = []
        self.took: list[float] = []

    def request(self, step: dict[str, Any], actor: str) -> dict[str, Any]:
        return {"step": step, "tokens": {**self.shared, **self.own[actor]}, "cookies": dict(self.cookies[actor])}

    def receive(self, rules: Any, actor: str, reply: HttpReply, seconds: float) -> None:
        self.replies.append(_signature(reply))
        self.took.append(seconds)
        for name, value in reply.headers:
            if name.lower() == "set-cookie" and "=" in value:
                key, _, rest = value.partition("=")
                self.cookies[actor][key.strip()] = rest.split(";", 1)[0]
        captured = plan_tokens(capture_from_replies(rules, [reply]))
        self.shared.update(captured)
        self.own[actor].update(captured)

    def visit(self) -> _Visit:
        return _Visit(self.replies, {v for k, v in self.shared.items() if k != "{phase}"}, self.phase, dict(self.shared), self.took)


def _names_any(value: Any, tokens: Iterable[str]) -> bool:
    text = json.dumps(value)
    return any(token in text for token in tokens)


def _scramble(value: str) -> str:
    """Another value of the same form, which nobody was given."""
    pools = (string.digits, string.ascii_lowercase, string.ascii_uppercase)
    hexadecimal = re.fullmatch(r"[0-9a-f-]+", value) is not None and re.search("[a-f]", value) is not None
    out = "".join(secrets.choice("0123456789abcdef" if hexadecimal and c != "-" else next((p for p in pools if c in p), c)) for c in value)
    return out if out != value else out + "9"


_EXPRESS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|server|api|fastify)\.(get|post|put|patch|delete)\s*\(\s*["'](/[^"'\s]*)["']""",
    re.IGNORECASE,
)
_PY_ROUTE_RE = re.compile(
    r"""@\s*[A-Za-z_]\w*\.(get|post|put|patch|delete)\s*\(\s*["'](/[^"'\s]*)["']""",
    re.IGNORECASE,
)
_PY_FLASK_ROUTE_RE = re.compile(
    r"""@\s*[A-Za-z_]\w*\.route\s*\(\s*["'](/[^"'\s]*)["'][^)]*methods\s*=\s*\[([^\]]+)\]""",
    re.IGNORECASE,
)
_GO_ROUTE_RE = re.compile(
    r"""\.(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\s*\(\s*["'](?:(GET|POST|PUT|PATCH|DELETE)\s+)?(/[^"'\s]*)["']"""
)
_SPRING_ROUTE_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:value\s*=\s*)?["'](/[^"'\s]*)["']"""
)
_AUTH_PATH_RE = re.compile(r"(?i)/(?:signup|sign-up|register|login|log-in|auth(?:/(?:login|signup|register))?|sessions?)$")
_TRIGGER_PATH_RE = re.compile(r"(?i)/(?:jobs?|worker|cron|run|trigger|flush|sync|migrate|webhook|render|process)(?:/|$)")
_CONSUMER_PATH_RE = re.compile(r"(?i)/(?:admin|audit|export|report|feed|preview|public|search|activity)(?:/|$)")
_LEDGER_ACT_RE = re.compile(r"(?i)/(?:transfer|withdraw|debit|credit|redeem|spend|claim|allocate|reserve|consume|checkout|pay|purchase)(?:/|$)")
_LEDGER_READ_RE = re.compile(r"(?i)/(?:balance|balances|wallet|wallets|account|accounts|quota|credits?|inventory|ledger)(?:/|$)")
_REVOKE_RIVAL_RE = re.compile(r"(?i)\b(?:revoke|cancel|delete|remove|downgrade|suspend|ban|disable|expire|logout|invalidate)\b")
_STATE_DRIFT_KEYS = frozenset(
    {"role", "admin", "is_admin", "isAdmin", "permissions", "scope", "tier", "balance", "credits", "quota", "flags", "mask", "status", "active", "revoked"}
)
_PARAM_SEG_RE = re.compile(r"(?::([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\}|<(?:[A-Za-z_]+:)?([A-Za-z_]\w*)>)")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})


def _norm_route_path(raw: str) -> str:
    return _PARAM_SEG_RE.sub(lambda m: "{" + (m.group(1) or m.group(2) or m.group(3)) + "}", raw)


def _resolve_oa_schema(doc: dict[str, Any], schema: Any) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    if isinstance(schema.get("$ref"), str) and schema["$ref"].startswith("#/"):
        cur: Any = doc
        for part in schema["$ref"][2:].split("/"):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if isinstance(cur, dict):
            return cur
    return schema


def _sample_from_oa_schema(doc: dict[str, Any], schema: Any, depth: int = 0) -> Any:
    if depth > 2:
        return "{phase}"
    sch = _resolve_oa_schema(doc, schema)
    typ = str(sch.get("type") or "")
    if typ == "object" or isinstance(sch.get("properties"), dict):
        props = sch.get("properties") or {}
        out: dict[str, Any] = {}
        for k, v in list(props.items())[:8]:
            vsch = _resolve_oa_schema(doc, v)
            vtype = str(vsch.get("type") or "string")
            fmt = str(vsch.get("format") or "")
            if vtype in {"integer", "number"}:
                out[k] = 10
            elif vtype == "boolean":
                out[k] = True
            elif vtype == "array":
                out[k] = ["{phase}"]
            elif vtype == "object":
                out[k] = _sample_from_oa_schema(doc, vsch, depth + 1)
            elif "email" in k.lower() or fmt == "email":
                out[k] = "{phase}@krineon.test"
            elif "pass" in k.lower():
                out[k] = "pw-{phase}"
            else:
                out[k] = "{phase}"
        return out
    if typ in {"integer", "number"}:
        return 10
    if typ == "boolean":
        return True
    return "{phase}"


def _extract_openapi_routes(path: Path) -> tuple[list[tuple[str, str, dict[str, Any] | None]], bool]:
    """Extract ``((METHOD, /path, sample_json_body), uses_bearer)`` from OpenAPI/Swagger JSON or YAML."""
    text = path.read_text(encoding="utf-8", errors="replace")[:512 * 1024]
    routes: list[tuple[str, str, dict[str, Any] | None]] = []
    uses_bearer = bool(re.search(r"(?i)\bbearer\b|\bAuthorization\b", text))
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(text)
        except ValueError:
            return [], False
        paths = doc.get("paths") if isinstance(doc, dict) else None
        if isinstance(paths, dict):
            for rpath, ops in paths.items():
                if not isinstance(rpath, str) or not isinstance(ops, dict):
                    continue
                for method, op_obj in ops.items():
                    up = str(method).upper()
                    if up not in _HTTP_METHODS:
                        continue
                    sample: dict[str, Any] | None = None
                    if isinstance(op_obj, dict):
                        rb = op_obj.get("requestBody")
                        if isinstance(rb, dict):
                            content = rb.get("content") or {}
                            jmedia = content.get("application/json") if isinstance(content, dict) else None
                            if isinstance(jmedia, dict) and jmedia.get("schema"):
                                built = _sample_from_oa_schema(doc, jmedia["schema"])
                                if isinstance(built, dict) and built:
                                    sample = built
                    routes.append((up, _norm_route_path(rpath), sample))
        return routes, uses_bearer

    # Simple line-based OpenAPI YAML extractor (works offline without PyYAML)
    in_paths = False
    cur_path = ""
    path_indent: int | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and stripped.startswith("paths:"):
            in_paths = True
            cur_path = ""
            path_indent = None
            continue
        if in_paths and indent == 0 and ":" in stripped:
            in_paths = False
            continue
        if not in_paths:
            continue
        if stripped.startswith("/") and stripped.endswith(":"):
            if path_indent is None or indent <= path_indent:
                path_indent = indent
                cur_path = _norm_route_path(stripped[:-1].strip("\"'"))
        elif cur_path and path_indent is not None and indent > path_indent:
            m = re.match(r"^(get|post|put|patch|delete)\s*:", stripped, re.IGNORECASE)
            if m:
                routes.append((m.group(1).upper(), cur_path, None))
    return routes, uses_bearer


def synthesize_flows(
    source_root: Path,
    *,
    max_flows: int = 8,
    harvested_flows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Synthesize candidate multi-step HTTP flows automatically from harvested tests, OpenAPI specs, AST DTO schemas, or routes."""
    root = source_root.expanduser().resolve()
    dto_schemas = extract_dto_schemas(root)
    routes: list[tuple[str, str, str, dict[str, Any] | None]] = []  # (method, path, origin, sample_body)
    seen_routes: set[tuple[str, str]] = set()
    uses_bearer = False

    def _add_route(method: str, rpath: str, origin: str, sample: dict[str, Any] | None = None) -> None:
        key = (method.upper(), _norm_route_path(rpath))
        if key[0] in _HTTP_METHODS and key[1].startswith("/") and key not in seen_routes:
            seen_routes.add(key)
            routes.append((key[0], key[1], origin, sample))

    for file in sorted(root.rglob("*")):
        if not file.is_file() or file.is_symlink():
            continue
        rel = file.relative_to(root).as_posix()
        if is_cleanroom_excluded(rel, exclude_markdown=True):
            continue
        lname = file.name.lower()
        if lname in {"openapi.json", "swagger.json", "openapi.yaml", "openapi.yml", "swagger.yaml", "swagger.yml"}:
            oa_routes, oa_bearer = _extract_openapi_routes(file)
            uses_bearer |= oa_bearer
            for m, p, sample in oa_routes:
                _add_route(m, p, rel, sample)
            continue
        if file.suffix.lower() not in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".py", ".go", ".java", ".kt", ".rb", ".rs"}:
            continue
        try:
            text = file.read_text(encoding="utf-8", errors="replace")[:262144]
        except OSError:
            continue
        if re.search(r"(?i)Authorization|Bearer\s", text):
            uses_bearer = True
        for pat in (_EXPRESS_ROUTE_RE, _PY_ROUTE_RE, _SPRING_ROUTE_RE):
            for match in pat.finditer(text):
                dto_sample = match_route_dto(text, match.start(), dto_schemas) if match.group(1).upper() in {"POST", "PUT", "PATCH"} else None
                _add_route(match.group(1), match.group(2), rel, dto_sample)
        for match in _PY_FLASK_ROUTE_RE.finditer(text):
            dto_sample = match_route_dto(text, match.start(), dto_schemas)
            for meth in re.findall(r"GET|POST|PUT|PATCH|DELETE", match.group(2), re.IGNORECASE):
                _add_route(meth, match.group(1), rel, dto_sample if meth.upper() in {"POST", "PUT", "PATCH"} else None)
        for match in _GO_ROUTE_RE.finditer(text):
            meth = match.group(1) or ("POST" if "POST" in match.group(0) else "GET")
            dto_sample = match_route_dto(text, match.start(), dto_schemas) if meth.upper() in {"POST", "PUT", "PATCH"} else None
            _add_route(meth, match.group(2), rel, dto_sample)

    auth_entry = next(((m, p, sample) for m, p, _, sample in routes if m == "POST" and _AUTH_PATH_RE.search(p)), None)
    auth_route = (auth_entry[0], auth_entry[1]) if auth_entry else None
    auth_headers = {"Authorization": "Bearer {token}"} if (auth_route is not None or uses_bearer) else {}

    def _route_params(p: str) -> set[str]:
        return set(re.findall(r"\{([A-Za-z_]\w*)\}", p))

    # Group non-auth/non-trigger routes by collection prefix (e.g. /api/docs and /api/docs/{id})
    groups: dict[str, list[tuple[str, str, str, dict[str, Any] | None]]] = defaultdict(list)
    for m, p, origin, sample in routes:
        if auth_route and (m, p) == auth_route:
            continue
        if _TRIGGER_PATH_RE.search(p) or p in {"/", "/health", "/healthz", "/ready", "/metrics"}:
            continue
        base = re.sub(r"/\{[^}]+\}.*$", "", p) or p
        groups[base].append((m, p, origin, sample))

    flows: list[dict[str, Any]] = list(harvested_flows or [])[:max_flows]
    for base, items in sorted(groups.items()):
        if len(flows) >= max_flows:
            break
        steps: list[dict[str, Any]] = []
        if auth_entry is not None:
            auth_body = auth_entry[2] or {"user": "{phase}", "username": "{phase}", "email": "{phase}@krineon.test", "password": "pw-{phase}"}
            steps.append(
                {
                    "name": "authenticate",
                    "method": auth_entry[0],
                    "path": auth_entry[1],
                    "json": auth_body,
                    "capture": {"token": r'"(?:token|access_token|jwt)"\s*:\s*"([^"]+)"'},
                }
            )
        create = next(((m, p, sample) for m, p, _, sample in items if m == "POST" and "{" not in p), None)
        item_read = next(((m, p) for m, p, _, _ in items if m == "GET" and "{" in p), None)
        list_read = next(((m, p) for m, p, _, _ in items if m == "GET" and "{" not in p), None)
        item_write = next(((m, p, sample) for m, p, _, sample in items if m in {"PATCH", "PUT", "DELETE"} and "{" in p), None)

        param_name = "id"
        for cand_p in (item_read[1] if item_read else "", item_write[1] if item_write else ""):
            if cand_p and (pm := re.search(r"\{([A-Za-z_]\w*)\}", cand_p)):
                param_name = pm.group(1)
                break

        def _with_auth(step: dict[str, Any]) -> dict[str, Any]:
            if auth_headers:
                return {**step, "headers": dict(auth_headers)}
            return step

        if create is not None:
            create_body = create[2] or {"name": "{phase}", "title": "{phase}", "content": "{phase}"}
            steps.append(
                _with_auth(
                    {
                        "name": f"create {base.strip('/') or 'item'}",
                        "method": create[0],
                        "path": create[1],
                        "json": create_body,
                        "capture": {param_name: rf'"(?:{re.escape(param_name)}|id)"\s*:\s*"?([A-Za-z0-9_-]+)"?'},
                    }
                )
            )
        if item_read is not None and create is not None:
            steps.append(_with_auth({"name": f"read {base.strip('/') or 'item'}", "method": "GET", "path": item_read[1]}))
        elif list_read is not None:
            steps.append(_with_auth({"name": f"list {base.strip('/') or 'items'}", "method": "GET", "path": list_read[1]}))
        if item_write is not None and create is not None:
            wstep: dict[str, Any] = _with_auth(
                {"name": f"{item_write[0].lower()} {base.strip('/') or 'item'}", "method": item_write[0], "path": item_write[1]}
            )
            if item_write[0] in {"PATCH", "PUT"}:
                wstep["json"] = item_write[2] or {"name": "{phase}-updated"}
            steps.append(wstep)

        if len(steps) < 2:
            continue
        captured_params = {param_name} if create is not None else set()
        # Include both unparameterized AND captured-parameter triggers/consumers (e.g. /projects/{id}/export)
        triggers = [
            _with_auth({"name": f"trigger {p}", "method": m, "path": p})
            for m, p, _, _ in routes
            if m in {"POST", "PUT"} and _TRIGGER_PATH_RE.search(p) and _route_params(p) <= captured_params
        ][:3]
        consumers = [
            _with_auth({"name": f"consume {p}", "method": "GET", "path": p})
            for m, p, _, _ in routes
            if m == "GET" and _CONSUMER_PATH_RE.search(p) and _route_params(p) <= captured_params
        ][:3]
        # Auto-populate rivals (DELETE /{id}, /revoke, /cancel, /downgrade, /suspend, /logout) for lifecycle-bypass & race checks
        step_keys = {(str(s.get("method") or "").upper(), str(s.get("path") or "")) for s in steps}
        rivals: list[dict[str, Any]] = []
        seen_rivals: set[tuple[str, str]] = set()
        for m, p, _, sample in routes:
            if len(rivals) >= 6:
                break
            if (m, p) in seen_rivals or not (_route_params(p) <= captured_params):
                continue
            is_item_delete = m == "DELETE" and p.startswith(base)
            is_revoke_route = m in {"POST", "PUT", "PATCH", "DELETE"} and bool(_REVOKE_RIVAL_RE.search(p)) and (
                p.startswith(base) or "{" not in p
            )
            if (is_item_delete and (m, p) not in step_keys) or is_revoke_route:
                seen_rivals.add((m, p))
                rstep: dict[str, Any] = _with_auth({"name": f"rival {m.lower()} {p}", "method": m, "path": p})
                if m in {"POST", "PUT", "PATCH"}:
                    rstep["json"] = sample or {}
                rivals.append(rstep)
        flow_doc: dict[str, Any] = {
            "name": f"auto:{base}",
            "source": items[0][2],
            "steps": steps[:10],
        }
        if rivals:
            flow_doc["rivals"] = rivals
        if triggers:
            flow_doc["triggers"] = triggers
        if consumers:
            flow_doc["consumers"] = consumers
        # Auto-synthesize conservation / non-negative invariants when financial/ledger/quota routes exist
        ledger_reads = [
            _with_auth({"name": f"read {p}", "method": "GET", "path": p})
            for m, p, _, _ in routes
            if m == "GET" and _LEDGER_READ_RE.search(p) and _route_params(p) <= captured_params
        ][:2]
        ledger_acts = [
            _with_auth(
                {
                    "name": f"act {p}",
                    "method": m,
                    "path": p,
                    "json": sample or {"amount": 50, "quantity": 1, "from": "{phase}", "to": "peer"},
                }
            )
            for m, p, _, sample in routes
            if m in {"POST", "PUT", "PATCH"} and _LEDGER_ACT_RE.search(p) and _route_params(p) <= captured_params
        ][:2]
        if ledger_reads and ledger_acts:
            invariants: list[dict[str, Any]] = []
            for act in ledger_acts[:1]:
                is_transfer = "transfer" in act["path"].lower()
                invariants.append(
                    {
                        "name": f"auto-{'conservation' if is_transfer else 'non-negative'}:{act['path']}",
                        "mode": "conserved" if is_transfer else "non-negative",
                        "reads": ledger_reads,
                        "concurrent": [act, act, act, act],
                        "pattern": r'"(?:balance|credit|credits|amount|total|quantity|quota|remaining)"\s*:\s*(-?\d+(?:\.\d+)?)',
                    }
                )
            flow_doc["invariants"] = invariants
        flows.append(flow_doc)
    # Also synthesize a dedicated ledger/quota flow when no standard CRUD group covered the ledger routes
    ledger_read_all = [
        (m, p, origin, sample)
        for m, p, origin, sample in routes
        if m == "GET" and _LEDGER_READ_RE.search(p) and "{" not in p
    ]
    ledger_act_all = [
        (m, p, origin, sample)
        for m, p, origin, sample in routes
        if m in {"POST", "PUT", "PATCH"} and _LEDGER_ACT_RE.search(p) and "{" not in p
    ]
    if ledger_read_all and ledger_act_all and not any(f.get("invariants") for f in flows) and len(flows) < max_flows:
        lr = ledger_read_all[0]
        la = ledger_act_all[0]

        def _auth_wrap(st: dict[str, Any]) -> dict[str, Any]:
            return {**st, "headers": dict(auth_headers)} if auth_headers else st

        lsteps: list[dict[str, Any]] = []
        if auth_entry is not None:
            lsteps.append(
                {
                    "name": "authenticate",
                    "method": auth_entry[0],
                    "path": auth_entry[1],
                    "json": auth_entry[2] or {"user": "{phase}", "username": "{phase}", "password": "pw-{phase}"},
                    "capture": {"token": r'"(?:token|access_token|jwt)"\s*:\s*"([^"]+)"'},
                }
            )
        act_step = _auth_wrap(
            {"name": f"act {la[1]}", "method": la[0], "path": la[1], "json": la[3] or {"amount": 50, "quantity": 1}}
        )
        read_step = _auth_wrap({"name": f"read {lr[1]}", "method": "GET", "path": lr[1]})
        lsteps.extend([act_step, read_step])
        is_transfer = "transfer" in la[1].lower()
        flows.append(
            {
                "name": f"auto-ledger:{la[1]}",
                "source": la[2],
                "steps": lsteps,
                "invariants": [
                    {
                        "name": f"auto-{'conservation' if is_transfer else 'non-negative'}:{la[1]}",
                        "mode": "conserved" if is_transfer else "non-negative",
                        "reads": [read_step],
                        "concurrent": [act_step, act_step, act_step, act_step],
                        "pattern": r'"(?:balance|credit|credits|amount|total|quantity|quota|remaining)"\s*:\s*(-?\d+(?:\.\d+)?)',
                    }
                ],
            }
        )
    for f in flows:
        f.setdefault("origin", "auto-smoke")
    return flows


def explore_flow(
    store: CampaignStore, kernel: ProofKernel, spec_id: str, flow: dict[str, Any], *, max_variants: int = 96
) -> dict[str, Any]:
    """Learn which steps of an HTTP flow are enforced by replaying altered flows on fresh servers.

    ``flow`` is ``{"steps": [{"name", "method", "path", "json" | "body", "as", "capture": {"token": rule}}], "rivals": [...]}``
    with the capture rules of ``krineon/kernel/captures.py``, so a flow can become a witness unchanged.
    The last step is the goal. Captured values are available to later steps as ``{token}``. Steps with
    ``"as": "bob"`` have their own cookies and captures, and every step is then also sent by the other users.
    ``rivals`` are requests outside the normal use, such as a cancellation, that are sent together with its steps.
    ``{phase}`` is a fresh random name for every visitor. Use it in the first step of each user, so that
    several visitors can be told apart. With it and a later GET step that captures a number,
    a step that races comes with a ``limitCheck`` witness for ``web-limit-bypass``.
    """
    spec = kernel.registry.get(spec_id)
    if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind != "http-server":
        raise KernelError("flow exploration needs a git-build target with http-server ingress")
    listed, rivals = flow.get("steps"), flow.get("rivals") or []
    triggers = flow.get("triggers") or []
    consumers = flow.get("consumers") or []
    if not isinstance(listed, list) or not 2 <= len(listed) <= 10 or any(not isinstance(s, dict) for s in listed):
        raise KernelError("flow.steps must list 2 to 10 requests, ending with the goal")
    if not isinstance(rivals, list) or len(rivals) > 6 or any(not isinstance(s, dict) for s in rivals):
        raise KernelError("flow.rivals must list at most 6 requests")
    if not isinstance(triggers, list) or len(triggers) > 4 or any(not isinstance(s, dict) for s in triggers):
        raise KernelError("flow.triggers must list at most 4 requests")
    if not isinstance(consumers, list) or len(consumers) > 6 or any(not isinstance(s, dict) for s in consumers):
        raise KernelError("flow.consumers must list at most 6 requests")
    steps: list[dict[str, Any]] = [*listed, *rivals]
    if any("parallel" in s for s in steps):
        raise KernelError("flow steps are single requests: explore-flow overlaps them itself")
    names = [str(s.get("name") or (f"step{i}" if i < len(listed) else f"rival{i - len(listed)}")) for i, s in enumerate(steps)]
    actors = [str(s.get("as") or "") for s in steps]
    rules = [plan_captures(s) for s in steps]
    full = tuple(range(len(listed)))
    goal = len(listed) - 1
    health = str((spec.metadata.get("http") or {}).get("readyPath") or "/")
    is_write = [str(s.get("method") or "GET").upper() not in {"GET", "HEAD"} for s in steps]
    writes = {i for i in full if is_write[i]}
    replayed: list[Order] = []

    with tempfile.TemporaryDirectory(prefix="krineon-flow-") as tmp, ThreadPoolExecutor(_WORKERS) as pool:
        src, out = Path(tmp) / "src", Path(tmp) / "out"
        kernel._materialize_source(spec, src)
        binary = kernel._run_build(spec, src, out)

        lent: dict[int, bool] = {}  # step -> True to ask with the first visitor's IDs, False with made-up ones

        def _visits(
            orders: list[Order],
            swap: tuple[int, str] | None = None,
            together: str = "",
            spread: float = 0.0,
            pause_between: float = 0.0,
        ) -> list[_Visit]:
            """Let one visitor after another send ``orders`` to one server. ``swap`` sends a step as another user.

            With ``together`` they come at the same moment: "step" keeps them in step, "stagger" one step apart.
            ``spread`` sends the later requests of a group over that many seconds instead of at once.
            """
            replayed.extend(orders)
            nonce = hashlib.sha256(repr((orders, swap, together)).encode()).hexdigest()[:32]
            request = ExecutionRequest(spec, src, binary, b"{}", nonce)
            for _attempt in range(3):
                with running_server(request) as server:

                    def _send(step: dict[str, Any], tokens: dict[str, str], cookies: dict[str, str]) -> HttpReply:
                        extra = {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())} if cookies else {}
                        # Drop synthesized auth headers referencing an uncaptured {token} (cookie-only targets).
                        if isinstance(step.get("headers"), dict) and "{token}" not in tokens:
                            cleaned_hdrs = {
                                hk: hv for hk, hv in step["headers"].items() if "{token}" not in str(hv)
                            }
                            step = {**step, "headers": cleaned_hdrs}
                        method, _, raw = build_request(step, tokens, host="127.0.0.1", extra_headers=extra)
                        return exchange(server.connect, raw, method=method, timeout=5)

                    deadline = time.monotonic() + 30
                    started = False
                    while not (started := bool(_send({"path": health}, {}, {}).status)):
                        if not server.alive() or time.monotonic() > deadline:
                            break
                        time.sleep(0.05)
                    if not started:
                        err_log = server.log().decode("utf-8", "replace")[-300:]
                        if _attempt < 2 and "Address already in use" in err_log:
                            continue
                        raise KernelError(f"server did not start: {err_log}")

                    sessions = [_Session() for _ in orders]

                    def _round(sent: list[tuple[_Session, int]]) -> None:
                        ready, who = [], []
                        for session, i in sent:
                            actor = swap[1] if swap and swap[0] == i else actors[i]
                            one = session.request(steps[i], actor)
                            if i in lent:  # its IDs are the first visitor's, its login stays its own
                                given = {k: v if lent[i] else _scramble(v) for k, v in sessions[0].shared.items()}
                                asked = {k: v for k, v in one["step"].items() if k not in {"headers", "as", "capture"}}
                                step_out = {**substitute(asked, given), "path": substitute(str(asked.get("path") or "/"), given, encode=quote_path)}
                                if headers := steps[i].get("headers"):
                                    sub_hdrs = {}
                                    for hk, hv in headers.items():
                                        if hk.lower() in {"cookie", "authorization"} or _AUTH_HEADER_RE.search(hk):
                                            sub_hdrs[hk] = hv
                                        else:
                                            sub_hdrs[hk] = substitute(hv, given)
                                    step_out["headers"] = sub_hdrs
                                one = {**one, "step": step_out}
                            ready.append({**one, "wait": spread * len(ready) / max(1, len(sent) - 1) if ready else 0.0})
                            who.append(actor)

                        def _timed(one: dict[str, Any]) -> tuple[HttpReply, float]:
                            time.sleep(one["wait"])
                            begun = time.monotonic()
                            return _send(one["step"], one["tokens"], one["cookies"]), time.monotonic() - begun

                        for (session, i), actor, (reply, seconds) in zip(sent, who, send_group(ready, _timed)):
                            session.receive(rules[i], actor, reply, seconds)

                    if not together:
                        for v_pos, (session, order) in enumerate(zip(sessions, orders)):
                            if pause_between > 0 and v_pos == 1:
                                time.sleep(pause_between)
                            for item in order:
                                _round([(session, i) for i in (item if isinstance(item, tuple) else (item,))])
                    else:
                        late = 1 if together == "stagger" else 0
                        for tick in range(max(len(order) + late * n for n, order in enumerate(orders))):
                            now = [(s, order[tick - late * n]) for n, (s, order) in enumerate(zip(sessions, orders)) if 0 <= tick - late * n < len(order)]
                            _round(now)
                    return [session.visit() for session in sessions]
            raise KernelError("server did not start after retries")

        def _play(order: Order, swap: tuple[int, str] | None = None) -> list[_Reply]:
            return _visits([order], swap)[0].replies

        happy, again = pool.map(_play, (full, full))
        if not all(a.like(b) for a, b in zip(happy, again)):
            raise KernelError("the unmodified flow gives different answers on two fresh servers")
        if not happy[goal].ok:
            raise KernelError(f"the unmodified flow does not reach its goal (HTTP {happy[goal].status})")
        volatile = [{k for k, v in a.values.items() if b.values.get(k) != v} for a, b in zip(happy, again)]

        before = full[:-1]
        subsets = [c + (goal,) for size in range(len(before) - 1, -1, -1) for c in itertools.combinations(before, size)]
        swaps = [full[:i] + (full[i + 1], full[i]) + full[i + 2 :] for i in range(goal - 1)]
        repeats = [full[: i + 1] + (i,) + full[i + 1 :] for i in range(len(full))]
        users = [actors[i] for i in full]
        first = {actor: users.index(actor) for actor in dict.fromkeys(users)}
        # Another user may only stand in once they have logged in, and nobody's own login is tried as someone else.
        others = [(i, other) for i in full for other in first if other != actors[i] and first[other] < i and i != first[actors[i]]]
        # The larger half of the budget stays with the flow itself, however many users there are.
        others, skipped_others = others[: max_variants // 3], max(0, len(others) - max_variants // 3)
        plans = [*repeats, *swaps, *subsets]
        skipped = max(0, len(plans) - max_variants) + skipped_others
        plans = plans[:max_variants]
        results = dict(zip(plans, pool.map(_play, plans)))
        as_other = dict(zip(others, pool.map(lambda item: _play(full, item), others)))

        def _repeats(i: int) -> bool:
            order = repeats[i]
            return order not in results or results[order][i + 1].like(results[order][i])

        # A step that is refused after N uses in sequence may be accepted more often at the same moment.
        limits: dict[int, int] = {}
        accepted: dict[int, int] = {}
        usable = [i for i in sorted(writes) if happy[i].ok]
        for i, replies in zip(usable, pool.map(lambda i: _play((*full[:i], *[i] * (_LIMIT_PROBE + 1))), usable)):
            uses = next((n for n, reply in enumerate(replies[i:]) if not reply.like(happy[i])), _LIMIT_PROBE + 1)
            if 0 < uses <= _LIMIT_PROBE:
                limits[i] = uses
        for i, limit in limits.items():  # one at a time: a race needs an otherwise quiet machine
            for _ in range(3):
                group = _play((*full[:i], (i,) * min(32, limit + _EXTRA_RACERS)))[i:]
                accepted[i] = max(accepted.get(i, 0), sum(reply.like(happy[i]) for reply in group))
                if accepted[i] > limit:
                    break

        # Steps that overlap must leave the state that some order of them leaves.
        def _interference(prefix: Order, group: tuple[int, ...], rest: Order) -> tuple[Order, list[str]] | None:
            """The overlapped plan and what is wrong with its result, or None when an order explains it."""
            orders = [(*prefix, *order, *rest) for order in dict.fromkeys(itertools.permutations(group) if len(group) == 2 else [group])]
            overlap = (*prefix, group, *rest)
            start, end = len(_flat(prefix)), len(_flat(prefix)) + len(group)

            def _serial() -> list[tuple[dict[int, bool], list[_Reply]]]:
                played = list(pool.map(_play, orders))
                return [({i: r.ok for i, r in zip(_flat(order)[start:end], p[start:end])}, p[end:]) for order, p in zip(orders, played)]

            runs = [_serial(), _serial()]
            for _ in range(_PAIR_RACES):
                replies = _play(overlap)
                raced, after = replies[start:end], replies[end:]
                took = {i: r.ok for i, r in zip(group, raced)}
                if any(not r.status for r in replies):
                    continue  # a lost connection says nothing
                if any(not took[i] and all(oks[i] for oks, _ in runs[0]) for i in group):
                    continue  # the server noticed the overlap and refused: that is what it should do
                if any(oks == took and not _differences(state, after, set()) for run in runs for oks, state in run):
                    continue
                runs.append(_serial())  # much later than the first: clocks and counters have moved on
                unstable = {
                    (at, key)
                    for column in zip(*runs)
                    for (_, one), (_, two) in itertools.combinations(column, 2)
                    for at, (a, b) in enumerate(zip(one, two))
                    for key in a.values.keys() | b.values.keys()
                    if a.values.get(key) != b.values.get(key)
                }
                steady = all(a.like(b) for column in zip(*runs) for (_, one), (_, two) in itertools.combinations(column, 2) for a, b in zip(one, two))
                wrong = [("accepted together", state) if oks != took else ("", state) for oks, state in runs[0]]
                found = [_differences(state, after, unstable) or ([note] if note else []) for note, state in wrong]
                if steady and all(found):
                    return overlap, min(found, key=len)
            return None

        reads = [i for i in full if not is_write[i]]
        interfering: list[tuple[tuple[int, ...], Order, list[str]]] = []
        halfway: list[tuple[int, int, Order, list[str]]] = []

        def _dirty_read(w: int, r: int) -> tuple[Order, list[str]] | None:
            """Read ``r`` over and over while ``w`` runs. Each answer must be the one before it or the one after it."""
            prefix = (*full[:w], *full[w + 1 : r])
            orders = ((*prefix, w, r), (*prefix, r, w))

            def _serial() -> list[_Reply]:
                after, first = pool.map(lambda order: _visits([order])[0], orders)
                took.append(after.took[len(prefix)])
                return [after.replies[-1], first.replies[-2]]

            took: list[float] = []
            runs = [_serial(), _serial()]
            overlap = (*prefix, (w, *[r] * _READERS))
            for _ in range(_PAIR_RACES):
                replies = _visits([overlap], spread=max(took))[0].replies[len(prefix) + 1 :]

                def _odd(unstable: set[tuple[int, str]]) -> list[str]:
                    for reply in replies:
                        if reply.status in {0, 429, 503}:
                            continue  # refused or lost, not a view of the state
                        found = [_differences([state], [reply], unstable) for run in runs for state in run]
                        if all(found):
                            return min(found, key=len)
                    return []

                if not _odd(set()):
                    continue
                runs.append(_serial())
                pairs_ = [(a, b) for column in zip(*runs) for a, b in itertools.combinations(column, 2)]
                unstable = {(0, k) for a, b in pairs_ for k in a.values.keys() | b.values.keys() if a.values.get(k) != b.values.get(k)}
                if all(a.like(b) for a, b in pairs_) and (wrong := _odd(unstable)):
                    return overlap, wrong
            return None

        extra = range(len(listed), len(steps))
        active = [i for i in full if (i in writes or i == goal) and not steps[i].get("optional")]
        pairs = [(i, rival, full[:i]) for rival in extra for i in active]
        pairs += [(i, j, (*full[:i], *full[i + 1 : j])) for i, j in itertools.combinations([i for i in active if i in writes], 2)]
        # Many copies of one step, where no limit stops them: a counter that loses updates shows it.
        copies = [i for i in active if i in writes and i not in limits and happy[i].ok]
        checks: list[tuple[str, tuple[int, ...], Order, int]] = []
        kinds = [
            [("order", (i, j), prefix, max(k for k in (i, j) if k <= goal)) for i, j, prefix in pairs],
            [("order", (i,) * _EXTRA_RACERS, full[:i], i) for i in copies],
            [
                ("read", (w, r), (), r)
                for w in active if w in writes and happy[w].ok
                for r in reads if r > w and not _names_any(steps[r], [f"{{{rule.name}" for rule in rules[w]])
            ],
        ]  # fmt: skip
        for row in itertools.zip_longest(*kinds):  # every kind gets its share when there are too many
            checks += [check for check in row if check is not None]
        wanted = max(1, max_variants // 4)
        skipped += max(0, len(checks) - wanted)
        for sort, group, prefix, last in checks[:wanted]:
            if sort == "read":
                if hit := _dirty_read(*group):
                    halfway.append((*group, *hit))
                continue
            rest = full[last + 1 :] or tuple(k for k in reads if k not in group)
            if rest and (hit := _interference(prefix, group, rest)):
                interfering.append((group, *hit))

        # Nobody may receive what belongs to another visitor of the same running server.
        sends_phase = [i for i in full if "{phase}" in json.dumps({k: v for k, v in steps[i].items() if k != "capture"})]
        separate = bool(sends_phase) and set(first.values()) <= set(sends_phase)
        leaks: list[tuple[int, str, str]] = []
        borrowed: list[tuple[int, str, bool]] = []  # read, who asked, and whether its ID is long and random
        given = [f"{{{rule.name}" for group in rules for rule in group]

        def _extra_step(i: int, *, stranger: bool, ids: bool | None = None) -> int:
            """The same read once more: without a login, or with IDs that belong to somebody else."""
            step = {k: v for k, v in steps[i].items() if k not in {"as", "capture"}}
            if stranger:  # a header may carry the login in any name, when its value was captured
                kept = {k: v for k, v in (step.get("headers") or {}).items() if k.lower() not in {"cookie", "authorization"}}
                step["headers"] = {k: v for k, v in kept.items() if not _names_any(v, given)}
            steps.append(step)
            actors.append("\0stranger" if stranger else actors[i])
            rules.append(())
            if ids is not None:
                lent[len(steps) - 1] = ids
            return len(steps) - 1

        def _asks(i: int) -> dict[str, Any]:
            base = {k: v for k, v in steps[i].items() if k not in {"headers", "as", "capture", "name"}}
            non_auth = {
                k: v
                for k, v in (steps[i].get("headers") or {}).items()
                if k.lower() not in {"cookie", "authorization"} and not _AUTH_HEADER_RE.search(k)
            }
            if non_auth:
                base["headers"] = non_auth
            return base

        open_reads = [i for i in reads if not _names_any(_asks(i), given)]
        login_steps = set(first.values())
        with_ids = [i for i in reads if _names_any(_asks(i), [*given, "{phase}"])]
        write_with_ids = [
            i for i in sorted(writes)
            if i not in login_steps
            and not steps[i].get("optional")
            and happy[i].ok
            and (_names_any(_asks(i), given) or "{phase}" in str(steps[i].get("path") or ""))
        ]
        openly = [_extra_step(i, stranger=True) for i in open_reads]
        tests: list[tuple[str, Order, list[int], list[int]]] = []  # who, what they send, open reads, and where borrowed ones start
        for who, stranger in (("a visitor without a login", True), ("the next visitor", False)):
            if not (separate or (stranger and (sends_phase or with_ids))):
                continue  # nothing would tell one visitor's data from another's
            asked = [_extra_step(i, stranger=stranger, ids=ids) for i in with_ids for ids in (True, False)]
            lead_in = openly if stranger else full
            if lead_in or asked:
                tests.append((who, (*lead_in, *asked), open_reads if stranger else list(full), with_ids))
        visits = pool.map(lambda test: _visits([full, test[1], full]), tests)
        for (who, _, numbers, asked_for), (one, two, three) in zip(tests, visits):
            personal = {v for v in one.captured - three.captured if v}
            marks = {v for v in personal if len(v) >= _MIN_MARKER} | ({one.phase} if sends_phase else set())
            for i, reply in zip(numbers, two.replies):
                if mark := next((m for m in sorted(marks) if m in reply.text), None):
                    leaks.append((i, who, mark))
            tail = two.replies[len(two.replies) - 2 * len(asked_for) :]
            for n, i in enumerate(asked_for):
                real, made_up = tail[2 * n], tail[2 * n + 1]
                used = {one.tokens[token] for token in one.tokens if token in json.dumps(_asks(i))}
                leaked_mark = any(m in real.text for m in marks)
                if not used & (personal | {one.phase}) or not (real.ok and (real.like(one.replies[i]) or leaked_mark)):
                    continue  # refused, or an object that everybody has
                echoed = {key for key, value in real.values.items() if any(v in value for v in used)}
                if made_up.like(real) and not made_up.changes(real, echoed):
                    continue  # the same answer for any ID, so it says nothing about this one
                borrowed.append((i, who, any(len(v) >= _SECRET_LENGTH for v in used & personal)))

        # Cross-visitor WRITE IDOR: try visitor 1's captured IDs on write steps (POST/PUT/PATCH/DELETE)
        borrowed_writes: list[tuple[int, str, bool]] = []
        write_tests: list[tuple[str, bool, int, Order]] = []
        for who, stranger in (("a visitor without a login", True), ("the next visitor", False)):
            if not write_with_ids or not (separate or stranger):
                continue
            for wi in write_with_ids[:6]:
                real_step = _extra_step(wi, stranger=stranger, ids=True)
                fake_step = _extra_step(wi, stranger=stranger, ids=False)
                prefix_w = () if stranger else full
                write_tests.append((who, stranger, wi, (*prefix_w, real_step, fake_step)))
        if write_tests:
            w_visits = pool.map(lambda wt: _visits([full, wt[3], full]), write_tests)
            for (who, _stranger, wi, _order), (one, two, three) in zip(write_tests, w_visits):
                personal = {v for v in one.captured - three.captured if v}
                real, made_up = two.replies[-2], two.replies[-1]
                used = {one.tokens[token] for token in one.tokens if token in json.dumps(_asks(wi))}
                if not used & (personal | {one.phase}) or not (real.ok and real.like(one.replies[wi])):
                    continue
                echoed = {key for key, value in real.values.items() if any(v in value for v in used)}
                if made_up.like(real) and not made_up.changes(real, echoed):
                    continue
                borrowed_writes.append((wi, who, any(len(v) >= _SECRET_LENGTH for v in used & personal)))

        concurrent_corrupt: list[tuple[int, list[str]]] = []
        if separate:
            seen_before = {i for i, _, _ in leaks}
            seen_corrupt: set[int] = set()
            # Measure which fields naturally vary across sequential visitors on one warm server (e.g., auto-increment IDs).
            seq_a, seq_b = _visits([full, full])
            warm_volatile = [
                volatile[k] | {key for key in seq_a.replies[k].values.keys() | seq_b.replies[k].values.keys() if seq_a.replies[k].values.get(key) != seq_b.replies[k].values.get(key)}
                for k in range(len(full))
            ]
            crowded = [*full, *[i for i in full if i in reads] * 3]
            for together in ("step", "stagger", "step"):
                crowd = _visits([tuple(crowded)] * _VISITORS, together=together)
                for n, visitor in enumerate(crowd):
                    others_ = [v for m, v in enumerate(crowd) if m != n]
                    marks = {v.phase for v in others_} | {c for v in others_ for c in v.captured - visitor.captured if len(c) >= _MIN_MARKER}
                    for pos, (i, reply) in enumerate(zip(crowded, visitor.replies)):
                        if i not in seen_before and (mark := next((m for m in sorted(marks) if m in reply.text), None)):
                            seen_before.add(i)
                            leaks.append((i, "a visitor at the same moment", mark))
                        elif pos < len(full) and i not in seen_before and i not in seen_corrupt and reply.status not in {0, 429, 503}:
                            allowed = (happy[i], seq_a.replies[i], seq_b.replies[i])
                            if not any(reply.like(ref) and not ref.changes(reply, warm_volatile[i]) for ref in allowed):
                                diffs = happy[i].changes(reply, warm_volatile[i])
                                detail = [f"HTTP {happy[i].status} -> {reply.status}"] if reply.status != happy[i].status else diffs or ["a different answer"]
                                seen_corrupt.add(i)
                                concurrent_corrupt.append((i, detail))
        # Second-order stored-payload probing with bounded async retry/backoff:
        # Visitor 1 plants {phase} via Surface A, optional background triggers run, and
        # another visitor/stranger polls Surface B consumers (supporting async worker settle delays).
        second_order_leaks: list[tuple[dict[str, Any], str, str]] = []  # (consumer_step, who, mark)
        if consumers and sends_phase:
            trig_indices: list[int] = []
            for tstep in triggers:
                steps.append({k: v for k, v in tstep.items() if k not in {"as", "capture"}})
                actors.append(str(tstep.get("as") or ""))
                rules.append(plan_captures(tstep))
                trig_indices.append(len(steps) - 1)
            cons_specs: list[tuple[dict[str, Any], int, int]] = []
            for cstep in consumers:
                clean_c = {k: v for k, v in cstep.items() if k not in {"as", "capture"}}
                # Stranger copy (strip auth headers)
                stranger_c = dict(clean_c)
                if isinstance(stranger_c.get("headers"), dict):
                    stranger_c["headers"] = {
                        k: v for k, v in stranger_c["headers"].items() if k.lower() not in {"cookie", "authorization"} and not _AUTH_HEADER_RE.search(k)
                    }
                steps.append(stranger_c)
                actors.append("\0stranger")
                rules.append(())
                s_idx = len(steps) - 1
                # Authenticated second-visitor copy
                steps.append(dict(clean_c))
                actors.append(str(cstep.get("as") or actors[0]))
                rules.append(())
                v_idx = len(steps) - 1
                cons_specs.append((cstep, s_idx, v_idx))
                # If consumer references a captured ID (e.g. /projects/{id}/export), lend Visitor 1's IDs!
                if _names_any(clean_c, given):
                    lent[s_idx] = True
                    lent[v_idx] = True
            plant_order = (*full, *trig_indices)
            stranger_order = tuple(s_idx for _, s_idx, _ in cons_specs)
            v2_login = tuple(sorted(login_steps)) if separate else ()
            v2_order = (*v2_login, *(v_idx for _, _, v_idx in cons_specs))
            so_orders: list[tuple[str, Order, int]] = [("a visitor without a login", stranger_order, 0)]
            if separate:
                so_orders.append(("the next visitor", v2_order, len(v2_login)))
            settle_sec = max(0.0, min(1.0, float(flow.get("consumerWaitMs") or 0) / 1000.0))
            for who, cons_order, offset in so_orders:
                # Poll once immediately, then with short backoff if an async background worker settles slowly.
                found_for_who = False
                for wait_s in ((settle_sec,) if settle_sec > 0 else (0.0, 0.12, 0.28)):
                    one, two, three = _visits([plant_order, cons_order, full], pause_between=wait_s)
                    personal = {v for v in one.captured - three.captured if v and len(v) >= _MIN_MARKER}
                    marks = personal | {one.phase}
                    for (cstep, _, _), reply in zip(cons_specs, two.replies[offset:]):
                        if mark := next((m for m in sorted(marks) if m in reply.text), None):
                            second_order_leaks.append((cstep, who, mark))
                            found_for_who = True
                    if found_for_who:
                        break

        # Cross-step conservation & non-negative state invariant checks (e.g., sum of balances across concurrent transfers)
        invariant_violations: list[tuple[str, str, list[str], dict[str, Any] | None]] = []
        invariants_cfg = flow.get("invariants") or []
        if isinstance(invariants_cfg, list):
            for inv in invariants_cfg[:4]:
                if not isinstance(inv, dict):
                    continue
                inv_name = str(inv.get("name") or "conservation")
                inv_mode = str(inv.get("mode") or "conserved")
                read_steps = inv.get("reads") or []
                action_steps = inv.get("concurrent") or []
                field_pat = str(inv.get("pattern") or r'"(?:balance|credit|amount|total|quantity)"\s*:\s*(-?\d+(?:\.\d+)?)')
                if not isinstance(read_steps, list) or not read_steps or not isinstance(action_steps, list) or len(action_steps) < 2:
                    continue
                # Materialize invariant read & action steps into `steps`
                inv_read_idx: list[int] = []
                for rs in read_steps[:4]:
                    steps.append({k: v for k, v in rs.items() if k not in {"capture"}})
                    actors.append(str(rs.get("as") or ""))
                    rules.append(())
                    inv_read_idx.append(len(steps) - 1)
                inv_act_idx: list[int] = []
                for ac in action_steps[:8]:
                    steps.append({k: v for k, v in ac.items() if k not in {"capture"}})
                    actors.append(str(ac.get("as") or ""))
                    rules.append(())
                    inv_act_idx.append(len(steps) - 1)

                def _extract_nums(visit_replies: list[_Reply]) -> list[float]:
                    vals: list[float] = []
                    for rep in visit_replies:
                        for num_s in re.findall(field_pat, rep.text):
                            try:
                                vals.append(float(num_s))
                            except ValueError:
                                pass
                    return vals

                serial_order: Order = (*full, *inv_act_idx, *inv_read_idx)
                conc_order: Order = (*full, tuple(inv_act_idx), *inv_read_idx)
                ref_visit = _visits([serial_order])[0]
                ref_nums = _extract_nums(ref_visit.replies[-len(inv_read_idx) :])
                if not ref_nums:
                    continue
                ref_sum = round(sum(ref_nums), 6)
                for _ in range(4):
                    c_visit = _visits([conc_order])[0]
                    c_nums = _extract_nums(c_visit.replies[-len(inv_read_idx) :])
                    if not c_nums:
                        continue
                    c_sum = round(sum(c_nums), 6)
                    broken_conserved = inv_mode == "conserved" and abs(c_sum - ref_sum) > 1e-6
                    broken_nonneg = inv_mode == "non-negative" and any(v < 0 for v in c_nums)
                    if broken_conserved or broken_nonneg:
                        detail = (
                            f"sum drifted from serial {ref_sum} to concurrent {c_sum} ({ref_nums} -> {c_nums})"
                            if broken_conserved
                            else f"negative state observed under concurrency: {c_nums}"
                        )
                        iw = (
                            {
                                "interferenceCheck": {
                                    "setupSteps": [{k: v for k, v in steps[idx].items() if k not in {"name", "optional"}} for idx in full],
                                    "concurrentSteps": [{k: v for k, v in ac.items() if k not in {"name", "optional"}} for ac in action_steps[:8]],
                                    "observeSteps": [{k: v for k, v in rs.items() if k not in {"name", "optional"}} for rs in read_steps[:4]],
                                }
                            }
                            if sends_phase
                            else None
                        )
                        invariant_violations.append((inv_name, detail, [f"serial={ref_sum}", f"concurrent={c_sum}"], iw))
                        break

        # State-hash-guided multi-step lifecycle & metamorphic state-drift exploration beyond 1-edit paths
        lifecycle_bypasses: list[tuple[str, tuple[int, ...], list[str]]] = []
        state_drifts: list[tuple[str, tuple[int, ...], list[str]]] = []

        def _state_hash(reply: _Reply, vol: set[str]) -> str:
            cleaned = {k: v for k, v in reply.values.items() if k not in vol}
            return hashlib.sha256(f"{reply.status}:{sorted(cleaned.items())}".encode("utf-8", "replace")).hexdigest()[:16]

        def _json_scalars(reply: _Reply) -> dict[str, Any]:
            # Extract typed JSON leaves from the reply body (preserving strings, bools, ints, floats).
            body_line = reply.text.splitlines()[-1] if reply.text else ""
            try:
                parsed = json.loads(body_line)
            except ValueError:
                return {}
            out: dict[str, Any] = {}

            def _walk(val: Any, prefix: str) -> None:
                if isinstance(val, dict):
                    for kk, vv in val.items():
                        _walk(vv, f"{prefix}/{kk}")
                elif isinstance(val, list):
                    for idx, vv in enumerate(val[:16]):
                        _walk(vv, f"{prefix}/{idx}")
                else:
                    out[prefix or "/"] = val

            _walk(parsed, "")
            return out

        def _drift_signals(base_reply: _Reply, cand_reply: _Reply, vol: set[str]) -> list[str]:
            drifts: list[str] = []
            base_map = _json_scalars(base_reply)
            cand_map = _json_scalars(cand_reply)
            for k, v in cand_map.items():
                if k in vol:
                    continue
                leaf = k.rsplit("/", 1)[-1].rsplit(".", 1)[-1]
                if leaf not in _STATE_DRIFT_KEYS:
                    continue
                bv = base_map.get(k)
                # Detect privilege/role escalation, negative quota/balance, or unexpected bitmask expansion
                if leaf in {"admin", "is_admin", "isAdmin"} and bv is False and v is True:
                    drifts.append(f"{k}: False -> True")
                elif leaf in {"role", "tier"} and isinstance(v, str) and isinstance(bv, str) and v != bv and any(w in v.lower() for w in ("admin", "owner", "super", "pro", "enterprise")):
                    drifts.append(f"{k}: {bv!r} -> {v!r}")
                elif leaf in {"balance", "credits", "quota"} and isinstance(v, (int, float)) and not isinstance(v, bool) and v < 0:
                    drifts.append(f"{k}: negative value {v}")
                elif leaf in {"mask", "flags", "permissions"} and isinstance(v, int) and isinstance(bv, int) and not isinstance(v, bool) and (v & ~bv) != 0:
                    drifts.append(f"{k}: bitmask expanded {bv} -> {v}")
            return drifts

        seen_state_hashes: set[str] = {_state_hash(happy[goal], volatile[goal])}
        rival_indices = list(range(len(listed), len(listed) + len(rivals)))
        lifecycle_candidates: list[tuple[str, tuple[int, ...], bool]] = []
        # 1. Complete flow -> revoke/cancel/downgrade rival -> retry goal (non-monotonic lifecycle check)
        for r_idx in rival_indices:
            is_revoke = bool(_REVOKE_RIVAL_RE.search(f"{names[r_idx]} {steps[r_idx].get('path', '')} {steps[r_idx].get('method', '')}"))
            lifecycle_candidates.append((f"post-rival:{names[r_idx]}", (*full, r_idx, goal), is_revoke))
            # Also try create -> rival -> repeat write -> goal (state-loop restore/re-activation)
            if writes:
                w0 = sorted(writes)[0]
                if w0 < goal:
                    lifecycle_candidates.append((f"loop:{names[w0]}->{names[r_idx]}->{names[w0]}", (*full[: w0 + 1], r_idx, w0, goal), False))
        # 2. Multi-step repeat-write loop (create -> write -> write -> goal) for quota/bitmask/balance drift
        for w_idx in sorted(writes)[:3]:
            if w_idx < goal:
                lifecycle_candidates.append((f"double-write-loop:{names[w_idx]}", (*full[: w_idx + 1], w_idx, w_idx, goal), False))
        # 3. Expand state-hash frontier: if a 2-step sequence reaches a novel state hash, explore one further transition
        frontier_seqs: list[tuple[str, tuple[int, ...], bool]] = list(lifecycle_candidates)
        checked_lc: set[tuple[int, ...]] = set()
        for label, seq, is_revoke in frontier_seqs:
            if len(replayed) >= max_variants or seq in checked_lc:
                break
            checked_lc.add(seq)
            visit = _visits([seq])[0]
            end_reply = visit.replies[-1]
            sh = _state_hash(end_reply, volatile[goal])
            is_new_state = sh not in seen_state_hashes
            seen_state_hashes.add(sh)
            if is_revoke and len(visit.replies) >= 2 and visit.replies[-2].ok and end_reply.like(happy[goal]):
                lifecycle_bypasses.append((label, seq, [f"goal {names[goal]} still succeeded after {names[seq[-2]]}"]))
            drifts = _drift_signals(happy[goal], end_reply, volatile[goal])
            if drifts:
                state_drifts.append((label, seq, drifts))
            elif is_new_state and rival_indices and len(seq) <= len(full) + 2 and len(frontier_seqs) < 24:
                for w_idx in sorted(writes)[:1]:
                    ext = (*seq, w_idx, goal)
                    if ext not in checked_lc:
                        frontier_seqs.append((f"{label}+{names[w_idx]}", ext, False))

        parts = ["a stranger"] if any(who.startswith("a visitor") for who, *_ in tests) else []
        parts += ["a second visitor", f"{_VISITORS} visitors at once"] if separate else []
        leak_check = ", ".join(parts) or "not possible: no step sends {phase}, so nothing marks a visitor's data"
        if parts and not separate:
            leak_check += ". Use {phase} in the first step of each user to compare several visitors"

    findings: list[dict[str, Any]] = []

    def _limit_witness(i: int) -> dict[str, Any] | None:
        states = [k for k in full[i + 1 :] if len(rules[k]) == 1 and not is_write[k] and "json" not in steps[k] and "body" not in steps[k]]
        used = [*full[:i], i]
        if not states or "{phase}" not in json.dumps([steps[k] for k in used]):
            return None
        owners: dict[str, set[str]] = defaultdict(set)
        for k in used:
            for rule in rules[k]:
                owners[rule.name].add(actors[k])
        if any(len(who) > 1 for who in owners.values()):
            return None  # two users capture a value under one name, and a witness has one value per name
        sent = [{k: v for k, v in steps[n].items() if k not in {"name", "optional"}} for n in (*used, states[0])]
        requests = max(4, min(32, limits[i] + _EXTRA_RACERS))
        return {"limitCheck": {"setupSteps": sent[:i], "step": sent[i], "stateStep": sent[i + 1], "requests": requests}}

    def _clean_step(idx: int) -> dict[str, Any]:
        return {k: v for k, v in steps[idx].items() if k not in {"name", "optional"}}

    def _leak_witness(i: int, who: str, *, write_mode: bool = False) -> dict[str, Any] | None:
        if not sends_phase:
            return None
        # In write mode stop victimSteps before the destructive write step i so victim's canary stays intact for verifyStep.
        victim_indices = [k for k in full if (k < i if write_mode and i in full else True)]
        if not victim_indices:
            victim_indices = list(full)
        victim_steps = [substitute(_clean_step(k), {"{phase}": "{verifierCanary}"}) for k in victim_indices]
        stranger = who.startswith("a visitor without")
        target_step = {k: v for k, v in _clean_step(i).items() if k != "capture"}
        if stranger:
            kept = {k: v for k, v in (target_step.get("headers") or {}).items() if k.lower() not in {"cookie", "authorization"}}
            target_step["headers"] = {k: v for k, v in kept.items() if not _names_any(v, given)}
            attacker_steps = [target_step]
        else:
            # Authenticate as the second visitor without overwriting any victim-captured IDs used by target_step.
            victim_used_names = {
                rule.name for k in victim_indices for rule in rules[k] if f"{{{rule.name}" in json.dumps(_asks(i))
            }
            login_idx = first.get(actors[i], 0)
            auth_steps: list[dict[str, Any]] = []
            for k in full[: login_idx + 1]:
                st = _clean_step(k)
                if isinstance(st.get("capture"), dict):
                    trimmed = {ck: cv for ck, cv in st["capture"].items() if ck not in victim_used_names}
                    if trimmed:
                        st["capture"] = trimmed
                    else:
                        st.pop("capture", None)
                auth_steps.append(st)
            attacker_steps = [*auth_steps, target_step]
        cfg: dict[str, Any] = {
            "victimSteps": victim_steps,
            "attackerSteps": attacker_steps,
            "concurrent": "same moment" in who,
        }
        if write_mode:
            verify_reads = [k for k in reads if k < len(listed)]
            if not verify_reads:
                return None
            cfg["mode"] = "write"
            cfg["verifyStep"] = {k: v for k, v in _clean_step(verify_reads[-1]).items() if k != "capture"}
        return {"leakCheck": cfg}

    def _interference_witness(group: tuple[int, ...], overlap: Order) -> dict[str, Any] | None:
        if not sends_phase:
            return None
        pos = next((idx for idx, item in enumerate(overlap) if isinstance(item, tuple)), None)
        if pos is None or pos + 1 >= len(overlap):
            return None
        setup_steps = [_clean_step(item) for item in overlap[:pos] if not isinstance(item, tuple)]
        conc_steps = [_clean_step(k) for k in group]
        obs_steps = [_clean_step(item) for item in overlap[pos + 1 :] if not isinstance(item, tuple)]
        if not obs_steps:
            return None
        return {"interferenceCheck": {"setupSteps": setup_steps, "concurrentSteps": conc_steps, "observeSteps": obs_steps}}

    def _finding(
        rule: str,
        key: str,
        summary: str,
        plan: list[Any],
        sequence: list[str],
        priority: int,
        changes: list[str] | None = None,
        *,
        oracle_id: str | None = None,
        witness: dict[str, Any] | None = None,
    ) -> None:
        item: dict[str, Any] = {"ruleId": rule, "summary": summary, "sequence": sequence}
        if changes:
            item["changedValues"] = changes[:10]
            item["summary"] += f", but other values change ({changes[0]})"
            priority -= 10
        if oracle_id:
            item["oracleId"] = oracle_id
        if witness is not None:
            item["witness"] = witness
        payload = {**item, "specId": spec_id, "priority": priority}
        blob = json.dumps(witness if witness is not None else {"steps": plan}, sort_keys=True).encode("utf-8")
        findings.append({**item, "nodeId": _record_lead(store, rule, f"{spec_id}:{key}", payload, blob)})

    def _attach_witness(oracle_id: str, witness: dict[str, Any]) -> None:
        """Persist verifiable oracleId + witness onto BOTH the returned finding and its DAG LEAD-* node."""
        if not findings:
            return
        findings[-1].update(oracleId=oracle_id, witness=witness)
        node_id = str(findings[-1].get("nodeId") or "")
        if node_id:
            row = store.conn.execute("SELECT fingerprint, payload_json FROM nodes WHERE id = ?", (node_id,)).fetchone()
            if row is not None:
                fp, raw_p = str(row[0]), json.loads(str(row[1]))
                raw_p["oracleId"] = oracle_id
                raw_p["witness"] = witness
                blob_sha = store.put_blob(json.dumps(witness, sort_keys=True).encode("utf-8"))
                store.upsert_node(node_id, "lead", fingerprint=fp, payload=raw_p, blob_sha256=blob_sha)

    def _ordered(rule: str, key: str, summary: str, order: tuple[int, ...], priority: int) -> None:
        changes = happy[goal].changes(results[order][-1], volatile[goal])
        _finding(rule, key, summary, [steps[i] for i in order], [names[i] for i in order], priority, changes)

    def _reaches(order: tuple[int, ...]) -> bool:
        return order in results and results[order][-1].like(happy[goal])

    # Steps the goal works without. Only maximal omissions are reported, smaller ones follow from them.
    open_sets = [set(before) - set(order) for order in subsets if _reaches(order)]
    maximal = [s for s in open_sets if not any(s < other for other in open_sets)]
    for omitted in maximal:
        if any(steps[i].get("optional") for i in omitted) and all(steps[i].get("optional") for i in omitted):
            continue
        order = tuple(i for i in before if i not in omitted) + (goal,)
        label = ", ".join(names[i] for i in sorted(omitted))
        summary = f"{names[goal]} succeeds without: {label}"
        _ordered("step-not-enforced", f"omit:{label}", summary, order, 85 if omitted & writes else 50)
    for i, order in enumerate(swaps):
        if _reaches(order) and i not in set().union(*open_sets, set()) and i + 1 not in set().union(*open_sets, set()):
            summary = f"{names[goal]} succeeds with {names[i + 1]} before {names[i]}"
            _ordered("order-not-enforced", f"swap:{names[i]}", summary, order, 60)
    for i, order in enumerate(repeats):
        if i in writes and order in results and _repeats(i) and not steps[i].get("optional"):
            _ordered("step-repeatable", f"repeat:{names[i]}", f"{names[i]} succeeds twice in one flow", order, 65)
    for i, count in accepted.items():
        if count > limits[i]:
            once = "only once" if limits[i] == 1 else f"only {limits[i]} times"
            size = min(32, limits[i] + _EXTRA_RACERS)
            summary = f"{names[i]} is accepted {count} times when sent together, but {once} in sequence"
            plan = [*steps[:i], {"parallel": [steps[i]] * size}]
            _finding("step-races", f"race:{names[i]}", summary, plan, [*names[:i], f"{names[i]} x{size} together"], 85)
            witness = _limit_witness(i)
            if witness is not None:
                _attach_witness("web-limit-bypass", witness)
    for group, overlap, wrong in interfering:
        what = f"{len(group)} times {names[group[0]]}" if len(set(group)) == 1 else " and ".join(names[i] for i in group)
        summary = f"{what} at the same moment give a result that no order of them gives ({wrong[0]})"
        plan = [{"parallel": [steps[i] for i in item]} if isinstance(item, tuple) else steps[item] for item in overlap]
        sequence = [" + ".join(names[i] for i in item) if isinstance(item, tuple) else names[item] for item in overlap]
        _finding("steps-interfere", f"overlap:{what}", summary, plan, sequence, 80)
        findings[-1]["differences"] = wrong[:10]
        if (iw := _interference_witness(group, overlap)) is not None:
            _attach_witness("web-interference", iw)
    for i, who, mark in leaks:
        whose = "another visitor" if "same moment" in who else "the visitor before them"
        summary = f"{who} receives data of {whose} from {names[i]}"
        sequence = [*names[: len(listed)], f"{names[i]} by {who}"]
        _finding("visitor-data-leak", f"leak:{names[i]}:{who}", summary, [*steps[: len(listed)], steps[i]], sequence, 85)
        findings[-1]["leakedValue"] = mark
        if (lw := _leak_witness(i, who)) is not None:
            _attach_witness("web-state-leak", lw)
    for i, who, secret in borrowed:
        summary = f"{who} can read {names[i]} with the ID that another visitor was given"
        summary += ", which is long and random: check whether knowing it is meant to be enough" if secret else ""
        sequence = [*names[: len(listed)], f"{names[i]} by {who}"]
        _finding("foreign-object-read", f"object:{names[i]}:{who}", summary, [*steps[: len(listed)], steps[i]], sequence, 55 if secret else 85)
        if (lw := _leak_witness(i, who)) is not None:
            _attach_witness("web-state-leak", lw)
    for i, who, secret in borrowed_writes:
        summary = f"{who} can write to {names[i]} with the ID that another visitor was given"
        summary += ", which is long and random: check whether knowing it is meant to be enough" if secret else ""
        sequence = [*names[: len(listed)], f"{names[i]} by {who}"]
        _finding("foreign-object-write", f"object-write:{names[i]}:{who}", summary, [*steps[: len(listed)], steps[i]], sequence, 60 if secret else 90)
        if (lw := _leak_witness(i, who, write_mode=True)) is not None:
            _attach_witness("web-state-leak", lw)
    for i, detail in concurrent_corrupt:
        summary = f"concurrent visitors corrupt {names[i]} ({detail[0]}) without echoing another visitor's token"
        _finding("concurrent-visitor-corruption", f"corrupt:{names[i]}", summary, list(steps[: len(listed)]), list(names[: len(listed)]), 85)
        findings[-1]["differences"] = detail[:10]
    for w, r, overlap, wrong in halfway:
        summary = f"{names[r]} during {names[w]} shows a state that is neither the one before nor the one after ({wrong[0]})"
        plan = [{"parallel": [steps[i] for i in item]} if isinstance(item, tuple) else steps[item] for item in overlap]
        sequence = [f"{names[w]} + {names[r]}" if isinstance(item, tuple) else names[item] for item in overlap]
        _finding("dirty-read", f"dirty:{names[w]}:{names[r]}", summary, plan, sequence, 65)
        findings[-1]["differences"] = wrong[:10]
    for (i, other), replies in as_other.items():
        if replies[i].like(happy[i]) and happy[i].ok and not steps[i].get("optional"):
            summary = f"{other or 'an anonymous user'} can do {names[i]}, a step of {actors[i] or 'an anonymous user'}"
            sequence = [f"{names[k]} as {other if k == i else actors[k]}" for k in full]
            plan = [{**step, "as": other} if k == i else step for k, step in enumerate(steps[: len(listed)])]
            _finding(
                "actor-not-enforced", f"actor:{names[i]}:{other}", summary, plan, sequence, 85 if i in writes else 75,
                happy[i].changes(replies[i], volatile[i]),
            )
    for cstep, who, mark in second_order_leaks:
        cname = str(cstep.get("name") or cstep.get("path") or "consumer")
        summary = f"second-order stored payload from visitor 1 surfaces in {cname} to {who}"
        plan = [*steps[: len(listed)], *triggers, cstep]
        sequence = [*names[: len(listed)], *[str(t.get("name") or t.get("path") or "trigger") for t in triggers], f"{cname} by {who}"]
        _finding("second-order-leak", f"second-order:{cname}:{who}", summary, plan, sequence, 90)
        findings[-1]["leakedValue"] = mark
        victim_so = [substitute(_clean_step(k), {"{phase}": "{verifierCanary}"}) for k in full]
        victim_so += [{k: v for k, v in t.items() if k not in {"name", "optional"}} for t in triggers]
        c_clean = {k: v for k, v in cstep.items() if k not in {"name", "optional", "capture"}}
        if who.startswith("a visitor without"):
            att_so = [c_clean]
        else:
            att_so = [_clean_step(k) for k in sorted(login_steps)] + [c_clean]
        _attach_witness(
            "web-state-leak",
            {"leakCheck": {"victimSteps": victim_so, "attackerSteps": att_so, "concurrent": False}},
        )
    for inv_name, detail, diffs, iw in invariant_violations:
        summary = f"state invariant '{inv_name}' violated under concurrency ({detail})"
        _finding("invariant-violated", f"inv:{inv_name}", summary, list(steps[: len(listed)]), list(names[: len(listed)]), 90)
        findings[-1]["differences"] = diffs
        if iw is not None:
            _attach_witness("web-interference", iw)
    for label, seq, detail in lifecycle_bypasses:
        summary = f"non-monotonic lifecycle bypass ({label}): {detail[0]}"
        _finding("lifecycle-bypass", f"lc:{label}", summary, [steps[i] for i in seq], [names[i] for i in seq], 85)
        findings[-1]["differences"] = detail[:10]
        if len(seq) >= 3:
            _attach_witness(
                "web-interference",
                {
                    "interferenceCheck": {
                        "mode": "lifecycle",
                        "setupSteps": [_clean_step(idx) for idx in full[:-1]],
                        "revokeStep": _clean_step(seq[-2]),
                        "goalStep": _clean_step(goal),
                    }
                },
            )
    for label, seq, drifts in state_drifts:
        summary = f"metamorphic state drift ({label}): {drifts[0]}"
        _finding("metamorphic-state-drift", f"drift:{label}", summary, [steps[i] for i in seq], [names[i] for i in seq], 88)
        findings[-1]["differences"] = drifts[:10]
        if len(seq) >= 2:
            _attach_witness(
                "web-interference",
                {
                    "interferenceCheck": {
                        "mode": "drift",
                        "baselineSteps": [_clean_step(idx) for idx in full[:-1]],
                        "driftedSteps": [_clean_step(idx) for idx in seq[:-1]],
                        "observeStep": _clean_step(goal),
                    }
                },
            )
    # P0-4: Socratic follow-ups for explore-flow + persist dynamic explore_flow_run observation
    validation_blockers: list[dict[str, Any]] = []
    for i, reply in enumerate(happy):
        if reply.status in {400, 401, 403, 409, 422}:
            raw_txt = getattr(reply, "body", "") or reply.text or ""
            body_txt = (raw_txt.split("\n\n", 1)[1] if "\n\n" in raw_txt else raw_txt).strip()
            validation_blockers.append(
                {
                    "step": names[i] if i < len(names) else f"step-{i}",
                    "status": reply.status,
                    "bodySample": body_txt[:200],
                }
            )
    state_collapse = len(seen_state_hashes) <= 2
    flow_stalled = (not findings) or state_collapse or bool(validation_blockers)
    flow_origin = str(flow.get("origin") or "ai-bespoke")
    obs_fp = hashlib.sha256(f"{spec_id}|{len(replayed)}|{len(seen_state_hashes)}|{time.time_ns()}".encode("utf-8")).hexdigest()
    obs_id = f"OBS-FLOW-{obs_fp[:14]}"
    store.upsert_node(
        obs_id,
        "observation",
        fingerprint=obs_fp,
        payload={
            "category": "explore_flow_run",
            "origin": flow_origin,
            "specId": spec_id,
            "flowsReplayed": len(replayed),
            "uniqueStatesExplored": len(seen_state_hashes),
            "findingCount": len(findings),
            "validationBlockerCount": len(validation_blockers),
        },
    )
    required_follow_ups = {
        "stalled": flow_stalled,
        "uniqueStatesExplored": len(seen_state_hashes),
        "stateCollapse": state_collapse,
        "blockingValidationErrors": validation_blockers[:5],
        "nearMissSignals": {
            "flowsSkipped": skipped,
            "enforcedStepsCount": len([names[i] for i in before if not any(i in s for s in open_sets)]),
            "racedAccepted": {names[i]: count for i, count in accepted.items()},
        },
        "socraticChallenge": (
            f"Flow exploration stalled ({len(findings)} findings, uniqueStatesExplored={len(seen_state_hashes)}). "
            + (
                f"Step `{validation_blockers[0]['step']}` returned HTTP {validation_blockers[0]['status']} "
                f"({validation_blockers[0]['bodySample'][:100]!r}) — fix DTO/auth/CSRF preconditions or harvest real test traffic (`--harvest-tests`)."
                if validation_blockers
                else "State-hash collapse (`uniqueStatesExplored <= 2`) indicates shallow workflow coverage — author a targeted multi-actor flow or `krineon hypothesize`."
                if state_collapse
                else "Zero findings on one flow does not prove absence of cross-actor or lifecycle bugs — probe alternative state transitions."
            )
            if flow_stalled
            else "Multi-state flow exploration surfaced actionable findings."
        ),
    }

    return {
        "stage": "explore-flow",
        "specId": spec_id,
        "origin": flow_origin,
        "observationId": obs_id,
        "flowsReplayed": len(replayed),
        "flowsSkipped": skipped,
        "enforcedSteps": [names[i] for i in before if not any(i in s for s in open_sets)],
        "limits": {names[i]: limit for i, limit in limits.items()},
        "raced": {names[i]: count for i, count in accepted.items()},
        "overlapsChecked": min(wanted, len(checks)),
        "secondOrderChecked": len(consumers),
        "invariantsChecked": len(flow.get("invariants") or []),
        "uniqueStatesExplored": len(seen_state_hashes),
        "leakCheck": leak_check,
        "requiredFollowUps": required_follow_ups,
        "findings": findings,
    }
