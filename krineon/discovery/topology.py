"""Multi-Service Stateful Topologies (App + Cache + Queue + Worker + DB) & Cross-Store Consistency Checks.

Boots 2..8 pinned ``git-build`` services in dependency order, wires each upstream service's
dynamically bound URL into downstream tiers via ``SERVICE_<NAME>_URL`` and ``UPSTREAM_URL``,
and executes automated cross-store consistency checks across the live multi-tier stack:

1. **Cache invalidation consistency** (``topology-stale-cache-authz``): verifies that revoking
   or downgrading an entitlement in the authoritative store invalidates cached frontend responses.
2. **Validator-vs-store normalization parity** (``topology-normalization-drift``): verifies that
   Unicode NFKC look-alikes, case variants, or trailing whitespace are handled consistently
   between gateway/validator tiers and backing storage collations.
3. **Async worker trace consistency** (``topology-second-order-worker``): writes a unique
   tagged record at ingress, polls/triggers the async worker tier, and checks downstream consumer
   isolation (paired with ``prepass-cpg.json`` dataflow slices when available).

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import secrets
import tempfile
import time
import unicodedata
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.discovery.dag_solver import _route_handlers
from krineon.discovery.dto_schema import extract_dto_schemas
from krineon.discovery.semantic import _record_lead
from krineon.kernel import ExecutionRequest, KernelError, ProofKernel, TargetKind
from krineon.kernel.drivers.http_lab import HttpReply, build_request, exchange, lab_sender, wait_ready
from krineon.kernel.drivers.server import RunningServer, running_server
from krineon.store import CampaignStore

_CRED_HEADERS = frozenset({"authorization", "cookie", "x-tenant-id", "x-org-id", "x-user-id", "x-account-id", "x-api-key"})
_TENANT_HEADERS = frozenset({"x-tenant-id", "x-org-id", "x-user-id", "x-account-id"})
_PRIVILEGED_CONSUME_RE = re.compile(r"(?i)(?:^|/)(?:admin|export|exports|audit|report|reports|internal|webhook|broadcast|all[-_])(?:/|$)")
_SCOPE_QUERY_KEYS = frozenset({"tenant", "tenant_id", "tenantid", "org", "org_id", "user", "user_id", "account", "owner"})
_STDLIB_HANDLER_METHOD_RE = re.compile(r"(?m)^\s*def\s+do_(GET|POST|PUT|PATCH|DELETE)\s*\(")
_PATH_LITERAL_RE = re.compile(r"""(?:self\.path|req\.url|r\.URL\.Path|path)\s*(?:==|===|\.startswith\()\s*["'](/[^"'\s?#]*)["']""")
_BODY_FIELD_RE = re.compile(r"""body\.get\(\s*["']([A-Za-z_]\w*)["']|body\[["']([A-Za-z_]\w*)["']\]""")
_ENTITLEMENT_ROUTE_RE = re.compile(r"(?i)/(?:entitlement|authz|permission|permissions|access|me|profile|session|secret|account)(?:/|$)")
_REVOKE_ROUTE_RE = re.compile(r"(?i)/(?:revoke|disable|ban|suspend|delete|invalidate|remove)(?:/|$)")
_REGISTER_ROUTE_RE = re.compile(r"(?i)/(?:register|signup|sign-up|users?|accounts?)(?:/|$)")
_ENQUEUE_ROUTE_RE = re.compile(r"(?i)/(?:submit|jobs?|tasks?|queue|enqueue|messages?|events?|upload)(?:/|$)")
_IDENTITY_FIELD_NAMES = ("username", "user", "email", "account", "slug", "handle", "login", "name")
_PAYLOAD_FIELD_NAMES = ("payload", "data", "body", "message", "content", "text", "job", "input")


@dataclass
class RunningTopology:
    """Handle to a booted multi-tier local service stack."""

    services: dict[str, RunningServer]
    urls: dict[str, str]
    order: list[str]

    def send(self, service_name: str, step: dict[str, Any], *, timeout: float = 3.0) -> HttpReply:
        srv = self.services[service_name]
        method, _, wire = build_request(step, {}, host="127.0.0.1")
        return exchange(srv.connect, wire, method=method, timeout=timeout)


def _topo_order(services: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_name: dict[str, dict[str, Any]] = {}
    for svc in services:
        name = str(svc.get("name") or "").strip()
        if not name or name in by_name:
            raise KernelError(f"topology service must have a unique non-empty name: {svc!r}")
        by_name[name] = svc
    ordered: list[dict[str, Any]] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def _visit(name: str) -> None:
        if name in visited:
            return
        if name in visiting:
            raise KernelError(f"cyclic dependency in topology involving service {name!r}")
        visiting.add(name)
        for dep in by_name[name].get("dependsOn") or ():
            dep_name = str(dep)
            if dep_name not in by_name:
                raise KernelError(f"service {name!r} depends on unknown service {dep_name!r}")
            _visit(dep_name)
        visiting.remove(name)
        visited.add(name)
        ordered.append(by_name[name])

    for name in by_name:
        _visit(name)
    return ordered


def _discover_service_routes(source_root: Path) -> tuple[list[tuple[str, str]], set[str]]:
    """Discover ``(METHOD, /path)`` routes and JSON body field names from a service's source tree."""
    routes: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    fields: set[str] = set()
    if not source_root.is_dir():
        return routes, fields

    for _, (meth, path) in _route_handlers(source_root).items():
        if (meth, path) not in seen:
            seen.add((meth, path))
            routes.append((meth, path))

    for dto in extract_dto_schemas(source_root).values():
        fields.update(dto.fields.keys())

    for path in sorted(source_root.rglob("*"))[:120]:
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in {".py", ".js", ".ts", ".go", ".rs"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            continue
        for fm in _BODY_FIELD_RE.finditer(text):
            fields.add(fm.group(1) or fm.group(2))
        # Scan stdlib do_GET / do_POST handler blocks for `self.path == "/..."` routes
        blocks = list(_STDLIB_HANDLER_METHOD_RE.finditer(text))
        for i, bm in enumerate(blocks):
            meth = bm.group(1).upper()
            end = blocks[i + 1].start() if i + 1 < len(blocks) else len(text)
            chunk = text[bm.end() : end]
            for pm in _PATH_LITERAL_RE.finditer(chunk):
                rpath = pm.group(1)
                if rpath == "/" or rpath.endswith("/"):
                    continue
                if (meth, rpath) not in seen:
                    seen.add((meth, rpath))
                    routes.append((meth, rpath))
    return routes, fields


def synthesize_topology_checks(
    kernel: ProofKernel,
    services: list[dict[str, Any]],
    *,
    entry_service: str = "",
    store_service: str = "",
) -> dict[str, Any]:
    """Automatically synthesize cross-store topology checks from registered service routes & DTO schemas."""
    ordered = _topo_order(services)
    entry_svc = entry_service or str(ordered[-1]["name"])
    store_svc = store_service or str(ordered[0]["name"])
    routes_by_svc: dict[str, list[tuple[str, str]]] = {}
    fields_by_svc: dict[str, set[str]] = {}
    for svc in ordered:
        name = str(svc["name"])
        try:
            spec = kernel.registry.get(str(svc["specId"]))
        except KernelError:
            continue
        routes_by_svc[name], fields_by_svc[name] = _discover_service_routes(Path(spec.source_uri))

    entry_routes = routes_by_svc.get(entry_svc, [])
    entry_fields = fields_by_svc.get(entry_svc, set())
    checks: dict[str, Any] = {}

    # 1. Stale cache check: entitlement GET on entry_svc + revoke/delete POST/DELETE on store_svc (or supporting tier)
    read_path = next((p for m, p in entry_routes if m == "GET" and _ENTITLEMENT_ROUTE_RE.search(p)), "")
    revoke_svc_found, revoke_method, revoke_path = "", "", ""
    for svc_name in [store_svc, *(str(s["name"]) for s in ordered if str(s["name"]) != store_svc)]:
        for m, p in routes_by_svc.get(svc_name, []):
            if m in {"POST", "DELETE", "PUT", "PATCH"} and _REVOKE_ROUTE_RE.search(p):
                revoke_svc_found, revoke_method, revoke_path = svc_name, m, p
                break
        if revoke_path:
            break
    if read_path and revoke_path:
        rev_step: dict[str, Any] = {"method": revoke_method, "path": revoke_path}
        if revoke_method in {"POST", "PUT", "PATCH"}:
            rev_step["json"] = {}
        checks["staleCache"] = {
            "readService": entry_svc,
            "revokeService": revoke_svc_found,
            "readStep": {"method": "GET", "path": read_path},
            "revokeStep": rev_step,
        }

    # 2. Normalization check: registration/user-create POST on entry_svc
    reg_path = next((p for m, p in entry_routes if m == "POST" and _REGISTER_ROUTE_RE.search(p)), "")
    if reg_path:
        id_field = next((f for f in _IDENTITY_FIELD_NAMES if f in entry_fields), "username")
        checks["normalization"] = {
            "service": entry_svc,
            "reservedValue": "admin",
            "field": id_field,
            "submitStep": {"method": "POST", "path": reg_path, "json": {}},
        }

    # 3. Async worker check: enqueue POST on entry_svc + privileged/export GET on entry_svc (or store_svc)
    enq_path = next((p for m, p in entry_routes if m == "POST" and _ENQUEUE_ROUTE_RE.search(p)), "")
    cons_svc, cons_path = entry_svc, next((p for m, p in entry_routes if m == "GET" and _PRIVILEGED_CONSUME_RE.search(p)), "")
    if not cons_path:
        for svc_name in [store_svc, *(str(s["name"]) for s in ordered if str(s["name"]) != entry_svc)]:
            hit = next((p for m, p in routes_by_svc.get(svc_name, []) if m == "GET" and _PRIVILEGED_CONSUME_RE.search(p)), "")
            if hit:
                cons_svc, cons_path = svc_name, hit
                break
    if enq_path and cons_path:
        p_field = next((f for f in _PAYLOAD_FIELD_NAMES if f in entry_fields), "payload")
        checks["asyncWorker"] = {
            "writeService": entry_svc,
            "consumeService": cons_svc,
            "writeStep": {"method": "POST", "path": enq_path, "json": {p_field: "{canary}"}},
            "consumeStep": {"method": "GET", "path": cons_path},
        }
    return checks


def _step_principal(step: dict[str, Any]) -> tuple[str, tuple[tuple[str, str], ...]]:
    actor = str(step.get("as") or "").strip()
    hdrs = step.get("headers") if isinstance(step.get("headers"), dict) else {}
    creds = tuple(sorted((k.lower(), str(v).strip()) for k, v in hdrs.items() if k.lower() in _CRED_HEADERS and str(v).strip()))
    return actor, creds


def _other_tenant_step(step: dict[str, Any]) -> dict[str, Any]:
    """Derive a cross-tenant / unauthenticated variant of ``consumeStep`` for isolation testing."""
    out = json.loads(json.dumps(step))
    if "as" in out:
        out["as"] = "kr-other-visitor"
    hdrs = dict(out.get("headers") or {})
    new_hdrs: dict[str, str] = {}
    for hk, hv in hdrs.items():
        low = hk.lower()
        if low in {"authorization", "cookie", "x-api-key"}:
            continue
        if low in _TENANT_HEADERS:
            new_hdrs[hk] = "kr-other-tenant"
        else:
            new_hdrs[hk] = str(hv)
    if new_hdrs:
        out["headers"] = new_hdrs
    elif "headers" in out:
        del out["headers"]
    raw_path = str(out.get("path") or "/")
    u = urllib.parse.urlsplit(raw_path)
    if u.query:
        qpairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        swapped = [(k, "kr-other-tenant" if k.lower() in _SCOPE_QUERY_KEYS else v) for k, v in qpairs]
        out["path"] = urllib.parse.urlunsplit(("", "", u.path, urllib.parse.urlencode(swapped), ""))
    return out


def _has_scoped_query(step: dict[str, Any]) -> bool:
    u = urllib.parse.urlsplit(str(step.get("path") or "/"))
    return any(k.lower() in _SCOPE_QUERY_KEYS for k, _ in urllib.parse.parse_qsl(u.query, keep_blank_values=True))


def _chain_services_for_topology(
    ordered: list[dict[str, Any]],
    *,
    exclude_names: set[str],
    must_include: set[str] | None = None,
) -> list[dict[str, str]]:
    """Build dependency-ordered ``ChainDerivation.services`` (up to the 4-service Kernel limit)."""
    required = must_include or set()
    chosen: list[dict[str, str]] = []
    for svc in ordered:
        name = str(svc["name"])
        if name in exclude_names and name not in required:
            continue
        chosen.append({"serviceId": name, "specId": str(svc["specId"])})
    if len(chosen) <= 4:
        return chosen
    # Keep required services first while preserving topological order
    keep_names = set(required)
    for item in chosen:
        if len(keep_names) >= 4:
            break
        keep_names.add(item["serviceId"])
    return [item for item in chosen if item["serviceId"] in keep_names][:4]


def _b64_json(obj: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(obj, sort_keys=True).encode("utf-8")).decode("ascii")


def _control_b64_for(witness_obj: dict[str, Any]) -> str | None:
    default_ctrl = {"steps": [{"method": "GET", "path": "/"}]}
    if witness_obj == default_ctrl:
        return _b64_json({"steps": [{"method": "GET", "path": "/krineon-control-noop"}]})
    return None


@contextlib.contextmanager
def boot_topology(kernel: ProofKernel, services: list[dict[str, Any]]) -> Iterator[RunningTopology]:
    """Build and start a 2..8-tier stateful service topology with automatic URL wiring and teardown."""
    if not 2 <= len(services) <= 8:
        raise KernelError("service topology requires 2 to 8 services")
    ordered = _topo_order(services)
    with contextlib.ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="krineon-topo-")))
        running: dict[str, RunningServer] = {}
        urls: dict[str, str] = {}
        order_names: list[str] = []

        for idx, svc in enumerate(ordered):
            name = str(svc["name"])
            spec = kernel.registry.get(str(svc["specId"]))
            if spec.kind != TargetKind.GIT_BUILD or spec.ingress.kind not in {"http-server", "tcp-server"}:
                raise KernelError(f"topology service {name!r} ({spec.spec_id}) must be git-build http-server or tcp-server")
            src = tmp / f"src-{idx}-{name}"
            out = tmp / f"out-{idx}-{name}"
            kernel._materialize_source(spec, src)
            binary = kernel._run_build(spec, src, out)

            extra_env: dict[str, str] = dict(svc.get("env") or {})
            for up_name, up_url in urls.items():
                env_key = f"SERVICE_{up_name.upper().replace('-', '_')}_URL"
                extra_env[env_key] = up_url
            deps = [str(d) for d in svc.get("dependsOn") or ()]
            if deps and deps[-1] in urls and "UPSTREAM_URL" not in extra_env:
                extra_env["UPSTREAM_URL"] = urls[deps[-1]]

            req = ExecutionRequest(
                spec,
                src,
                binary,
                b"{}",
                hashlib.sha256(f"topo:{name}:{idx}".encode("utf-8")).hexdigest()[:32],
            )
            srv = stack.enter_context(running_server(req, extra_env=extra_env))
            if spec.ingress.kind == "http-server":
                wait_ready(lab_sender(srv.connect, {}, 2.0), srv.alive, spec.metadata, lambda: srv.log().decode("utf-8", "replace"))
            running[name] = srv
            urls[name] = srv.base_url
            order_names.append(name)

        yield RunningTopology(services=running, urls=urls, order=order_names)


def _cpg_taint_context(store: CampaignStore) -> list[dict[str, str]]:
    cpg_path = store.root / "cpg" / "prepass-cpg.json"
    if not cpg_path.is_file():
        return []
    try:
        doc = json.loads(cpg_path.read_text(encoding="utf-8"))
        slices = doc.get("dataflowSlices")
        return list(slices[:20]) if isinstance(slices, list) else []
    except (OSError, ValueError):
        return []


def probe_topology_consistency(
    store: CampaignStore,
    kernel: ProofKernel,
    topology_doc: dict[str, Any],
) -> dict[str, Any]:
    """Boot a multi-service topology and run cross-store consistency checks, recording verifiable DAG leads."""
    services = list(topology_doc.get("services") or [])
    ordered_svcs = _topo_order(services)
    spec_by_svc = {str(s["name"]): str(s["specId"]) for s in ordered_svcs}
    entry_svc_cfg = str(topology_doc.get("entryService") or "")
    store_svc_cfg = str(topology_doc.get("storeService") or "")
    checks = dict(topology_doc.get("checks") or {})
    auto_synthesized = False
    if not checks:
        checks = synthesize_topology_checks(
            kernel,
            ordered_svcs,
            entry_service=entry_svc_cfg,
            store_service=store_svc_cfg,
        )
        auto_synthesized = True
    findings: list[dict[str, Any]] = []
    cpg_slices = _cpg_taint_context(store)

    with boot_topology(kernel, ordered_svcs) as topo:
        entry_svc = entry_svc_cfg or topo.order[-1]
        store_svc = store_svc_cfg or topo.order[0]

        # 1. Cache invalidation consistency after authoritative revocation
        if isinstance(checks.get("staleCache"), dict):
            sc = checks["staleCache"]
            read_svc = str(sc.get("readService") or entry_svc)
            revoke_svc = str(sc.get("revokeService") or store_svc)
            read_step = dict(sc["readStep"])
            revoke_step = dict(sc["revokeStep"])
            warm_before = topo.send(read_svc, read_step)
            rev_reply = topo.send(revoke_svc, revoke_step)
            after_revoke = topo.send(read_svc, read_step)
            if 200 <= warm_before.status < 300 and 200 <= rev_reply.status < 300 and 200 <= after_revoke.status < 300:
                if after_revoke.body and after_revoke.body == warm_before.body:
                    summary = (
                        f"stale-cache authorization inconsistency across {read_svc} -> {revoke_svc}: "
                        f"revocation succeeded ({rev_reply.status}) yet cached read still returned {after_revoke.status}"
                    )
                    # Build a ProofKernel-verifiable 2-step multi-service ChainDerivation for dag_solver
                    chain_svcs = _chain_services_for_topology(
                        ordered_svcs,
                        exclude_names={read_svc},
                        must_include={revoke_svc} if revoke_svc != read_svc else set(),
                    )
                    step1_plan = {"steps": [read_step]}
                    revoke_for_chain = dict(revoke_step)
                    if revoke_svc != read_svc:
                        revoke_for_chain["targetUrl"] = f"{{{revoke_svc}.baseUrl}}"
                    step2_plan = {
                        "interferenceCheck": {
                            "mode": "lifecycle",
                            "skipPreRead": True,
                            "setupSteps": [],
                            "revokeStep": revoke_for_chain,
                            "goalStep": read_step,
                        }
                    }
                    step1_doc: dict[str, Any] = {
                        "stepId": "step1",
                        "specId": spec_by_svc[read_svc],
                        "witnessBase64": _b64_json(step1_plan),
                    }
                    if ctrl1 := _control_b64_for(step1_plan):
                        step1_doc["controlBase64"] = ctrl1
                    chain_doc = {
                        "terminalOracle": "web-interference",
                        "sharedTopology": "workspace",
                        "repetitions": 2,
                        "services": chain_svcs,
                        "steps": [
                            step1_doc,
                            {
                                "stepId": "step2",
                                "specId": spec_by_svc[read_svc],
                                "witnessBase64": _b64_json(step2_plan),
                            },
                        ],
                    }
                    payload = {
                        "ruleId": "topology-stale-cache-authz",
                        "oracleId": "web-interference",
                        "specId": spec_by_svc[read_svc],
                        "readService": read_svc,
                        "revokeService": revoke_svc,
                        "beforeStatus": warm_before.status,
                        "revokeStatus": rev_reply.status,
                        "afterStatus": after_revoke.status,
                        "bodySample": after_revoke.body[:200],
                        "cpgSliceCount": len(cpg_slices),
                        "chainDerivation": chain_doc,
                        "summary": summary,
                        "priority": 92,
                    }
                    nid = _record_lead(
                        store,
                        "topology-stale-cache-authz",
                        f"{read_svc}:{revoke_svc}:{read_step.get('path')}",
                        payload,
                        json.dumps(chain_doc, sort_keys=True).encode("utf-8"),
                    )
                    findings.append({**payload, "nodeId": nid})

        # 2. Validator-vs-store Unicode NFKC / case / whitespace normalization parity
        if isinstance(checks.get("normalization"), dict):
            nc = checks["normalization"]
            target_svc = str(nc.get("service") or entry_svc)
            reserved = str(nc.get("reservedValue") or "admin")
            field_name = str(nc.get("field") or "username")
            submit_step = dict(nc["submitStep"])
            observe_step = dict(nc.get("observeStep") or {})

            fullwidth = "".join(chr(ord(ch) + 0xFEE0) if 0x21 <= ord(ch) <= 0x7E else ch for ch in reserved)
            assert unicodedata.normalize("NFKC", fullwidth) == reserved
            variants = [
                ("nfkc-fullwidth", fullwidth),
                ("trailing-space", reserved + " "),
                ("uppercase-collation", reserved.upper()),
            ]
            base_body = dict(submit_step.get("json") or {})
            base_body[field_name] = reserved
            baseline_r = topo.send(target_svc, {**submit_step, "json": base_body})
            if baseline_r.status >= 400:
                for vname, val in variants:
                    body = dict(submit_step.get("json") or {})
                    body[field_name] = val
                    resp = topo.send(target_svc, {**submit_step, "json": body})
                    if 200 <= resp.status < 300:
                        obs_body = resp.body
                        if observe_step:
                            obs_r = topo.send(target_svc, observe_step)
                            obs_body = obs_r.body
                        if reserved.lower() in obs_body.lower():
                            summary = (
                                f"validator-vs-store normalization drift ({vname}) on {target_svc}: "
                                f"literal {reserved!r} rejected ({baseline_r.status}) while {val!r} resolved to {reserved!r}"
                            )
                            payload = {
                                "ruleId": "topology-normalization-drift",
                                "oracleId": "semantic-review",
                                "specId": spec_by_svc[target_svc],
                                "service": target_svc,
                                "variant": vname,
                                "reservedValue": reserved,
                                "baselineStatus": baseline_r.status,
                                "variantStatus": resp.status,
                                "observedSample": obs_body[:200],
                                "summary": summary,
                                "priority": 88,
                            }
                            nid = _record_lead(
                                store,
                                "topology-normalization-drift",
                                f"{target_svc}:{vname}:{reserved}",
                                payload,
                                json.dumps({"variant": vname, "body": body}, sort_keys=True).encode("utf-8"),
                            )
                            findings.append({**payload, "nodeId": nid})
                            break

        # 3. Asynchronous background-worker cross-tenant / cross-boundary isolation check
        if isinstance(checks.get("asyncWorker"), dict):
            ac = checks["asyncWorker"]
            write_svc = str(ac.get("writeService") or entry_svc)
            consume_svc = str(ac.get("consumeService") or entry_svc)
            trigger_svc = str(ac.get("triggerService") or "")
            canary = f"kr-worker-{secrets.token_hex(6)}"
            write_tpl = dict(ac["writeStep"])
            consume_tpl = dict(ac["consumeStep"])
            write_step = json.loads(json.dumps(write_tpl).replace("{canary}", canary))
            consume_step = json.loads(json.dumps(consume_tpl).replace("{canary}", canary))

            write_cred = _step_principal(write_step)
            consume_cred = _step_principal(consume_step)
            distinct_principals = write_cred != consume_cred
            privileged_consumer = bool(_PRIVILEGED_CONSUME_RE.search(str(consume_step.get("path") or "")))
            explicit_other = ac.get("otherConsumeStep") if isinstance(ac.get("otherConsumeStep"), dict) else None
            scoped_query = _has_scoped_query(consume_step)

            probe_consume_step: dict[str, Any] | None = None
            isolation_basis = ""
            if explicit_other is not None:
                probe_consume_step = json.loads(json.dumps(explicit_other).replace("{canary}", canary))
                isolation_basis = "other-consume-step"
            elif distinct_principals:
                probe_consume_step = consume_step
                isolation_basis = "distinct-principals"
            elif write_cred != ("", ()):
                # Writer & consumer have identical credentials: test whether an unauthenticated/other tenant sees the canary
                probe_consume_step = _other_tenant_step(consume_step)
                isolation_basis = "cross-tenant-probe"
            elif scoped_query:
                probe_consume_step = _other_tenant_step(consume_step)
                isolation_basis = "cross-tenant-query"
            elif privileged_consumer or bool(ac.get("expectIsolated")):
                probe_consume_step = consume_step
                isolation_basis = "privileged-consumer-boundary"

            if probe_consume_step is not None:
                w_rep = topo.send(write_svc, write_step)
                if 200 <= w_rep.status < 300:
                    if trigger_svc and isinstance(ac.get("triggerStep"), dict):
                        topo.send(trigger_svc, dict(ac["triggerStep"]))
                    c_rep = HttpReply()
                    for delay in (0.05, 0.1, 0.2, 0.4):
                        time.sleep(delay)
                        c_rep = topo.send(consume_svc, probe_consume_step)
                        if canary in c_rep.body:
                            break
                    if 200 <= c_rep.status < 300 and canary in c_rep.body:
                        summary = (
                            f"cross-tier async worker isolation failure ({isolation_basis}) across {write_svc} -> {consume_svc}: "
                            f"tagged record surfaced asynchronously in downstream consumer"
                        )
                        # Build a ProofKernel-verifiable 2-step multi-service ChainDerivation (`web-state-leak`)
                        chain_write_step = json.loads(json.dumps(write_tpl).replace("{canary}", "{verifierCanary}"))
                        chain_consume_step = json.loads(json.dumps(probe_consume_step).replace(canary, ""))
                        must_inc = {trigger_svc} if (trigger_svc and trigger_svc not in {write_svc, consume_svc}) else set()
                        chain_svcs = _chain_services_for_topology(
                            ordered_svcs,
                            exclude_names={write_svc, consume_svc},
                            must_include=must_inc,
                        )
                        leak_cfg: dict[str, Any] = {
                            "mode": "cross-step",
                            "pollAttempts": 5,
                            "victimSteps": [],
                            "attackerSteps": [chain_consume_step],
                        }
                        if trigger_svc and isinstance(ac.get("triggerStep"), dict):
                            trig = dict(ac["triggerStep"])
                            if trigger_svc != consume_svc:
                                trig["targetUrl"] = f"{{{trigger_svc}.baseUrl}}"
                            leak_cfg["triggerStep"] = trig
                        step1_plan = {"steps": [chain_write_step]}
                        step1_doc: dict[str, Any] = {
                            "stepId": "step1",
                            "specId": spec_by_svc[write_svc],
                            "witnessBase64": _b64_json(step1_plan),
                        }
                        if ctrl1 := _control_b64_for(step1_plan):
                            step1_doc["controlBase64"] = ctrl1
                        chain_doc = {
                            "terminalOracle": "web-state-leak",
                            "sharedTopology": "workspace",
                            "repetitions": 2,
                            "services": chain_svcs,
                            "steps": [
                                step1_doc,
                                {
                                    "stepId": "step2",
                                    "specId": spec_by_svc[consume_svc],
                                    "witnessBase64": _b64_json({"leakCheck": leak_cfg}),
                                },
                            ],
                        }
                        payload = {
                            "ruleId": "topology-second-order-worker",
                            "oracleId": "web-state-leak",
                            "specId": spec_by_svc[consume_svc],
                            "writeService": write_svc,
                            "consumeService": consume_svc,
                            "isolationBasis": isolation_basis,
                            "canaryMatched": True,
                            "cpgSlices": cpg_slices[:5],
                            "observedSample": c_rep.body[:200],
                            "chainDerivation": chain_doc,
                            "summary": summary,
                            "priority": 90,
                        }
                        nid = _record_lead(
                            store,
                            "topology-second-order-worker",
                            f"{write_svc}:{consume_svc}:{probe_consume_step.get('path')}",
                            payload,
                            json.dumps(chain_doc, sort_keys=True).encode("utf-8"),
                        )
                        findings.append({**payload, "nodeId": nid})

        return {
            "stage": "topology",
            "servicesBooted": list(topo.order),
            "checksAutoSynthesized": auto_synthesized,
            "findings": findings,
        }
