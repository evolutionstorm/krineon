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

import contextlib
import hashlib
import json
import secrets
import tempfile
import time
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.discovery.semantic import _record_lead
from krineon.kernel import ExecutionRequest, KernelError, ProofKernel, TargetKind
from krineon.kernel.drivers.http_lab import HttpReply, build_request, exchange, lab_sender, wait_ready
from krineon.kernel.drivers.server import RunningServer, running_server
from krineon.store import CampaignStore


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
    """Boot a multi-service topology and run cross-store consistency checks, recording DAG leads."""
    services = list(topology_doc.get("services") or [])
    checks = dict(topology_doc.get("checks") or {})
    findings: list[dict[str, Any]] = []
    cpg_slices = _cpg_taint_context(store)

    with boot_topology(kernel, services) as topo:
        entry_svc = str(topology_doc.get("entryService") or topo.order[-1])
        store_svc = str(topology_doc.get("storeService") or topo.order[0])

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
                    payload = {
                        "ruleId": "topology-stale-cache-authz",
                        "oracleId": "web-interference",
                        "readService": read_svc,
                        "revokeService": revoke_svc,
                        "beforeStatus": warm_before.status,
                        "revokeStatus": rev_reply.status,
                        "afterStatus": after_revoke.status,
                        "bodySample": after_revoke.body[:200],
                        "cpgSliceCount": len(cpg_slices),
                        "summary": summary,
                        "priority": 92,
                    }
                    nid = _record_lead(
                        store,
                        "topology-stale-cache-authz",
                        f"{read_svc}:{revoke_svc}:{read_step.get('path')}",
                        payload,
                        json.dumps(sc, sort_keys=True).encode("utf-8"),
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

            # Generate fullwidth NFKC equivalent, uppercase, and trailing-space variants of reserved identity
            fullwidth = "".join(chr(ord(ch) + 0xFEE0) if 0x21 <= ord(ch) <= 0x7E else ch for ch in reserved)
            assert unicodedata.normalize("NFKC", fullwidth) == reserved
            variants = [
                ("nfkc-fullwidth", fullwidth),
                ("trailing-space", reserved + " "),
                ("uppercase-collation", reserved.upper()),
            ]
            # Confirm baseline rejects the literal reserved identifier first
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

        # 3. Asynchronous background-worker trace consistency across ingress -> queue/worker -> consumer
        if isinstance(checks.get("asyncWorker"), dict):
            ac = checks["asyncWorker"]
            write_svc = str(ac.get("writeService") or entry_svc)
            consume_svc = str(ac.get("consumeService") or entry_svc)
            trigger_svc = str(ac.get("triggerService") or "")
            canary = f"kr-worker-{secrets.token_hex(6)}"
            write_raw = json.dumps(ac["writeStep"]).replace("{canary}", canary)
            write_step = json.loads(write_raw)
            consume_step = json.loads(json.dumps(ac["consumeStep"]).replace("{canary}", canary))

            w_rep = topo.send(write_svc, write_step)
            if 200 <= w_rep.status < 300:
                if trigger_svc and isinstance(ac.get("triggerStep"), dict):
                    topo.send(trigger_svc, dict(ac["triggerStep"]))
                # Poll consumer with bounded backoff for async worker completion
                c_rep = HttpReply()
                for delay in (0.05, 0.1, 0.2, 0.4):
                    time.sleep(delay)
                    c_rep = topo.send(consume_svc, consume_step)
                    if canary in c_rep.body:
                        break
                if 200 <= c_rep.status < 300 and canary in c_rep.body:
                    summary = (
                        f"cross-tier async worker propagation ({write_svc} -> {consume_svc}): "
                        f"tagged record surfaced asynchronously in downstream consumer"
                    )
                    payload = {
                        "ruleId": "topology-second-order-worker",
                        "oracleId": "web-state-leak",
                        "writeService": write_svc,
                        "consumeService": consume_svc,
                        "canaryMatched": True,
                        "cpgSlices": cpg_slices[:5],
                        "observedSample": c_rep.body[:200],
                        "summary": summary,
                        "priority": 90,
                    }
                    nid = _record_lead(
                        store,
                        "topology-second-order-worker",
                        f"{write_svc}:{consume_svc}:{consume_step.get('path')}",
                        payload,
                        json.dumps({"writeStep": write_step, "consumeStep": consume_step}, sort_keys=True).encode("utf-8"),
                    )
                    findings.append({**payload, "nodeId": nid})

        return {
            "stage": "topology",
            "servicesBooted": list(topo.order),
            "findings": findings,
        }
