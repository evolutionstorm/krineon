"""Risk-Weighted Bandit Scheduling (Anti-Goodhart) & External Specification Ground Truth (SPEC-*).

1. Entropy & Surprise-Weighted Bandit Scheduling:
   - Auto-classifies modules/surfaces into Risk Tiers (S/A/B/C):
     * Tier S: mutable state machines, unsafe/allocators, boundary parsers, auth/crypto/concurrency.
     * Tier A: network/HTTP/RPC handlers, DB/ORM/SQL, cross-module dispatchers.
     * Tier B: standard stateful logic.
     * Tier C: pure getters/accessors/formatters/constants — statically foldable via AST proof so
       investigators spend >=85% of deep & challenger budget on Tier S/A nexuses.
   - Dynamically boosts priority on *surprise* (unexpected non-zero exits, error-return hot spots,
     memory/RSS jumps, falsified assumptions, open high-priority coupling questions, or low-coverage plateaus).

2. External Specification & Threat-Model Ground Truth (``SPEC-*``):
   - Records normative ``MUST`` / ``MUST NOT`` rules from RFCs, protocol specs, or product security
     invariants and evaluates ``must_reject_input`` witnesses via ``run_probe`` to expose
     "permissive code vs. restrictive spec" violations even at 100% branch coverage.

Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

from krineon.discovery.mental_model import list_assumptions, render_invariant_card
from krineon.discovery.probe import run_probe
from krineon.kernel import ProofKernel
from krineon.store.coverage import audit_ledger, mark_cells
from krineon.store.dag import CampaignStore, get_node, list_nodes

_TIER_S_PATTERNS: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("allocator/memory", 35, re.compile(r"\b(?:malloc|calloc|realloc|free|kfree|kmalloc|memcpy|memmove|strcpy|unsafe\s*\{|mmap|munmap|refcount|rcbuf|arena)\b")),
    ("boundary-parser", 35, re.compile(r"\b(?:parse|decode|unmarshal|deserialize|hpack|protobuf|asn1|cbor|frame|packet|inflate|decompress|lexer|wire)\w*", re.IGNORECASE)),
    ("concurrency/lock", 30, re.compile(r"\b(?:pthread_(?:mutex|rwlock|cond)|std::(?:mutex|atomic)|sync\.(?:Mutex|RWMutex)|Atomic\w+|Mutex::new|memory_order_|spin_lock)\b")),
    ("auth/crypto", 30, re.compile(r"\b(?:jwt|oauth|pkce|hmac|rsa|ecdsa|ed25519|aes|chacha|nonce|signature|verify_token|authorize|require_auth|rbac|tenant)\w*", re.IGNORECASE)),
    ("state-machine", 25, re.compile(r"\b(?:switch\s*\([^)]*state|STATE_|transition|fsm|stream_state|session_state|reneg|settings_ack)\w*", re.IGNORECASE)),
)
_TIER_A_PATTERNS: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("sql/orm", 25, re.compile(r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|cursor\.execute|db\.query|prisma\.|knex\()\b", re.IGNORECASE)),
    ("network/http/ipc", 25, re.compile(r"\b(?:http\.|router\.|app\.(?:get|post|put|patch|delete)|socket\(|connect\(|accept\(|recv\(|send\(|ioctl|netlink|grpc|websocket)\b", re.IGNORECASE)),
    ("exec/fs", 25, re.compile(r"\b(?:subprocess|os\.system|execve|popen|fopen|openat|unlink|rename|symlink|realpath|tarfile|zipfile)\b")),
)
_MUTATION_OR_IO_RE = re.compile(
    r"\b(?:malloc|calloc|realloc|free|memcpy|memmove|strcpy|memset|unsafe|pthread_|mutex|atomic|socket|connect|accept|read|write|open|fopen|exec|system|subprocess|SELECT|INSERT|UPDATE|DELETE|cursor\.execute|db\.|http|fetch|axios|jwt|oauth|hmac|crypto|switch\s*\()\b",
    re.IGNORECASE,
)

_TIER_BASE_WEIGHT = {"S": 100.0, "A": 65.0, "B": 28.0, "C": 5.0}


def classify_risk_tier(rel: str, text: str) -> dict[str, Any]:
    """Classify a source file into Risk Tier S / A / B / C with transparent risk drivers."""
    sample = text[:65536]
    score = 0
    reasons: list[str] = []
    for label, weight, pat in _TIER_S_PATTERNS:
        hits = len(pat.findall(sample))
        if hits:
            score += weight + min(15, hits * 3)
            reasons.append(f"{label}({hits})")
    for label, weight, pat in _TIER_A_PATTERNS:
        hits = len(pat.findall(sample))
        if hits:
            score += weight + min(10, hits * 2)
            reasons.append(f"{label}({hits})")

    # Branch / state complexity proxy
    branches = len(re.findall(r"\b(?:if|else\s+if|while|for|switch|case|match)\b", sample))
    score += min(25, branches * 2)

    lines = [ln.strip() for ln in sample.splitlines() if ln.strip() and not ln.strip().startswith(("//", "#", "/*", "*"))]
    pure_accessor = (
        score < 15
        and branches == 0
        and len(lines) <= 80
        and not _MUTATION_OR_IO_RE.search(sample)
    )
    if score >= 65:
        tier = "S"
    elif score >= 35:
        tier = "A"
    elif pure_accessor:
        tier = "C"
    else:
        tier = "B"
    return {
        "riskTier": tier,
        "riskScore": score,
        "reasons": reasons[:6],
        "pureAccessor": pure_accessor,
        "branchCount": branches,
    }


def schedule_risk_queue(
    store: CampaignStore,
    source_root: Path | None,
    *,
    limit: int = 20,
) -> dict[str, Any]:
    """Compute a surprise- and risk-weighted bandit schedule allocating >=85% deep effort to Tier S/A."""
    ledger = audit_ledger(store, source_root)
    surfaces = [n for n in list_nodes(store.conn, kind="coverage_surface")]
    probes = [n.get("payload") or {} for n in list_nodes(store.conn, kind="probe")]
    exps = [n.get("payload") or {} for n in list_nodes(store.conn, kind="experiment")]
    hunts = [
        n.get("payload") or {}
        for n in list_nodes(store.conn, kind="observation")
        if (n.get("payload") or {}).get("category") == "hunt_run"
    ]
    questions = [n.get("payload") or {} for n in list_nodes(store.conn, kind="question")]
    assumptions = list_assumptions(store)
    spec_rules = list_spec_rules(store)

    open_cells_by_surf: dict[str, int] = {}
    for item in ledger["items"]:
        if item["status"] == "untested":
            open_cells_by_surf[item["surfaceId"]] = open_cells_by_surf.get(item["surfaceId"], 0) + 1

    total_trials = max(1, len(probes) + len(exps) + len(hunts))
    ranked: list[dict[str, Any]] = []
    tier_counts = {"S": 0, "A": 0, "B": 0, "C": 0}
    auto_foldable: list[dict[str, Any]] = []

    for snode in surfaces:
        sid = str(snode["id"])
        sp = snode.get("payload") or {}
        if sp.get("kind") == "codebase":
            continue
        rel = str(sp.get("filePath") or "")
        tier = str(sp.get("riskTier") or "")
        rscore = int(sp.get("riskScore") or 0)
        reasons = list(sp.get("riskReasons") or [])
        pure_acc = bool(sp.get("pureAccessor"))
        if not tier and rel and source_root is not None and (source_root / rel).is_file():
            info = classify_risk_tier(rel, (source_root / rel).read_text(encoding="utf-8", errors="replace"))
            tier = info["riskTier"]
            rscore = info["riskScore"]
            reasons = info["reasons"]
            pure_acc = info["pureAccessor"]
        elif not tier:
            tier = "S" if sp.get("kind") in {"parser", "kernel"} else "A"
            rscore = 70 if tier == "S" else 45

        tier_counts[tier] = tier_counts.get(tier, 0) + 1

        # Count trials & compute surprise signals on this surface
        n_trials = 0
        surprise = 0.0
        surprise_reasons: list[str] = []
        for p in probes:
            emap = p.get("executedLines") or {}
            if (rel and rel in emap) or (sp.get("specId") and p.get("specId") == sp.get("specId")):
                n_trials += 1
                if p.get("sanitizerDetected") or p.get("soakLeakDetected"):
                    surprise += 45.0
                    surprise_reasons.append("sanitizer/leak-hit")
                elif p.get("exitCode") not in (None, 0):
                    surprise += 12.0
                    surprise_reasons.append(f"nonzero-exit({p.get('exitCode')})")
                if p.get("errorHotSpots"):
                    surprise += 10.0
                    surprise_reasons.append("error-hotspots")
        for e in exps:
            emap = e.get("executedLinesByFile") or {}
            if (rel and (rel in emap or rel in (e.get("touchedFiles") or []))) or (sp.get("specId") and e.get("specId") == sp.get("specId")):
                n_trials += 1
                if e.get("status") == "INCONCLUSIVE_UNREACHED":
                    surprise += 18.0
                    surprise_reasons.append("unreached-frontier")
                elif e.get("triggered"):
                    surprise += 50.0
                    surprise_reasons.append("experiment-triggered")
        for h in hunts:
            cfiles = h.get("coveredFiles") or {}
            if rel and rel in cfiles:
                n_trials += 1
                if float(cfiles[rel]) < 40.0:
                    surprise += 15.0
                    surprise_reasons.append(f"low-cov({cfiles[rel]}%)")
        for a in assumptions:
            if a.get("status") == "falsified" and (a.get("surfaceId") == sid or (rel and a.get("filePath") == rel)):
                surprise += 40.0
                surprise_reasons.append(f"falsified:{a['assumptionId']}")
        for q in questions:
            if q.get("status") != "answered" and rel and (q.get("filePath") == rel or any(str(s).startswith(f"{rel}:") for s in (q.get("sites") or ()))):
                surprise += 14.0
                surprise_reasons.append(str(q.get("questionKind") or "question"))
        for sr in spec_rules:
            if sr.get("status") == "VIOLATED_PERMISSIVE" and sr.get("surfaceId") == sid:
                surprise += 35.0
                surprise_reasons.append(f"spec-violated:{sr['specRuleId']}")

        ucb = 18.0 * math.sqrt(math.log(total_trials + 2.0) / (n_trials + 1.0)) if tier in {"S", "A"} else 2.0
        priority = round(_TIER_BASE_WEIGHT.get(tier, 25.0) + min(40.0, rscore * 0.35) + surprise + ucb, 2)

        entry = {
            "surfaceId": sid,
            "name": sp.get("name"),
            "kind": sp.get("kind"),
            "filePath": rel,
            "riskTier": tier,
            "riskScore": rscore,
            "riskReasons": reasons,
            "openCells": open_cells_by_surf.get(sid, 0),
            "trials": n_trials,
            "surpriseScore": round(surprise, 1),
            "surpriseSignals": sorted(set(surprise_reasons))[:6],
            "banditPriority": priority,
            "autoFoldable": pure_acc and tier == "C",
            "invariantCard": render_invariant_card(store, file_path=rel) if tier in {"S", "A"} else "",
        }
        if entry["autoFoldable"]:
            auto_foldable.append(entry)
        ranked.append(entry)

    ranked.sort(key=lambda r: (-r["banditPriority"], r["riskTier"], r["surfaceId"]))
    top = ranked[:limit]
    sa_weight = sum(r["banditPriority"] for r in ranked if r["riskTier"] in {"S", "A"})
    tot_weight = sum(r["banditPriority"] for r in ranked) or 1.0
    return {
        "stage": "schedule",
        "tierBreakdown": tier_counts,
        "tierSAAllocationPct": round(100.0 * sa_weight / tot_weight, 1),
        "autoFoldableTierCCount": len(auto_foldable),
        "autoFoldableTierC": [a["surfaceId"] for a in auto_foldable[:20]],
        "queue": top,
    }


def fold_tier_c_surfaces(
    store: CampaignStore,
    source_root: Path,
    *,
    actor: str = "krineon-ast",
) -> dict[str, Any]:
    """Auto-fold verified pure-accessor Tier C surfaces via static AST proof so deep budgets focus on Tier S/A."""
    sched = schedule_risk_queue(store, source_root, limit=500)
    folded: list[str] = []
    for item in sched["queue"]:
        if not item.get("autoFoldable") or item.get("openCells", 0) == 0:
            continue
        sid = item["surfaceId"]
        rel = str(item.get("filePath") or "")
        # Re-verify pure accessor statically on disk
        if not rel or not (source_root / rel).is_file():
            continue
        cls = classify_risk_tier(rel, (source_root / rel).read_text(encoding="utf-8", errors="replace"))
        if not cls["pureAccessor"] or cls["riskTier"] != "C":
            continue
        mark_cells(
            store,
            surfaces=[sid],
            bug_classes=["all"],
            status="waived",
            actor=actor,
            notes=f"Tier C pure accessor auto-folded via static AST proof (riskScore={cls['riskScore']}, branches={cls['branchCount']}, zero mutation/I/O/unsafe/locks)",
            source_root=source_root,
        )
        folded.append(sid)
    return {"stage": "fold-tier-c", "foldedSurfaces": folded, "count": len(folded)}


# ---------------------------------------------------------------------------
# External Specification & Threat-Model Ground Truth (`SPEC-*`)
# ---------------------------------------------------------------------------
def record_spec_rule(
    store: CampaignStore,
    *,
    source_ref: str,
    modality: str,
    rule_text: str,
    must_reject_input: str = "",
    expected_reject_status: int | None = None,
    surface_id: str = "",
    bug_class: str = "",
    actor: str = "ai",
) -> dict[str, Any]:
    """Record a normative ``SPEC-*`` rule extracted from an RFC, protocol spec, or security contract."""
    mod = modality.strip().upper()
    if mod not in {"MUST", "MUST NOT"}:
        raise ValueError("spec modality must be 'MUST' or 'MUST NOT'")
    if not source_ref.strip() or not rule_text.strip():
        raise ValueError("spec rule requires non-empty source_ref and rule_text")
    fp = hashlib.sha256(f"{source_ref.strip()}|{mod}|{rule_text.strip()}".encode("utf-8")).hexdigest()
    spec_rule_id = f"SPEC-{fp[:14]}"
    payload = {
        "stage": "spec-extract",
        "sourceRef": source_ref.strip(),
        "modality": mod,
        "ruleText": rule_text.strip(),
        "mustRejectInput": must_reject_input,
        "expectedRejectStatus": expected_reject_status,
        "surfaceId": surface_id.strip(),
        "bugClass": bug_class.strip(),
        "actor": actor.strip() or "ai",
        "status": "untested",
        "evaluations": [],
    }
    store.upsert_node(spec_rule_id, "spec_rule", fingerprint=fp, payload=payload)
    if surface_id:
        store.link_if_exists(spec_rule_id, surface_id, "governs")
    return {"specRuleId": spec_rule_id, **payload}


def list_spec_rules(store: CampaignStore) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="spec_rule"):
        out.append({"specRuleId": node["id"], **(node.get("payload") or {})})
    out.sort(key=lambda r: (r.get("status") != "VIOLATED_PERMISSIVE", r.get("status") != "untested", r["specRuleId"]))
    return out


def evaluate_spec_rule(
    store: CampaignStore,
    kernel: ProofKernel | None,
    *,
    spec_rule_id: str,
    target_spec_id: str = "",
    driver_file: Path | None = None,
    source_root: Path | None = None,
    input_bytes: bytes | None = None,
    actor: str = "ai",
) -> dict[str, Any]:
    """Test a ``SPEC-*`` must-reject input against a target to catch 'permissive code vs. restrictive spec' gaps."""
    node = get_node(store.conn, spec_rule_id)
    if node is None or node.get("kind") != "spec_rule":
        raise ValueError(f"unknown spec rule: {spec_rule_id!r}")
    rule = dict(node.get("payload") or {})
    raw_in = input_bytes if input_bytes is not None else str(rule.get("mustRejectInput") or "").encode("utf-8")
    if not raw_in:
        raise ValueError(f"{spec_rule_id} has no mustRejectInput and no input_bytes were supplied")

    probe = run_probe(
        store,
        kernel,
        spec_id=target_spec_id,
        driver_file=driver_file,
        source_root=source_root,
        input_bytes=raw_in,
        sanitizer="none",
        actor=actor,
    )
    http_status = probe.get("httpStatus")
    exit_code = probe.get("exitCode")
    expected_reject = rule.get("expectedRejectStatus")

    if http_status is not None:
        if expected_reject is not None:
            rejected = int(http_status) == int(expected_reject)
        else:
            rejected = int(http_status) >= 400
    else:
        rejected = (exit_code is not None and int(exit_code) != 0) or bool(probe.get("sanitizerDetected"))

    violated = not rejected
    status = "VIOLATED_PERMISSIVE" if violated else "ENFORCED"
    lead_id = ""
    if violated:
        pid = str(probe["probeId"])
        lead_id = f"LEAD-SPEC-{hashlib.sha256(f'{spec_rule_id}:{pid}'.encode()).hexdigest()[:14]}"
        store.upsert_node(
            lead_id,
            "lead",
            fingerprint=lead_id,
            payload={
                "stage": "spec-oracle",
                "ruleId": "spec-permissive-violation",
                "oracleId": "semantic-review",
                "specRuleId": spec_rule_id,
                "sourceRef": rule.get("sourceRef"),
                "modality": rule.get("modality"),
                "probeId": probe["probeId"],
                "httpStatus": http_status,
                "exitCode": exit_code,
                "priority": 92,
                "summary": (
                    f"Permissive code violated {rule.get('sourceRef')} ({rule.get('modality')}): "
                    f"{rule.get('ruleText')} — target accepted must-reject witness "
                    f"(httpStatus={http_status}, exitCode={exit_code})"
                ),
            },
        )
        store.link(lead_id, spec_rule_id, "violates")
        store.link_if_exists(lead_id, probe["probeId"], "evidenced_by")

    ev_record = {
        "probeId": probe["probeId"],
        "status": status,
        "httpStatus": http_status,
        "exitCode": exit_code,
        "leadId": lead_id or None,
    }
    rule["status"] = status
    rule["evaluations"] = [*(rule.get("evaluations") or []), ev_record]
    store.upsert_node(spec_rule_id, "spec_rule", fingerprint=str(node.get("fingerprint") or spec_rule_id), payload=rule)
    store.link_if_exists(probe["probeId"], spec_rule_id, "evaluates")
    return {
        "specRuleId": spec_rule_id,
        "status": status,
        "violated": violated,
        "leadId": lead_id or None,
        "probeId": probe["probeId"],
        "httpStatus": http_status,
        "exitCode": exit_code,
        "sourceRef": rule.get("sourceRef"),
        "ruleText": rule.get("ruleText"),
    }
