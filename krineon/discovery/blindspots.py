"""Mechanical Coverage-Diff, Blindspot & Lockfile Version-Drift Audit (`krineon blindspots`).

Inspired by fourfold's Phase 1.5 coverage scan, blindspot-hunter lenses, and
lockfile version-drift detection. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import list_cleanroom_files
from krineon.store.chains import confirmed_hypotheses
from krineon.store import CampaignStore, list_nodes, list_verdicts
from krineon.store.coverage import audit_ledger

_SOURCE_AND_CFG_EXTS = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".py",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".rb",
    ".php", ".cs", ".sh", ".service", ".socket", ".timer", ".path", ".conf", ".rules",
})
NON_SHIPPED_TOOLING_RE = re.compile(
    r"(?:^|/)(?:bench|benches|benchmarks?|eval|evals|example|examples|codemod|codemods)(?:/|$)",
    re.IGNORECASE,
)
TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|fixtures?|bench|benches|benchmarks?|eval|evals|example|examples|codemod|codemods|testdata|mocks?)(?:/|$)|"
    r"(?:_test|\.test|\.spec)\.[A-Za-z0-9]+$",
    re.IGNORECASE,
)
_SEC_DEP_RE = re.compile(
    r"(?:crypto|tls|ssl|rustls|ring|ed25519|rsa|ecdsa|secp|curve|bls|jubjub|halo2|bellman|"
    r"x509|pkcs|asn1|der|pem|jwt|jwk|jose|webtoken|oauth|auth|sha\d|aes|chacha|blake|hmac|argon|"
    r"bcrypt|scrypt|hkdf|kdf|pbkdf|pgp|ssh|sodium|nacl|http|hyper|reqwest|axum|actix|tonic|grpc|"
    r"dbus|zbus|serde|rkyv|prost|protobuf|bincode|pickle|yaml|xml|tar|zip|zstd|xz|flate|"
    r"lzma|gzip|bzip|sql|url|uri|regex|wasm|v8|sandbox|seccomp|cap)",
    re.IGNORECASE,
)
_CARGO_PKG_RE = re.compile(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', re.MULTILINE)
_WORKER_PRUNE_DIRS = frozenset({"target", "node_modules", ".git", ".venv", "venv", "build", "dist", "runtime", "rootfs", "cache", "work", "deps", "__pycache__", "objects"})
_PATH_TOKEN_RE = re.compile(r"[A-Za-z0-9_.\-/]+\.[A-Za-z0-9_]{1,12}")


def _detect_lockfile_drift(root: Path) -> dict[str, Any]:
    """Detect packages pinned at multiple distinct versions in Cargo.lock / package-lock.json."""
    by_pkg: dict[str, set[str]] = defaultdict(set)
    lockfiles = list(list_cleanroom_files(root, globs=["Cargo.lock", "package-lock.json"]).get("files") or [])
    for rel in lockfiles:
        lock = root / rel
        try:
            text = lock.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if rel.endswith("Cargo.lock"):
            for name, ver in _CARGO_PKG_RE.findall(text):
                by_pkg[f"cargo:{name}"].add(ver)
            continue
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            continue
        pkgs = doc.get("packages") if isinstance(doc, dict) else None
        if isinstance(pkgs, dict):
            for key, info in pkgs.items():
                ver = str(info.get("version") or "").strip() if isinstance(info, dict) else ""
                pkg_name = key.rsplit("node_modules/", 1)[-1] if key else ""
                if ver and pkg_name:
                    by_pkg[f"npm:{pkg_name}"].add(ver)

    sec_drift: list[dict[str, Any]] = []
    other_drift = 0
    for pkg_key, versions in sorted(by_pkg.items()):
        if len(versions) < 2:
            continue
        eco, name = pkg_key.split(":", 1)
        if _SEC_DEP_RE.search(name):
            sec_drift.append({"ecosystem": eco, "package": name, "versions": sorted(versions), "versionCount": len(versions)})
        else:
            other_drift += 1
    return {
        "lockfilesScanned": lockfiles,
        "securityCriticalDrift": sec_drift,
        "securityCriticalDriftCount": len(sec_drift),
        "otherMultiVersionCount": other_drift,
    }


def _reviewed_files(store: CampaignStore, ledger: dict[str, Any]) -> set[str]:
    """Files someone verified, dynamically probed/experimented on, patched, wrote a lead about, suppressed or decided.

    Pre-pass, compose, invariant and sibling-sweep nodes are pattern matches, not reviews.
    """
    reviewed = {c["filePath"] for c in ledger["items"] if c["status"] in {"clean", "vulnerable"}}
    for node in list_nodes(store.conn):
        payload = node.get("payload") or {}
        kind = str(node.get("kind") or "")
        analyst_lead = kind == "lead" and payload.get("stage") == "worker-lead"
        territory_chunk = kind == "territory_map" and payload.get("kind") == "chunk"
        dynamic_exp = kind == "experiment" and (payload.get("targetReached") is True or bool(payload.get("executedLinesByFile")))
        dynamic_probe = kind == "probe" and bool(payload.get("executedLines"))
        dynamic_hunt = kind == "observation" and payload.get("category") == "hunt_run" and payload.get("origin") != "auto-smoke"
        if kind in {"run", "patch", "suppression"} or analyst_lead or territory_chunk or dynamic_exp or dynamic_probe or dynamic_hunt:
            reviewed.update([payload.get("filePath"), *(payload.get("touchedFiles") or [])])
            for fmap in (payload.get("executedLinesByFile"), payload.get("executedLines"), payload.get("coveredFiles")):
                if isinstance(fmap, dict):
                    reviewed.update(fmap.keys())
    return {str(rel).strip() for rel in reviewed if rel}


def _collect_store_touched_files(store: CampaignStore) -> tuple[dict[str, set[str]], dict[str, Any]]:
    touched: dict[str, set[str]] = defaultdict(set)
    assumptions_count = 0
    unverified_chains: list[dict[str, Any]] = []
    settled = confirmed_hypotheses(store)
    oracle_counts: Counter[str] = Counter()
    tier_counts: Counter[str] = Counter()

    for node in list_nodes(store.conn):
        kind, payload = str(node.get("kind") or ""), node.get("payload") or {}
        if not isinstance(payload, dict):
            continue
        fp = str(payload.get("filePath") or "").strip()
        if fp:
            touched[kind].add(fp)
        for tf in payload.get("touchedFiles") or []:
            if isinstance(tf, str) and tf.strip():
                touched[kind].add(tf.strip())
        if kind == "hypothesis" and payload.get("stage") == "compose-attack-graph":
            for lnk in payload.get("writeConsumeLinks") or []:
                if isinstance(lnk, dict) and str(lnk.get("writer") or "").strip():
                    touched[kind].add(str(lnk["writer"]).split(":", 1)[0].strip())
            if payload.get("complete") and node["id"] not in settled:
                unverified_chains.append({"chainId": node["id"], "tool": payload.get("tool"), "filePath": fp, "line": payload.get("line")})
        if payload.get("deploymentAssumptions"):
            assumptions_count += len(payload["deploymentAssumptions"])

    for v in list_verdicts(store.conn):
        tier_counts[str(v.get("proofTier") or "unknown")] += 1
        try:
            rec = json.loads(store.get_blob(str(v["receiptBlobSha256"])).decode("utf-8"))
        except Exception:
            rec = {}
        oracle_counts[str(rec.get("oracleId") or "unknown")] += 1

    return touched, {
        "oracleVerdictCounts": dict(oracle_counts),
        "proofTierVerdictCounts": dict(tier_counts),
        "unverifiedCompleteChains": unverified_chains,
        "recordedDeploymentAssumptions": assumptions_count,
    }


def _scan_worker_dossiers(campaign_root: Path, known_files: set[str]) -> set[str]:
    workers_dir, referenced = campaign_root / "workers", set()
    if not workers_dir.is_dir() or not known_files:
        return referenced
    by_base: dict[str, list[str]] = defaultdict(list)
    for rel in known_files:
        by_base[rel.rsplit("/", 1)[-1]].append(rel)
    scanned = 0
    for cur_dir, dirnames, filenames in os.walk(workers_dir, topdown=True, followlinks=False, onerror=lambda _e: None):
        cur = Path(cur_dir)
        depth = len(cur.relative_to(workers_dir).parts)
        dirnames[:] = [] if depth >= 3 else [d for d in sorted(dirnames) if d.lower() not in _WORKER_PRUNE_DIRS and not (cur / d).is_symlink()]
        for fname in sorted(filenames):
            if scanned >= 256:
                return referenced
            path = cur / fname
            if path.is_symlink() or path.suffix.lower() not in {".json", ".md", ".txt"}:
                continue
            try:
                if not path.is_file() or path.stat().st_size > 262_144:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            for tok in _PATH_TOKEN_RE.findall(text):
                norm = tok.lstrip("./")
                if norm in known_files:
                    referenced.add(norm)
                else:
                    for rel in by_base.get(norm.rsplit("/", 1)[-1], ()):
                        if norm.endswith(f"/{rel}") or norm == rel:
                            referenced.add(rel)
    return referenced


def resolve_source_root(store: CampaignStore, source_root: Path | None) -> Path:
    if source_root is not None:
        resolved = source_root.expanduser().resolve()
        if not resolved.is_dir():
            raise ValueError(f"blindspots source directory does not exist: {resolved}")
        return resolved
    for chk in reversed(list_nodes(store.conn, kind="isolated_checkout")):
        iso = str((chk.get("payload") or {}).get("isolatedPath") or "").strip()
        if iso and Path(iso).is_dir():
            return Path(iso).resolve()
    raise ValueError("blindspots requires --source or a recorded isolated_checkout in store/krineon.db")


def run_blindspot_audit(
    store: CampaignStore,
    source_root: Path | None = None,
    *,
    max_unexamined_sample: int = 40,
) -> dict[str, Any]:
    """Compute file/package coverage diff, oracle asymmetry, and lockfile version drift."""
    root = resolve_source_root(store, source_root)
    all_clean = [rel for rel in (list_cleanroom_files(root).get("files") or []) if Path(rel).suffix.lower() in _SOURCE_AND_CFG_EXTS]
    prod_files = [rel for rel in all_clean if not TEST_PATH_RE.search(rel)]
    test_files = [rel for rel in all_clean if TEST_PATH_RE.search(rel)]
    all_set, prod_set = set(all_clean), set(prod_files)

    touched_by_kind, signals = _collect_store_touched_files(store)
    store_touched = set().union(*touched_by_kind.values()) if touched_by_kind else set()
    worker_refs = _scan_worker_dossiers(store.root, prod_set)

    ledger = audit_ledger(store, root)
    reviewed = _reviewed_files(store, ledger)
    examined_prod = (reviewed | worker_refs) & prod_set
    unexamined_prod = sorted(prod_set - examined_prod)
    stale_paths = sorted(p for p in store_touched if p and p not in all_set and not (root / p).exists())

    pkg_total: Counter[str] = Counter()
    pkg_examined: Counter[str] = Counter()
    for rel in prod_files:
        pkg = Path(rel).parts[0] if len(Path(rel).parts) > 1 else "."
        pkg_total[pkg] += 1
        if rel in examined_prod:
            pkg_examined[pkg] += 1
    zero_pkgs = [
        {"package": pkg, "productionFiles": cnt}
        for pkg, cnt in sorted(pkg_total.items(), key=lambda x: (-x[1], x[0]))
        if pkg_examined[pkg] == 0
    ]

    drift = _detect_lockfile_drift(root)
    blindspots: list[dict[str, Any]] = []
    untested = ledger["counts"]["untested"]
    if untested or not ledger["cells"]:
        gap = f"{untested} of {ledger['cells']} coverage ledger cells are untested." if untested else "There is no coverage ledger; run `coverage seed`."
        blindspots.append({"lens": "coverage-ledger", "severity": "high", "summary": gap})
    if zero_pkgs:
        top = ", ".join(f"{p['package']} ({p['productionFiles']})" for p in zero_pkgs[:5])
        blindspots.append({"lens": "file-coverage-diff", "severity": "high", "summary": f"{len(zero_pkgs)} top-level package(s) have 0% coverage: {top}."})
    oc = signals["oracleVerdictCounts"]
    mem_n = sum(oc.get(k, 0) for k in ("asan-fault", "ubsan-fault", "controlled-pc", "kasan-splat", "kcsan-race"))
    bnd_n = sum(oc.get(k, 0) for k in ("native-path-escape", "native-integrity-bypass", "native-command-exec"))
    if mem_n > 0 and bnd_n == 0:
        blindspots.append({"lens": "asymmetric-oracle-density", "severity": "medium", "summary": "Only memory-safety verdicts recorded; zero native integrity/boundary/command-exec checks exercised."})
    elif bnd_n > 0 and mem_n == 0:
        blindspots.append({"lens": "asymmetric-oracle-density", "severity": "medium", "summary": "Only boundary/integrity verdicts recorded; zero memory-safety/sanitizer checks exercised."})
    tc = signals["proofTierVerdictCounts"]
    if tc and tc.get("stock-ingress", 0) == 0:
        blindspots.append({"lens": "proof-tier-asymmetry", "severity": "medium", "summary": "No stock-ingress verdicts recorded; all verification evidence is currently harness-only or non-default-config."})
    if signals["unverifiedCompleteChains"]:
        blindspots.append({"lens": "unverified-compositional-chains", "severity": "high", "summary": f"{len(signals['unverifiedCompleteChains'])} complete compositional attack chain(s) discovered by compose remain unverified."})
    if drift["securityCriticalDriftCount"] > 0:
        sample = ", ".join(f"{d['package']} ({'/'.join(d['versions'])})" for d in drift["securityCriticalDrift"][:5])
        blindspots.append({"lens": "lockfile-version-drift", "severity": "medium", "summary": f"{drift['securityCriticalDriftCount']} security-critical dependency(ies) pinned at multiple versions: {sample}."})
    if stale_paths:
        blindspots.append({"lens": "stale-store-entries", "severity": "low", "summary": f"{len(stale_paths)} file path(s) referenced in store/krineon.db do not exist in the inspected tree."})

    ratio = round(len(examined_prod) / len(prod_files), 4) if prod_files else 1.0
    result: dict[str, Any] = {
        "schemaVersion": 1,
        "stage": "blindspots",
        "source": str(root),
        "coverage": {
            "totalProductionFiles": len(prod_files),
            "totalTestFiles": len(test_files),
            "storeTouchedFiles": len(store_touched & prod_set),
            "scannerOnlyFiles": len((store_touched & prod_set) - examined_prod),
            "reviewedFiles": len(reviewed & prod_set),
            "workerReferencedFiles": len(worker_refs),
            "examinedProductionFiles": len(examined_prod),
            "unexaminedProductionFiles": len(unexamined_prod),
            "coverageRatio": ratio,
            "zeroCoveragePackages": zero_pkgs[:25],
            "unexaminedSample": unexamined_prod[:max_unexamined_sample],
            "staleStorePaths": stale_paths[:20],
        },
        "ledger": {key: ledger[key] for key in ("surfaces", "cells", "counts")},
        "asymmetry": signals,
        "versionDrift": drift,
        "blindspots": blindspots,
    }
    digest = hashlib.sha256(json.dumps(result["coverage"], sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    store.upsert_node(
        f"OBS-BLIND-{digest[:14]}",
        "observation",
        fingerprint=digest,
        payload={
            "category": "blindspot_audit",
            "coverageRatio": ratio,
            "unexaminedProductionFiles": len(unexamined_prod),
            "zeroCoveragePackageCount": len(zero_pkgs),
            "securityCriticalDriftCount": drift["securityCriticalDriftCount"],
            "blindspotCount": len(blindspots),
        },
    )
    return result
