"""Stage-0 Pre-Pass (<5s): manifest/lockfile parsing + fast structural lead scan.

Writes prioritized `kind='lead'` nodes into the single CampaignStore DAG while
automatically skipping active (non-stale) `kind='suppression'` nodes.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from krineon.discovery.cleanroom import is_cleanroom_excluded
from krineon.discovery.source_graph import CallGraph, source_functions
from krineon.kernel.exclusions import is_dev_server_only_path
from krineon.store import CampaignStore, find_active_suppression, hash_source_snippet

MANIFEST_FILENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Cargo.lock",
        "go.sum",
        "poetry.lock",
        "requirements.txt",
        "pyproject.toml",
        "CMakeLists.txt",
        "Makefile",
    }
)

_IGNORED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "target"})

# Lightweight structural patterns (language suffixes, rule id, oracle hint, regex, description)
_STRUCTURAL_RULES: tuple[tuple[frozenset[str], str, str, re.Pattern[str], str], ...] = (
    (
        frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}),
        "native-unbounded-copy",
        "asan-fault",
        re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\("),
        "Unbounded C buffer copy call requires length validation review.",
    ),
    (
        frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}),
        "native-memcpy-length",
        "asan-fault",
        re.compile(r"\b(?:memcpy|memmove)\s*\("),
        "Explicit memory copy site candidate for bounds verification.",
    ),
    (
        frozenset({".py"}),
        "python-dynamic-eval",
        "web-authz-mutation",
        re.compile(r"\b(?:subprocess\.(?:run|Popen)\([^)]*shell\s*=\s*True|pickle\.loads\s*\()"),
        "Dynamic command or deserialization boundary candidate.",
    ),
    (
        frozenset({".py"}),
        "python-argv-option-injection",
        "native-command-exec",
        re.compile(r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)|create_subprocess_exec)\s*\("),
        "List-based subprocess invocation requires argument-position / leading-'-' option-injection review (run `krineon compose`).",
    ),
    (
        frozenset({".rs", ".go"}),
        "native-argv-option-injection",
        "native-command-exec",
        re.compile(r"\b(?:Command::new|exec\.Command)\s*\("),
        "External command invocation requires argument-position / IPC authority-switch review (run `krineon compose`).",
    ),
    (
        frozenset({".js", ".ts", ".jsx", ".tsx"}),
        "js-dynamic-sink",
        "web-cross-tenant-read",
        re.compile(r"\b(?:innerHTML\s*=|dangerouslySetInnerHTML|child_process\.(?:exec|spawn|execFile)\s*\()"),
        "Client or runtime subprocess/sink boundary candidate.",
    ),
)


def _parse_manifest_packages(path: Path) -> int:
    name = path.name
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    if name == "package-lock.json":
        try:
            doc = json.loads(text)
            if isinstance(doc.get("packages"), dict):
                return max(0, len(doc["packages"]) - 1)
            if isinstance(doc.get("dependencies"), dict):
                return len(doc["dependencies"])
        except json.JSONDecodeError:
            return 0
    if name == "requirements.txt":
        return sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    if name == "Cargo.lock":
        return text.count("[[package]]")
    if name == "go.sum":
        return len({ln.split()[0] for ln in text.splitlines() if ln.strip() and len(ln.split()) >= 2})
    return 1


def _run_optional_osv(source_root: Path, timeout: float = 3.0) -> list[dict[str, Any]]:
    binary = shutil.which("osv-scanner")
    if not binary:
        return []
    try:
        proc = subprocess.run(
            [binary, "--format=json", "--recursive", str(source_root)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    findings: list[dict[str, Any]] = []
    for res in data.get("results", []) if isinstance(data, dict) else []:
        src_path = str((res.get("source") or {}).get("path") or "")
        for pkg in res.get("packages", []):
            for vuln in pkg.get("vulnerabilities", []):
                findings.append(
                    {
                        "ruleId": f"osv/{vuln.get('id', 'unknown')}",
                        "oracleId": "manifest-review",
                        "filePath": src_path,
                        "line": 1,
                        "summary": str(vuln.get("summary") or vuln.get("id") or "dependency advisory"),
                        "priority": 90,
                    }
                )
    return findings


def _run_optional_semgrep(source_root: Path, timeout: float = 3.0) -> list[dict[str, Any]]:
    binary = shutil.which("semgrep")
    if not binary:
        return []
    try:
        proc = subprocess.run(
            [binary, "--config", "auto", "--json", "--quiet", "--metrics=off", str(source_root)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    leads: list[dict[str, Any]] = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        raw_path = Path(str(item.get("path") or ""))
        try:
            rel = raw_path.resolve().relative_to(source_root.resolve()).as_posix()
        except ValueError:
            rel = str(raw_path)
        leads.append(
            {
                "ruleId": str(item.get("check_id") or "semgrep-rule"),
                "oracleId": "static-lead",
                "filePath": rel,
                "line": int((item.get("start") or {}).get("line") or 1),
                "summary": str((item.get("extra") or {}).get("message") or "semgrep structural hit"),
                "priority": 80,
            }
        )
    return leads


def _query_warm_joern(endpoint: str, root: Path, *, timeout: float = 2.0) -> tuple[dict[str, Any] | None, str]:
    """Query a warm ``joern --server`` HTTP endpoint (``POST /query-sync``) with workspace root verification.

    Extracts ``root`` (``cpg.metaData.root``), call ``edges``, ``pointsTo`` type bindings, and
    ``dataflowSlices`` (caller argument -> callee parameter) and refuses to merge when the warm
    Joern server has a different repository loaded.
    """
    url = endpoint.rstrip("/") + "/query-sync"
    expression = (
        'def esc(s: String) = s.replace("\\\\","\\\\\\\\").replace("\\"","\\\\\\""); '
        'val rt = cpg.metaData.root.headOption.getOrElse(""); '
        'val es = cpg.call.take(500).map(c => "[\\"" + esc(c.method.name) + "\\",\\"" + esc(c.name) + "\\"]").l.distinct; '
        'val pts = (cpg.local.l ++ cpg.parameter.l).filter(n => n.typeFullName.nonEmpty && n.typeFullName != "ANY").take(400)'
        '.groupBy(_.name).map { case (k, vs) => "\\"" + esc(k) + "\\":[" + vs.map(v => "\\"" + esc(v.typeFullName) + "\\"").distinct.take(8).mkString(",") + "]" }.toList; '
        'val sls = cpg.call.take(400).flatMap(c => c.argument.filter(_.isIdentifier).zip(c.callee.parameter.l).map { case (a, p) => '
        '"{\\"caller\\":\\"" + esc(c.method.name) + "\\",\\"callee\\":\\"" + esc(c.name) + "\\",\\"sourceParam\\":\\"" + esc(a.code) + "\\",\\"targetParam\\":\\"" + esc(p.name) + "\\"}" }).l.distinct.take(400); '
        'println("{\\"root\\":\\"" + esc(rt) + "\\",\\"edges\\":[" + es.mkString(",") + "],\\"pointsTo\\":{" + pts.mkString(",") + "},\\"dataflowSlices\\":[" + sls.mkString(",") + "]}")'
    )
    req = urllib.request.Request(
        url,
        data=json.dumps({"query": expression}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=max(0.5, timeout)) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except (OSError, urllib.error.URLError, ValueError):
        return None, f"warm joern endpoint {endpoint} unreachable"
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, f"warm joern endpoint {endpoint} returned non-JSON payload"

    parsed: dict[str, Any] | None = None
    if isinstance(payload, dict):
        if any(k in payload for k in ("edges", "pointsTo", "dataflowSlices")):
            parsed = payload
        else:
            stdout_text = str(payload.get("stdout") or payload.get("result") or "")
            for line in reversed(stdout_text.splitlines()):
                s = line.strip()
                if s.startswith("{") and any(k in s for k in ('"edges"', '"pointsTo"', '"dataflowSlices"')):
                    try:
                        cand = json.loads(s)
                        if isinstance(cand, dict) and any(k in cand for k in ("edges", "pointsTo", "dataflowSlices")):
                            parsed = cand
                            break
                    except ValueError:
                        continue
    if parsed is None:
        return None, f"warm joern endpoint {endpoint} returned no CPG data"

    loaded_root = str(parsed.get("root") or "").strip()
    if loaded_root:
        try:
            expected_resolved = root.expanduser().resolve()
            loaded_resolved = Path(loaded_root).expanduser().resolve()
        except OSError:
            expected_resolved, loaded_resolved = root, Path(loaded_root)
        if loaded_resolved != expected_resolved:
            return (
                None,
                f"warm joern server loaded foreign workspace {loaded_root!r} (expected {str(expected_resolved)!r}); skipping merge",
            )
    return parsed, ""


def _run_optional_external_cpg(
    root: Path,
    cpg_dir: Path,
    *,
    timeout: float = 2.0,
    joern_endpoint: str | None = None,
    cold_timeout: float | None = None,
) -> tuple[dict[str, Any] | None, str, str]:
    """Query a warm Joern server or invoke bounded Joern/SVF binaries to enrich the unified prepass CPG."""
    note = ""
    endpoint = (joern_endpoint or os.environ.get("KRINEON_JOERN_ENDPOINT") or "").strip()
    if endpoint:
        warm_doc, warm_note = _query_warm_joern(endpoint, root, timeout=min(max(1.0, timeout), 3.0))
        if warm_doc is not None:
            return warm_doc, "joern-server", ""
        note = warm_note or f"warm joern endpoint {endpoint} unreachable or returned no edges"

    joern_parse = shutil.which("joern-parse")
    joern_bin = shutil.which("joern")
    if joern_parse and joern_bin:
        cpg_bin = cpg_dir / "joern.cpg.bin"
        env_to = os.environ.get("KRINEON_EXTERNAL_CPG_TIMEOUT", "").strip()
        try:
            env_timeout = float(env_to) if env_to else 0.0
        except ValueError:
            env_timeout = 0.0
        eff_timeout = cold_timeout if cold_timeout is not None else (env_timeout if env_timeout > 0 else timeout)
        eff_timeout = max(1.0, float(eff_timeout))
        try:
            p1 = subprocess.run(
                [joern_parse, str(root), "-o", str(cpg_bin)],
                capture_output=True,
                text=True,
                check=False,
                timeout=eff_timeout,
            )
            if p1.returncode == 0 and cpg_bin.is_file():
                script = (
                    'importCpg("' + str(cpg_bin).replace("\\", "/") + '");'
                    'val es = cpg.call.flatMap(c => c.method.name :: Nil).l;'
                    'println("{" + "\\"edges\\":[" + cpg.call.take(500).map(c => "[\\"" + c.method.name + "\\",\\"" + c.name + "\\"]").l.distinct.mkString(",") + "]}");'
                )
                p2 = subprocess.run(
                    [joern_bin, "--eval", script],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=eff_timeout,
                )
                for line in reversed(p2.stdout.splitlines()):
                    if line.strip().startswith("{") and '"edges"' in line:
                        return json.loads(line.strip()), "joern", ""
        except subprocess.TimeoutExpired:
            note = (
                f"cold joern timed out after {eff_timeout:.1f}s (JVM startup typically takes 4-8s); "
                "pass --joern-endpoint / KRINEON_JOERN_ENDPOINT for a warm joern --server or raise --external-cpg-timeout"
            )
        except (OSError, ValueError):
            pass
    wpa = shutil.which("wpa")
    if wpa:
        bc_files = sorted(root.rglob("*.bc"))[:1]
        if bc_files:
            try:
                p = subprocess.run(
                    [wpa, "-ander", "-dump-callgraph", str(bc_files[0])],
                    cwd=str(cpg_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=max(1.0, timeout),
                )
                dot = cpg_dir / "callgraph_final.dot"
                if p.returncode == 0 and dot.is_file():
                    dot_txt = dot.read_text(encoding="utf-8", errors="replace")
                    labels = dict(re.findall(r'(Node0x[0-9a-f]+)\s*\[[^\]]*label="\{([^}|"]+)', dot_txt))
                    edges = [
                        [labels[src], labels[dst]]
                        for src, dst in re.findall(r"(Node0x[0-9a-f]+)(?::\w+)?\s*->\s*(Node0x[0-9a-f]+)", dot_txt)
                        if src in labels and dst in labels and labels[src] != labels[dst]
                    ]
                    if edges:
                        return {"edges": edges[:500]}, "svf-wpa", ""
            except (OSError, subprocess.TimeoutExpired):
                pass
    return None, "", note


def _build_unified_cpg_artifact(
    store: CampaignStore,
    root: Path,
    indexed_sources: list[tuple[str, str]],
    *,
    priority_rels: set[str] | None = None,
    enable_external: bool = False,
    budget_seconds: float = 1.8,
    joern_endpoint: str | None = None,
    external_cpg_timeout: float | None = None,
) -> dict[str, Any]:
    """Build a unified Tree-sitter + CallGraph (+ optional warm Joern / SVF) CPG export directly inside prepass."""
    deadline = time.monotonic() + budget_seconds
    pri = priority_rels or set()
    ordered = sorted(indexed_sources, key=lambda item: (item[0] not in pri, item[0]))
    parsed: list[tuple[str, str, list[Any]]] = []
    for rel, text in ordered[:1500]:
        if time.monotonic() >= deadline:
            break
        parsed.append((rel, text, source_functions(rel, text)))
    graph = CallGraph(parsed)
    cpg_dir = store.root / "cpg"
    cpg_dir.mkdir(parents=True, exist_ok=True)
    # Auto-ingest any repo-local .krineon-cpg.json if present so downstream stages get a single merged CPG.
    local_cpg = root / ".krineon-cpg.json"
    if local_cpg.is_file():
        try:
            doc = json.loads(local_cpg.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                graph.inject_cpg(doc)
        except (OSError, ValueError):
            pass
    ext_tool = ""
    ext_note = ""
    if enable_external or joern_endpoint or os.environ.get("KRINEON_JOERN_ENDPOINT"):
        ext_doc, ext_tool, ext_note = _run_optional_external_cpg(
            root,
            cpg_dir,
            timeout=max(1.0, min(2.0, deadline - time.monotonic() + 1.0)),
            joern_endpoint=joern_endpoint,
            cold_timeout=external_cpg_timeout,
        )
        if ext_doc:
            graph.inject_cpg(ext_doc)

    edges: list[list[str]] = []
    seen_edges: set[tuple[str, str]] = set()
    points_to: dict[str, set[str]] = {}
    slices: list[dict[str, str]] = []

    for fn in graph.functions:
        for var_name, ty in fn.var_types.items():
            points_to.setdefault(var_name, set()).add(ty)
        for target in (*graph.callees.get(id(fn), {}).values(), *graph.extra_callees.get(id(fn), ())):
            if target is not None and target is not fn and (fn.name, target.name) not in seen_edges:
                seen_edges.add((fn.name, target.name))
                edges.append([fn.name, target.name])
        kwargs_list = fn.call_kwargs if len(fn.call_kwargs) == len(fn.calls) else [{} for _ in fn.calls]
        for label, args, kwargs in zip(fn.labels, fn.call_args, kwargs_list):
            target = graph.callees.get(id(fn), {}).get(label)
            if target is None or target is fn or not target.params:
                continue
            for idx, arg in enumerate(args):
                if arg and idx < len(target.params) and len(slices) < 600:
                    slices.append(
                        {"caller": fn.name, "callee": target.name, "sourceParam": arg, "targetParam": target.params[idx]}
                    )
            for k, v in kwargs.items():
                if v and k in target.params and len(slices) < 600:
                    slices.append({"caller": fn.name, "callee": target.name, "sourceParam": v, "targetParam": k})
    for iface, impls in graph.impls.items():
        points_to.setdefault(iface, set()).update(impls)
    for sym, pts in graph.points_to.items():
        points_to.setdefault(sym, set()).update(pts)
    for sl in graph.cpg_slices:
        if len(slices) < 600:
            slices.append(sl)

    cpg_payload: dict[str, Any] = {
        "category": "cpg_evidence",
        "generator": f"krineon-prepass-treesitter+{ext_tool}" if ext_tool else "krineon-prepass-treesitter",
        "edges": edges[:2000],
        "pointsTo": {k: sorted(v) for k, v in sorted(points_to.items())[:800]},
        "dataflowSlices": slices[:600],
        "functionsIndexed": len(graph.functions),
        "filesIndexed": len(parsed),
    }
    out_path = cpg_dir / "prepass-cpg.json"
    out_path.write_text(json.dumps(cpg_payload, indent=2), encoding="utf-8")
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    store.upsert_node(
        f"OBS-CPG-{digest[:16]}",
        "observation",
        fingerprint=digest,
        payload=cpg_payload,
        blob_sha256=store.put_blob(out_path.read_bytes()),
    )
    return {
        "artifact": str(out_path),
        "filesIndexed": len(parsed),
        "functions": len(graph.functions),
        "edges": len(cpg_payload["edges"]),
        "pointsToSymbols": len(cpg_payload["pointsTo"]),
        "dataflowSlices": len(cpg_payload["dataflowSlices"]),
        "externalCpgTool": ext_tool or None,
        **({"externalCpgNote": ext_note} if ext_note else {}),
    }


def _ingest_sarif_leads(source_root: Path) -> list[dict[str, Any]]:
    """Auto-ingest any repo-local SARIF exports (CodeQL/Joern/Infer/Semgrep) into prepass leads."""
    leads: list[dict[str, Any]] = []
    for sarif in sorted(source_root.glob("*.sarif"))[:4]:
        try:
            doc = json.loads(sarif.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for run in doc.get("runs") or () if isinstance(doc, dict) else ():
            for res in run.get("results") or () if isinstance(run, dict) else ():
                locs = res.get("locations") or ()
                phys = ((locs[0].get("physicalLocation") or {}) if locs and isinstance(locs[0], dict) else {})
                uri = str(((phys.get("artifactLocation") or {}).get("uri")) or "")
                line = int(((phys.get("region") or {}).get("startLine")) or 1)
                msg = str(((res.get("message") or {}).get("text")) or res.get("ruleId") or "SARIF finding")
                if uri:
                    leads.append(
                        {
                            "ruleId": f"sarif/{res.get('ruleId', 'finding')}",
                            "oracleId": "static-lead",
                            "filePath": uri.lstrip("./"),
                            "line": line,
                            "summary": msg[:240],
                            "priority": 82,
                        }
                    )
    return leads


def run_prepass(
    store: CampaignStore,
    source_root: Path,
    *,
    enable_external_scanners: bool = True,
    max_files: int = 2000,
    joern_endpoint: str | None = None,
    external_cpg_timeout: float | None = None,
) -> dict[str, Any]:
    """Execute a fast (<5s) polyglot manifest, unified Tree-sitter/CPG, and structural pre-pass into the DAG store."""
    started = time.monotonic()
    root = source_root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"prepass source directory does not exist: {root}")

    manifests: list[dict[str, Any]] = []
    structural_hits: list[dict[str, Any]] = []
    indexed_sources: list[tuple[str, str]] = []
    source_files_indexed = 0
    files_visited = 0
    skipped_excluded = 0

    for path in sorted(root.rglob("*")):
        if files_visited >= max_files:
            break
        if not path.is_file() or path.is_symlink():
            continue
        rel_path = path.relative_to(root)
        if any(part in _IGNORED_DIRS or part.startswith(".") for part in rel_path.parts):
            continue
        files_visited += 1
        rel = rel_path.as_posix()
        if is_dev_server_only_path(rel) or is_cleanroom_excluded(rel, exclude_markdown=False):
            skipped_excluded += 1
            continue

        if path.name in MANIFEST_FILENAMES:
            pkg_count = _parse_manifest_packages(path)
            manifests.append({"filePath": rel, "name": path.name, "packages": pkg_count})
            structural_hits.append(
                {
                    "ruleId": "manifest-inventory",
                    "oracleId": "manifest-review",
                    "filePath": rel,
                    "line": 1,
                    "summary": f"Manifest {path.name} ({pkg_count} entries)",
                    "priority": 60,
                }
            )
            continue

        suffix = path.suffix.lower()
        if suffix not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs"}:
            continue
        source_files_indexed += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(indexed_sources) < max_files and len(text) <= 262_144:
            indexed_sources.append((rel, text))
        for idx, line_text in enumerate(text.splitlines(), 1):
            for suffixes, rule_id, oracle_hint, pattern, description in _STRUCTURAL_RULES:
                if suffix in suffixes and pattern.search(line_text):
                    structural_hits.append(
                        {
                            "ruleId": rule_id,
                            "oracleId": oracle_hint,
                            "filePath": rel,
                            "line": idx,
                            "summary": description,
                            "priority": 75,
                        }
                    )

    priority_rels = {str(h.get("filePath") or "") for h in structural_hits}
    cpg_summary = _build_unified_cpg_artifact(
        store,
        root,
        indexed_sources,
        priority_rels=priority_rels,
        enable_external=enable_external_scanners,
        budget_seconds=max(0.4, min(2.0, 3.2 - (time.monotonic() - started))),
        joern_endpoint=joern_endpoint,
        external_cpg_timeout=external_cpg_timeout,
    )
    structural_hits.extend(_ingest_sarif_leads(root))
    external_analyzers = {
        name: bool(shutil.which(cmd))
        for name, cmd in (
            ("osv-scanner", "osv-scanner"),
            ("semgrep", "semgrep"),
            ("joern", "joern-parse"),
            ("codeql", "codeql"),
            ("svf", "wpa"),
            ("infer", "infer"),
        )
    }

    if enable_external_scanners:
        remaining = max(0.5, 4.0 - (time.monotonic() - started))
        structural_hits.extend(_run_optional_osv(root, timeout=min(2.0, remaining)))
        remaining = max(0.5, 4.5 - (time.monotonic() - started))
        structural_hits.extend(_run_optional_semgrep(root, timeout=min(2.0, remaining)))

    structural_hits.sort(key=lambda item: (-int(item.get("priority", 0)), item["filePath"], int(item.get("line", 1))))

    leads_written = 0
    skipped_suppressed = 0
    for hit in structural_hits:
        rel = str(hit["filePath"])
        if is_dev_server_only_path(rel) or is_cleanroom_excluded(rel, exclude_markdown=False):
            skipped_excluded += 1
            continue
        oracle_id = str(hit["oracleId"])
        line_no = int(hit.get("line") or 1)
        if find_active_suppression(
            store.conn,
            oracle_id=oracle_id,
            file_path=rel,
            source_root=root,
        ):
            skipped_suppressed += 1
            continue
        snippet_hash = (
            hash_source_snippet(root, rel, start_line=line_no, end_line=line_no)
            or hashlib.sha256(f"{rel}:{line_no}:{hit['ruleId']}".encode("utf-8")).hexdigest()
        )
        rule_id = str(hit["ruleId"])
        node_id = f"LEAD-{hashlib.sha256(f'{rule_id}:{rel}:{line_no}:{snippet_hash}'.encode()).hexdigest()[:16]}"
        store.upsert_node(
            node_id,
            "lead",
            fingerprint=snippet_hash,
            payload={
                "stage": "prepass",
                "ruleId": hit["ruleId"],
                "oracleId": oracle_id,
                "filePath": rel,
                "startLine": line_no,
                "priority": hit["priority"],
                "summary": hit["summary"],
            },
        )
        leads_written += 1

    elapsed = round(time.monotonic() - started, 3)
    return {
        "stage": "prepass",
        "source": str(root),
        "elapsedSeconds": elapsed,
        "manifestsFound": len(manifests),
        "sourceFilesIndexed": source_files_indexed,
        "leadsWritten": leads_written,
        "skippedSuppressed": skipped_suppressed,
        "skippedExcluded": skipped_excluded,
        "manifests": [m["filePath"] for m in manifests[:50]],
        "cpgSummary": cpg_summary,
        "externalAnalyzers": external_analyzers,
    }
