#!/usr/bin/env python3
"""Run executable differentials and source-bound models into validation tasks."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterable


PROJECT = Path(__file__).resolve().parents[1]
HARNESS = PROJECT / "scripts" / "research_harness.py"
Z3_SOLVER = PROJECT / "scripts" / "z3_boundary_solver.py"
DIFFERENTIAL = PROJECT / "scripts" / "differential_witness.py"
REA_ADAPTER = PROJECT / "scripts" / "rea_adapter.py"
AISEC_CPG_ADAPTER = PROJECT / "scripts" / "aisec_cpg_adapter.py"
LANGUAGE_ANALYSIS_ADAPTER = PROJECT / "scripts" / "language_analysis_adapter.py"
JOERN_QUERIES_DIR = PROJECT / "queries" / "joern"
ALLOWED_FAMILIES = {
    "ingress-authority",
    "execution-sink-backtrace",
    "memory-lifetime",
    "representation-parser",
    "capability-code-loading",
    "attacker-acquisition",
    "stock-reachability",
    "jit-optimization",
    "wasm-validation-compiler",
    "sandbox-capability",
    "structured-generation",
    "browser-integration",
    "dependency-integration",
}

MANDATORY_AVAILABLE_TOOLS = (
    "trailmark",
    "joern",
    "aisec-cpg",
    "z3",
    "cppcheck",
    "svf",
    "phasar",
    "pysa",
    "infer",
    "go-callgraph",
)
SOURCE_SUFFIXES: dict[str, tuple[str, str | None]] = {
    ".py": ("python", "python"),
    ".js": ("javascript", "javascript"),
    ".jsx": ("javascript", "javascript"),
    ".mjs": ("javascript", "javascript"),
    ".cjs": ("javascript", "javascript"),
    ".ts": ("javascript", "javascript"),
    ".tsx": ("javascript", "javascript"),
    ".c": ("c", "c"),
    ".h": ("c", "c"),
    ".cc": ("cpp", "c"),
    ".cpp": ("cpp", "c"),
    ".cxx": ("cpp", "c"),
    ".hpp": ("cpp", "c"),
    ".hh": ("cpp", "c"),
    ".rs": ("rust", "rust"),
    ".go": ("go", "golang"),
    ".java": ("java", "java"),
    ".m": ("objective-c", "c"),
    ".mm": ("objective-cpp", "c"),
    ".swift": ("swift", "swiftsrc"),
    ".ll": ("llvm", None),
    ".bc": ("llvm", None),
}
AISEC_CPG_LANGUAGES: dict[str, tuple[str, str]] = {
    ".java": ("java", "maintained"),
    ".c": ("cxx", "maintained"),
    ".h": ("cxx", "maintained"),
    ".cc": ("cxx", "maintained"),
    ".cpp": ("cxx", "maintained"),
    ".cxx": ("cxx", "maintained"),
    ".hpp": ("cxx", "maintained"),
    ".hh": ("cxx", "maintained"),
    ".go": ("go", "maintained"),
    ".py": ("python", "maintained"),
    ".rs": ("rust", "maintained"),
    ".ll": ("llvm", "incubating"),
    ".bc": ("llvm", "incubating"),
    ".js": ("typescript", "experimental"),
    ".jsx": ("typescript", "experimental"),
    ".mjs": ("typescript", "experimental"),
    ".cjs": ("typescript", "experimental"),
    ".ts": ("typescript", "experimental"),
    ".tsx": ("typescript", "experimental"),
}
AISEC_CPG_MATURITY = {
    "java": "maintained",
    "cxx": "maintained",
    "go": "maintained",
    "python": "maintained",
    "rust": "maintained",
    "llvm": "incubating",
    "typescript": "experimental",
}
IGNORED_SOURCE_PARTS = {
    ".git", ".next", "build", "dist", "node_modules", "target", "vendor",
    "worktrees", "third_party",
}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError(f"expected JSON object: {path}")
    return value


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def command_record(
    name: str,
    command: list[str],
    run_dir: Path,
    timeout: int,
) -> dict[str, Any]:
    stdout_path = run_dir / f"{name}.stdout"
    stderr_path = run_dir / f"{name}.stderr"
    started = utc_now()
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=run_dir,
        )
        stdout_path.write_text(completed.stdout, encoding="utf-8")
        stderr_path.write_text(completed.stderr, encoding="utf-8")
        return {
            "name": name,
            "command": command,
            "startedAt": started,
            "finishedAt": utc_now(),
            "exitCode": completed.returncode,
            "status": "completed" if completed.returncode == 0 else "failed",
            "stdout": stdout_path.name,
            "stderr": stderr_path.name,
        }
    except subprocess.TimeoutExpired as exc:
        timed_stdout = exc.stdout or ""
        timed_stderr = exc.stderr or ""
        if isinstance(timed_stdout, bytes):
            timed_stdout = timed_stdout.decode("utf-8", "replace")
        if isinstance(timed_stderr, bytes):
            timed_stderr = timed_stderr.decode("utf-8", "replace")
        stdout_path.write_text(timed_stdout, encoding="utf-8")
        stderr_path.write_text(timed_stderr, encoding="utf-8")
        return {
            "name": name,
            "command": command,
            "startedAt": started,
            "finishedAt": utc_now(),
            "status": "timed-out",
            "timeoutSeconds": timeout,
            "stdout": stdout_path.name,
            "stderr": stderr_path.name,
        }


def source_language_inventory(source: Path) -> dict[str, Any]:
    """Infer analyzer languages without pretending mixed-language trees are uniform."""
    counts: dict[str, int] = {}
    candidates = [source] if source.is_file() else source.rglob("*")
    inspected = 0
    for path in candidates:
        if inspected >= 100_000:
            break
        relative_parts = () if source.is_file() else path.relative_to(source).parts
        if not path.is_file() or any(part in IGNORED_SOURCE_PARTS for part in relative_parts):
            continue
        inspected += 1
        suffix = path.suffix.lower()
        if suffix in SOURCE_SUFFIXES:
            counts[suffix] = counts.get(suffix, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    primary_suffix = ranked[0][0] if ranked else None
    trailmark = SOURCE_SUFFIXES[primary_suffix][0] if primary_suffix else None
    joern = SOURCE_SUFFIXES[primary_suffix][1] if primary_suffix else None
    cpp_files = sum(
        count
        for suffix, count in counts.items()
        if suffix in {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}
    )
    python_files = counts.get(".py", 0)
    go_files = counts.get(".go", 0)
    infer_files = sum(
        count
        for suffix, count in counts.items()
        if suffix in {
            ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
            ".m", ".mm", ".java",
        }
    )
    llvm_files = sum(counts.get(suffix, 0) for suffix in (".ll", ".bc"))
    aisec_candidates = [
        (suffix, count, AISEC_CPG_LANGUAGES[suffix])
        for suffix, count in ranked
        if suffix in AISEC_CPG_LANGUAGES
    ]
    aisec_suffix = aisec_candidates[0][0] if aisec_candidates else None
    aisec_language, aisec_maturity = (
        AISEC_CPG_LANGUAGES[aisec_suffix] if aisec_suffix else (None, None)
    )
    grouped: dict[tuple[str, str | None], dict[str, Any]] = {}
    for suffix, count in ranked:
        trailmark_name, joern_name = SOURCE_SUFFIXES[suffix]
        if suffix == ".h" and any(counts.get(value, 0) for value in (".cc", ".cpp", ".cxx", ".hpp", ".hh")):
            trailmark_name = "cpp"
        key = (trailmark_name, joern_name)
        entry = grouped.setdefault(
            key,
            {
                "family": trailmark_name,
                "trailmarkLanguage": trailmark_name,
                "joernLanguage": joern_name,
                "suffixes": [],
                "fileCount": 0,
            },
        )
        entry["suffixes"].append(suffix)
        entry["fileCount"] += count
    aisec_grouped: dict[str, dict[str, Any]] = {}
    for suffix, count in ranked:
        if suffix not in AISEC_CPG_LANGUAGES:
            continue
        language, maturity = AISEC_CPG_LANGUAGES[suffix]
        entry = aisec_grouped.setdefault(
            language,
            {"language": language, "maturity": maturity, "suffixes": [], "fileCount": 0},
        )
        entry["suffixes"].append(suffix)
        entry["fileCount"] += count
    return {
        "filesInspected": inspected,
        "suffixCounts": dict(ranked),
        "primarySuffix": primary_suffix,
        "trailmarkLanguage": trailmark,
        "joernLanguage": joern,
        "aisecCpgLanguage": aisec_language,
        "aisecCpgMaturity": aisec_maturity,
        "aisecCpgSuffix": aisec_suffix,
        "languageFamilies": sorted(grouped.values(), key=lambda item: (-item["fileCount"], item["family"])),
        "aisecCpgFamilies": sorted(aisec_grouped.values(), key=lambda item: (-item["fileCount"], item["language"])),
        "cppcheckCompatible": cpp_files > 0,
        "pysaCompatible": python_files > 0,
        "goCallgraphCompatible": go_files > 0,
        "inferCompatible": infer_files > 0,
        "llvmAnalysisCompatible": llvm_files > 0,
    }


def discover_llvm_module(
    source: Path, explicit: Path | None, campaign_root: Path | None = None
) -> tuple[Path | None, str | None]:
    """Select one exact LLVM module without silently composing incompatible builds."""
    if explicit is not None:
        module = explicit.expanduser().resolve()
        if not module.is_file() or module.suffix.lower() not in {".ll", ".bc"}:
            raise RuntimeError(f"LLVM module is not a .ll or .bc file: {module}")
        return module, None
    if source.is_file() and source.suffix.lower() in {".ll", ".bc"}:
        return source, None
    if not source.is_dir():
        return None, "the source is not an LLVM module or directory"
    modules = [
        path.resolve()
        for path in source.rglob("*")
        if path.is_file()
        and path.suffix.lower() in {".ll", ".bc"}
        and not any(part in IGNORED_SOURCE_PARTS for part in path.relative_to(source).parts)
    ]
    if not modules and campaign_root is not None and (campaign_root / "evidence" / "builds").is_dir():
        modules = sorted(
            path.resolve()
            for path in (campaign_root / "evidence" / "builds").rglob("module.bc")
            if path.is_file()
        )
    modules.sort(key=str)
    if len(modules) == 1:
        return modules[0], None
    if not modules:
        return None, "no pinned LLVM .ll or .bc module was found; pass --llvm-module"
    return None, "multiple LLVM modules were found; pass --llvm-module to select one exact build artifact"


def discover_compile_commands(source: Path, campaign_root: Path | None = None) -> Path | None:
    if source.is_dir() and (source / "compile_commands.json").is_file():
        return (source / "compile_commands.json").resolve()
    if campaign_root is not None and (campaign_root / "evidence" / "builds").is_dir():
        found = sorted((campaign_root / "evidence" / "builds").rglob("compile_commands.json"))
        if found:
            return found[-1].resolve()
    return None


def language_adapter_result(
    *,
    tool: str,
    executable: str,
    source: Path,
    output_dir: Path,
    run_dir: Path,
    campaign_root: Path,
    timeout: int,
    extra: list[str] | None = None,
) -> dict[str, Any]:
    command = [
        sys.executable,
        str(LANGUAGE_ANALYSIS_ADAPTER),
        "--tool",
        tool,
        "--source",
        str(source),
        "--executable",
        executable,
        "--output-dir",
        str(output_dir),
        "--timeout",
        str(timeout),
        *(extra or []),
    ]
    result = command_record(tool, command, run_dir, timeout + 60)
    result["claimBoundary"] = "static-source-support-runtime-confirmation-required"
    result["authoritativeForPromotion"] = False
    if result["status"] == "completed":
        record = output_dir / f"{tool}-run.json"
        semantic = output_dir / f"{tool}-semantic.json"
        if record.is_file() and semantic.is_file():
            semantic_record = read_json(semantic)
            result["evidence"] = [
                relative_evidence(campaign_root, record),
                relative_evidence(campaign_root, semantic),
            ]
            result["semanticSummary"] = semantic_record.get("summary", {})
            result["aliasFacts"] = semantic_record.get("aliasFacts", [])
            result["flowFacts"] = semantic_record.get("flowFacts", [])
            result["staticLeadCandidates"] = semantic_record.get("staticLeadCandidates", [])
        else:
            result["status"] = "failed"
            result["reason"] = "adapter completed without its required run and semantic artifacts"
    return result


def not_applicable_tool(name: str, reason: str, capability: dict[str, Any]) -> dict[str, Any]:
    """Retain an honest applicability result after exercising an installed tool."""
    return {
        "name": name,
        "status": "not-applicable" if capability["status"] == "completed" else capability["status"],
        "reason": reason,
        "capabilityCheck": capability,
    }


def stable_lead_id(tool: str, kind: str, location: str, title: str) -> str:
    digest = hashlib.sha256(
        json.dumps([tool, kind, location, title], separators=(",", ":")).encode()
    ).hexdigest()[:16]
    return f"SL-{digest}"


def normalize_lead(
    raw: dict[str, Any],
    *,
    run_id: str,
    run_path: str,
    commit: str,
    default_evidence: Iterable[str],
) -> dict[str, Any]:
    tool = str(raw.get("tool") or "unknown")
    kind = str(raw.get("kind") or "static-lead")
    title = str(raw.get("title") or kind.replace("-", " ").title())
    location = str(raw.get("location") or "unknown")
    family = str(raw.get("approachFamily") or "representation-parser")
    if family not in ALLOWED_FAMILIES:
        family = "representation-parser"
    raw_evidence = raw.get("evidence")
    if not isinstance(raw_evidence, list):
        raw_evidence = []
    evidence = sorted(set(str(item) for item in [*default_evidence, *raw_evidence] if item))
    lead = dict(raw)
    harness_relevant = any(
        marker in f"{kind} {title} {family}".lower()
        for marker in ("parser", "protocol", "state", "consumer-disagreement", "deserial", "decoder")
    )
    lead.update(
        {
            "id": stable_lead_id(tool, kind, location, title),
            "tool": tool,
            "kind": kind,
            "title": title,
            "location": location,
            "approachFamily": family,
            "priorityScore": int(raw.get("priorityScore") or raw.get("score") or 0),
            "evidence": evidence,
            "provenance": {
                **(raw.get("provenance") if isinstance(raw.get("provenance"), dict) else {}),
                "runId": run_id,
                "runRecord": run_path,
                "campaignCommit": commit,
                "staticOnly": raw.get("runtimeValidated") is not True,
                "runtimeValidated": raw.get("runtimeValidated") is True,
                "firstPrinciplesOnly": True,
                "gitHistoryUsed": False,
                "patchedVersionDiffUsed": False,
                "internetPatchDiffUsed": False,
            },
            "harnessSynthesis": {
                "eligible": harness_relevant,
                "preferredKind": (
                    "state-sequence"
                    if any(marker in f"{kind} {title}".lower() for marker in ("state", "protocol"))
                    else "libfuzzer"
                ),
                "tool": "scripts/harness_synthesizer.py",
                "requiresReviewedAdapter": True,
                "reason": "convert the source-bound lead into a compile-gated target harness"
                if harness_relevant
                else "lead is not yet classified as a parser, protocol, or state-machine target",
            },
        }
    )
    return lead


def select_normalized_leads(
    raw_leads: Iterable[tuple[dict[str, Any], list[str]]],
    *,
    run_id: str,
    run_path: str,
    commit: str,
    max_leads: int,
) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate and rank semantic compositions above inventory discovery."""
    normalized_by_id: dict[str, dict[str, Any]] = {}
    for raw, evidence in raw_leads:
        lead = normalize_lead(
            raw,
            run_id=run_id,
            run_path=run_path,
            commit=commit,
            default_evidence=evidence,
        )
        previous = normalized_by_id.get(lead["id"])
        if previous is None or int(lead["priorityScore"]) > int(previous["priorityScore"]):
            normalized_by_id[lead["id"]] = lead
    ranked = sorted(
        normalized_by_id.values(),
        key=lambda item: (
            -int(item.get("priorityScore") or 0),
            str(item.get("tool") or ""),
            str(item["id"]),
        ),
    )
    return ranked[:max_leads], len(ranked)


def differential_leads(path: Path) -> list[dict[str, Any]]:
    record = read_json(path)
    if record.get("producer") != "krineon-differential-witness":
        raise RuntimeError(f"not a Krineon differential witness: {path}")
    leads: list[dict[str, Any]] = []
    for case in record.get("cases", []):
        if not isinstance(case, dict) or case.get("disagreement") is not True:
            continue
        witness_id = str(case.get("witnessId") or "")
        input_record = case.get("input") if isinstance(case.get("input"), dict) else {}
        leads.append(
            {
                "tool": "differential-witness",
                "kind": "consumer-disagreement",
                "title": f"Two consumers disagree in {record.get('name')}",
                "location": str(input_record.get("path") or witness_id),
                "approachFamily": "representation-parser",
                "leadClass": "executed-differential",
                "priorityScore": 96,
                "runtimeValidated": True,
                "witnessId": witness_id,
                "input": input_record,
                "observations": [
                    value.get("observation")
                    for value in case.get("consumers", [])
                    if isinstance(value, dict)
                ],
            }
        )
    return leads


CPPCHECK_NON_DEFECT_IDS = {
    "syntaxError",
    "internalAstError",
    "missingInclude",
    "missingIncludeSystem",
    "toomanyconfigs",
    "normalCheckLevelMaxBranches",
    "checkersReport",
    "unmatchedSuppression",
    "unusedFunction",
    "variableScope",
    "unreadVariable",
    "constParameter",
    "constParameterPointer",
    "constVariablePointer",
}

CPPCHECK_DEFECT_SPECS: dict[str, tuple[str, str, int]] = {
    "deallocuse": ("use-after-free", "memory-lifetime", 92),
    "deallocret": ("use-after-free", "memory-lifetime", 91),
    "doubleFree": ("double-free", "memory-lifetime", 91),
    "memleakOnRealloc": ("realloc-lifetime-hazard", "memory-lifetime", 81),
    "autoVariables": ("dangling-stack-pointer", "memory-lifetime", 89),
    "returnDanglingLifetime": ("dangling-lifetime", "memory-lifetime", 90),
    "danglingLifetime": ("dangling-lifetime", "memory-lifetime", 90),
    "danglingTemporaryLifetime": ("dangling-lifetime", "memory-lifetime", 89),
    "danglingTempReference": ("dangling-lifetime", "memory-lifetime", 89),
    "invalidContainer": ("iterator-invalidation", "memory-lifetime", 88),
    "bufferAccessOutOfBounds": ("buffer-out-of-bounds", "representation-parser", 92),
    "negativeIndex": ("negative-array-index", "representation-parser", 89),
    "pointerOutOfBounds": ("pointer-out-of-bounds", "representation-parser", 88),
    "arrayIndexOutOfBounds": ("buffer-out-of-bounds", "representation-parser", 92),
    "arrayIndexOutOfBoundsCond": ("conditional-buffer-out-of-bounds", "representation-parser", 87),
    "arrayIndexThenCheck": ("late-bounds-guard", "representation-parser", 87),
    "integerOverflow": ("integer-overflow", "representation-parser", 89),
    "shiftTooManyBits": ("undefined-bit-shift", "representation-parser", 84),
    "shiftTooManyBitsSigned": ("signed-shift-overflow", "representation-parser", 85),
    "nullPointer": ("null-dereference", "memory-lifetime", 83),
    "nullPointerArithmetic": ("null-pointer-arithmetic", "memory-lifetime", 83),
    "nullPointerRedundantCheck": ("inconsistent-null-guard", "memory-lifetime", 82),
    "uninitvar": ("uninitialized-read", "memory-lifetime", 85),
    "uninitdata": ("uninitialized-read", "memory-lifetime", 85),
    "uninitStructMember": ("uninitialized-struct-member", "memory-lifetime", 83),
    "wrongPrintfScanfArgNum": ("format-string-mismatch", "execution-sink-backtrace", 86),
    "invalidPrintfArgType_s": ("format-string-pointer-mismatch", "execution-sink-backtrace", 87),
    "sizeofwithnumericparameter": ("allocation-sizeof-bug", "representation-parser", 85),
}


def parse_cppcheck_xml_leads(xml_text: str) -> list[dict[str, Any]]:
    raw = xml_text.strip()
    if not raw or "<results" not in raw:
        return []
    start = raw.find("<?xml")
    if start < 0:
        start = raw.find("<results")
    try:
        root = ET.fromstring(raw[start:])
    except ET.ParseError:
        return []
    leads: list[dict[str, Any]] = []
    for err in root.findall(".//error"):
        defect_id = str(err.attrib.get("id") or "").strip()
        severity = str(err.attrib.get("severity") or "").strip().lower()
        if not defect_id or defect_id in CPPCHECK_NON_DEFECT_IDS:
            continue
        if severity not in {"error", "warning"}:
            continue
        locations: list[dict[str, Any]] = []
        for loc in err.findall("location"):
            loc_file = str(loc.attrib.get("file") or "").strip()
            raw_line = str(loc.attrib.get("line") or "0").strip()
            loc_line = int(raw_line) if raw_line.isdigit() else 0
            if loc_file and loc_line > 0:
                locations.append({
                    "file": loc_file,
                    "line": loc_line,
                    "column": int(loc.attrib["column"]) if str(loc.attrib.get("column") or "").isdigit() else 0,
                    "info": str(loc.attrib.get("info") or ""),
                })
        if not locations:
            continue
        spec = CPPCHECK_DEFECT_SPECS.get(defect_id)
        if spec is None:
            if severity != "error":
                continue
            cwe = str(err.attrib.get("cwe") or "")
            if cwe in {"415", "416", "476", "457", "825"}:
                spec = ("memory-lifetime-defect", "memory-lifetime", 86)
            elif cwe in {"119", "120", "121", "122", "125", "190", "787"}:
                spec = ("bounds-or-overflow-defect", "representation-parser", 87)
            else:
                spec = (f"cppcheck-{defect_id}", "representation-parser", 82)
        kind, family, score = spec
        primary = locations[0]
        location = f"{primary['file']}:{primary['line']}"
        msg = str(err.attrib.get("msg") or err.attrib.get("verbose") or defect_id).strip()
        leads.append({
            "tool": "cppcheck",
            "kind": kind,
            "defectId": defect_id,
            "severity": severity,
            "cwe": str(err.attrib.get("cwe") or ""),
            "inconclusive": err.attrib.get("inconclusive") == "true",
            "title": f"[{defect_id}] {msg}"[:180],
            "location": location,
            "approachFamily": family,
            "priorityScore": score - (4 if err.attrib.get("inconclusive") == "true" else 0),
            "runtimeValidated": False,
            "trace": locations,
        })
    return leads


def parse_joern_query_leads(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise ValueError(f"Joern query output is absent: {path}")
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        raise ValueError(f"Joern query output is empty: {path}")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"Joern query output is invalid JSON: {path}: {error}") from error
    items = parsed if isinstance(parsed, list) else parsed.get("leads", []) if isinstance(parsed, dict) else []
    leads: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        location = str(item.get("location") or "").strip()
        if not location or location == "unknown" or location.endswith(":0"):
            continue
        lead = dict(item)
        lead.setdefault("tool", "joern")
        lead.setdefault("kind", "cpg-dataflow-lead")
        lead.setdefault("approachFamily", "representation-parser")
        lead.setdefault("priorityScore", 88)
        lead["runtimeValidated"] = False
        leads.append(lead)
    return leads


def _sarif_cwe_ids(rule_meta: dict[str, Any], result: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    for obj in (rule_meta, result):
        props = obj.get("properties") if isinstance(obj, dict) else None
        if isinstance(props, dict) and isinstance(props.get("tags"), list):
            tags.extend(str(tag) for tag in props["tags"])
    cwes: list[str] = []
    for tag in tags:
        match = re.search(r"cwe-0*(\d+)", tag, re.I)
        if match:
            cwes.append(match.group(1))
    return sorted(set(cwes))


def _sarif_classification(rule_id: str, message: str, cwes: list[str]) -> tuple[str, str, int]:
    haystack = f"{rule_id} {message}".lower()
    cwe_set = set(cwes)
    if cwe_set.intersection({"415", "416", "825"}) or any(
        tok in haystack for tok in ("use-after-free", "double-free", "dangling", "lifetime")
    ):
        return ("use-after-free", "memory-lifetime", 93)
    if cwe_set.intersection({"119", "120", "121", "122", "125", "787"}) or any(
        tok in haystack for tok in ("overflow", "out-of-bounds", "overrun", "unbounded-write")
    ):
        return ("buffer-out-of-bounds", "representation-parser", 91)
    if cwe_set.intersection({"190", "191", "680", "681"}) or any(
        tok in haystack for tok in ("integer", "truncat", "narrow", "wraparound")
    ):
        return ("integer-truncation-or-wrap", "representation-parser", 89)
    if cwe_set.intersection({"78", "77", "89", "94", "502"}) or any(
        tok in haystack for tok in ("command-line-injection", "sql-injection", "code-injection", "deserial", "format-string", "tainted-format")
    ):
        return ("tainted-execution-sink", "execution-sink-backtrace", 91)
    if cwe_set.intersection({"22", "918", "285", "862", "863"}) or any(
        tok in haystack for tok in ("path-injection", "ssrf", "auth", "privilege")
    ):
        return ("ingress-authority-flow", "ingress-authority", 88)
    return ("sarif-security-finding", "representation-parser", 84)


def parse_sarif_leads(path: Path, *, default_tool: str = "codeql") -> list[dict[str, Any]]:
    record = read_json(path)
    runs = record.get("runs") if isinstance(record, dict) else None
    if not isinstance(runs, list):
        return []
    leads: list[dict[str, Any]] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        driver_name = str(driver.get("name") or default_tool).strip().lower()
        tool_name = "codeql" if "codeql" in driver_name else (driver_name.replace(" ", "-") or default_tool)
        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules", []) if isinstance(driver.get("rules"), list) else []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_by_id[str(rule["id"])] = rule
        for result in run.get("results", []) if isinstance(run.get("results"), list) else []:
            if not isinstance(result, dict):
                continue
            level = str(result.get("level") or "warning").lower()
            if level in {"note", "none"}:
                continue
            rule_id = str(result.get("ruleId") or "sarif-finding")
            rule_meta = rules_by_id.get(rule_id, {})
            message_obj = result.get("message")
            message = (
                str(message_obj.get("text") or "")
                if isinstance(message_obj, dict)
                else str(message_obj or "")
            ).strip()
            primary_loc = ""
            for loc in result.get("locations", []) if isinstance(result.get("locations"), list) else []:
                if not isinstance(loc, dict):
                    continue
                phys = loc.get("physicalLocation") if isinstance(loc.get("physicalLocation"), dict) else {}
                uri = str((phys.get("artifactLocation") or {}).get("uri") or "").strip()
                line = (phys.get("region") or {}).get("startLine")
                if uri and isinstance(line, int) and line > 0:
                    primary_loc = f"{uri}:{line}"
                    break
            thread_steps: list[dict[str, Any]] = []
            for cf in result.get("codeFlows", []) if isinstance(result.get("codeFlows"), list) else []:
                if not isinstance(cf, dict):
                    continue
                for tf in cf.get("threadFlows", []) if isinstance(cf.get("threadFlows"), list) else []:
                    if not isinstance(tf, dict):
                        continue
                    for step in tf.get("locations", []) if isinstance(tf.get("locations"), list) else []:
                        if not isinstance(step, dict):
                            continue
                        loc_obj = step.get("location") if isinstance(step.get("location"), dict) else {}
                        phys = loc_obj.get("physicalLocation") if isinstance(loc_obj.get("physicalLocation"), dict) else {}
                        uri = str((phys.get("artifactLocation") or {}).get("uri") or "").strip()
                        line = (phys.get("region") or {}).get("startLine")
                        step_msg = loc_obj.get("message")
                        step_text = str(step_msg.get("text") or "") if isinstance(step_msg, dict) else ""
                        if uri and isinstance(line, int) and line > 0:
                            thread_steps.append({"file": uri, "line": line, "message": step_text})
                    if thread_steps:
                        break
                if thread_steps:
                    break
            if not primary_loc and thread_steps:
                primary_loc = f"{thread_steps[-1]['file']}:{thread_steps[-1]['line']}"
            if not primary_loc:
                continue
            cwes = _sarif_cwe_ids(rule_meta, result)
            kind, family, score = _sarif_classification(rule_id, message, cwes)
            if thread_steps and len(thread_steps) >= 2:
                score = min(95, score + 2)
            leads.append({
                "tool": tool_name,
                "kind": kind,
                "ruleId": rule_id,
                "level": level,
                "cwes": cwes,
                "title": (f"[{rule_id}] {message}" if message else rule_id)[:180],
                "location": primary_loc,
                "source": f"{thread_steps[0]['file']}:{thread_steps[0]['line']}" if thread_steps else primary_loc,
                "sink": primary_loc,
                "approachFamily": family,
                "priorityScore": score,
                "runtimeValidated": False,
                "trace": thread_steps,
            })
    return leads


def parse_z3_spec(path: Path, *, allow_unbound: bool) -> dict[str, Any]:
    spec = read_json(path)
    kind = spec.get("kind")
    supported = {
        "truncate", "add-wrap", "sub-wrap", "mul-wrap",
        "narrowing-collision", "custom-smt",
    }
    if kind not in supported:
        raise RuntimeError(f"Z3 spec {path} has unsupported kind: {spec.get('kind')}")
    if kind == "custom-smt":
        required = {"kind", "consumerBits", "variables", "assertions"}
    else:
        required = {"kind", "bits", "target", "maxX"}
        if kind != "truncate":
            required.add("maxY")
    missing = required.difference(spec)
    if missing:
        raise RuntimeError(f"Z3 spec {path} missing: {', '.join(sorted(missing))}")
    binding = spec.get("implementationBinding")
    if not isinstance(binding, dict) and not allow_unbound:
        raise RuntimeError(
            f"Z3 spec {path} is generic mathematics, not target analysis; add "
            "implementationBinding or pass --allow-unbound-z3 for artifact-only output"
        )
    if isinstance(binding, dict):
        binding_required = {
            "sourceFile", "startLine", "endLine", "expression", "constraintExtraction"
        }
        binding_missing = binding_required.difference(binding)
        if binding_missing:
            raise RuntimeError(
                f"Z3 spec {path} binding missing: {', '.join(sorted(binding_missing))}"
            )
    return spec


def z3_command(spec_path: Path, source: Path, output: Path, emit_dir: Path) -> list[str]:
    return [
        sys.executable,
        str(Z3_SOLVER),
        "--spec",
        str(spec_path),
        "--source-root",
        str(source),
        "--output",
        str(output),
        "--emit-dir",
        str(emit_dir),
    ]


def resolve_source(campaign: dict[str, Any], explicit: Path | None) -> Path:
    value = explicit or (Path(campaign["localCheckout"]) if campaign.get("localCheckout") else None)
    if value is None:
        raise RuntimeError("campaign has no local checkout; pass --source")
    source = value.expanduser().resolve()
    if not source.exists():
        raise RuntimeError(f"source does not exist: {source}")
    return source


def source_identity(source: Path) -> dict[str, Any]:
    identity: dict[str, Any] = {"path": str(source), "kind": "file" if source.is_file() else "directory"}
    if source.is_file():
        identity["sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
    git_root = source.parent if source.is_file() else source
    if shutil.which("git"):
        commit = subprocess.run(
            ["git", "-C", str(git_root), "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
        )
        if commit.returncode == 0:
            identity["gitCommit"] = commit.stdout.strip()
            dirty = subprocess.run(
                ["git", "-C", str(git_root), "status", "--porcelain", "--untracked-files=no"],
                check=False,
                capture_output=True,
                text=True,
            )
            identity["trackedWorktreeDirty"] = bool(dirty.stdout.strip()) if dirty.returncode == 0 else None
    return identity


def relative_evidence(campaign_root: Path, path: Path) -> str:
    return path.resolve().relative_to(campaign_root.resolve()).as_posix()


def run_pipeline(args: argparse.Namespace) -> int:
    campaign_root = args.campaign_dir.expanduser().resolve()
    campaign_path = campaign_root / "campaign.json"
    if not campaign_path.is_file():
        raise RuntimeError(f"not a Krineon campaign: {campaign_root}")
    campaign = read_json(campaign_path)
    source = resolve_source(campaign, args.source)
    # Installed first-principles analyzers are mandatory campaign instrumentation.
    # --tool can add a differential lane, but it cannot silently disable an
    # available structural or constraint analyzer.
    selected = set(MANDATORY_AVAILABLE_TOOLS)
    selected.update(args.tool or ())
    if args.differential_spec:
        selected.add("differential")
    if args.rea_spec:
        selected.add("rea")
    run_id = (
        dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-")
        + uuid.uuid4().hex[:8]
    )
    run_dir = campaign_root / "tools" / "static" / run_id
    run_dir.mkdir(parents=True)
    run_record_path = run_dir / "run.json"
    run_record_relative = relative_evidence(campaign_root, run_record_path)
    tools: list[dict[str, Any]] = []
    raw_leads: list[tuple[dict[str, Any], list[str]]] = []
    language_inventory = source_language_inventory(source)
    explicit_language = str(args.language).strip() if args.language else None
    trailmark_languages = ([explicit_language] if explicit_language else sorted({
        item["trailmarkLanguage"] for item in language_inventory["languageFamilies"]
        if item.get("trailmarkLanguage")
    }))
    joern_languages = ([explicit_language] if explicit_language else sorted({
        item["joernLanguage"] for item in language_inventory["languageFamilies"]
        if item.get("joernLanguage")
    }))
    aisec_families = (
        [{"language": args.aisec_cpg_language, "maturity": AISEC_CPG_MATURITY.get(args.aisec_cpg_language)}]
        if args.aisec_cpg_language
        else language_inventory["aisecCpgFamilies"]
    )
    llvm_module, llvm_module_reason = discover_llvm_module(
        source, args.llvm_module, campaign_root=campaign_root
    )
    compile_commands_db = discover_compile_commands(source, campaign_root=campaign_root)

    if "trailmark" in selected:
        executable = shutil.which("trailmark")
        if not executable:
            tools.append({"name": "trailmark", "status": "unavailable"})
        elif not trailmark_languages:
            capability = command_record(
                "trailmark-capability", [executable, "--version"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "trailmark", "no supported source language was detected", capability
                )
            )
        else:
            for trailmark_language in trailmark_languages:
                suffix = str(trailmark_language).replace("/", "-")
                summary = command_record(
                    f"trailmark-{suffix}-analyze",
                    [
                        executable,
                        "analyze",
                        str(source),
                        "--language",
                        str(trailmark_language),
                        "--summary",
                    ],
                    run_dir,
                    args.timeout,
                )
                entries_file = run_dir / f"trailmark-{suffix}-entrypoints.json"
                entries = command_record(
                    f"trailmark-{suffix}-entrypoints",
                    [
                        executable,
                        "entrypoints",
                        str(source),
                        "--language",
                        str(trailmark_language),
                        "--json",
                    ],
                    run_dir,
                    args.timeout,
                )
                if entries["status"] == "completed":
                    (run_dir / entries["stdout"]).replace(entries_file)
                    entries["stdout"] = entries_file.name
                tools.extend((summary, entries))

    if "joern" in selected:
        executable = shutil.which("joern-parse")
        if not executable:
            tools.append({"name": "joern", "status": "unavailable"})
        elif not joern_languages:
            capability = command_record(
                "joern-capability", [executable, "--list-languages"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "joern", "no Joern-supported source language was detected", capability
                )
            )
        else:
            joern_cli = shutil.which("joern")
            query_scripts = (
                sorted(JOERN_QUERIES_DIR.glob("*.sc"))
                if JOERN_QUERIES_DIR.is_dir()
                else []
            )
            for joern_language in joern_languages:
                suffix = str(joern_language).replace("/", "-")
                cpg_path = run_dir / f"joern-{suffix}-cpg.bin"
                parse_result = command_record(
                    f"joern-{suffix}-parse",
                    [
                        executable,
                        str(source),
                        "--output",
                        str(cpg_path),
                        "--language",
                        str(joern_language),
                    ],
                    run_dir,
                    max(args.timeout, 300),
                )
                tools.append(parse_result)
                if (
                    parse_result["status"] == "completed"
                    and cpg_path.is_file()
                    and joern_cli
                    and query_scripts
                ):
                    for script_path in query_scripts:
                        query_name = script_path.stem
                        native_query = query_name != "orm_filter_exposure"
                        native_language = str(joern_language) in {"c", "cpp", "ghidra", "llvm"}
                        if native_query != native_language:
                            continue
                        out_json = run_dir / f"joern-{suffix}-{query_name}.json"
                        q_result = command_record(
                            f"joern-{suffix}-query-{query_name}",
                            [
                                joern_cli,
                                "--script",
                                str(script_path),
                                "--param",
                                f"cpgFile={cpg_path}",
                                "--param",
                                f"outFile={out_json}",
                            ],
                            run_dir,
                            max(args.timeout, 300),
                        )
                        if q_result["status"] == "completed" and out_json.is_file():
                            q_result["evidence"] = [
                                relative_evidence(campaign_root, cpg_path),
                                relative_evidence(campaign_root, out_json),
                            ]
                            try:
                                q_result["staticLeadCandidates"] = parse_joern_query_leads(out_json)
                            except ValueError as error:
                                q_result["status"] = "failed"
                                q_result["reason"] = str(error)
                        tools.append(q_result)
        for index, joern_report in enumerate(args.joern_findings or (), 1):
            retained_joern = run_dir / f"joern-findings-{index}.json"
            shutil.copyfile(joern_report.expanduser().resolve(), retained_joern)
            j_leads = parse_joern_query_leads(retained_joern)
            tools.append({
                "name": f"joern-findings-{index}",
                "status": "completed",
                "evidence": [relative_evidence(campaign_root, retained_joern)],
                "staticLeadCandidates": j_leads,
            })

    if "aisec-cpg" in selected:
        executable = shutil.which("cpg-neo4j")
        if not executable:
            tools.append({"name": "aisec-cpg", "status": "unavailable"})
        elif not aisec_families:
            capability = command_record(
                "aisec-cpg-capability", [executable, "--help"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "aisec-cpg",
                    "no AISEC CPG-supported source language was detected",
                    capability,
                )
            )
        else:
            for aisec_family in aisec_families:
                aisec_language = aisec_family.get("language")
                aisec_maturity = aisec_family.get("maturity")
                if not aisec_language or not aisec_maturity:
                    continue
                cpg_dir = run_dir / f"aisec-cpg-{aisec_language}"
                cpg_timeout = max(args.timeout, 900)
                result = command_record(
                    f"aisec-cpg-{aisec_language}",
                    [
                        sys.executable,
                        str(AISEC_CPG_ADAPTER),
                        "run",
                        "--source",
                        str(source),
                        "--executable",
                        str(executable),
                        "--output-dir",
                        str(cpg_dir),
                        "--language",
                        str(aisec_language),
                        "--maturity",
                        str(aisec_maturity),
                        "--timeout",
                        str(cpg_timeout),
                    ],
                    run_dir,
                    cpg_timeout + 60,
                )
                result["name"] = "aisec-cpg"
                result["languageFamily"] = aisec_language
                result["frontend"] = {
                    "language": aisec_language,
                    "maturity": aisec_maturity,
                    "eligibleAsSourceSupport": aisec_maturity == "maintained",
                    "authoritativeForPromotion": False,
                }
                result["claimBoundary"] = (
                    "source-supported-hypothesis-runtime-confirmation-required"
                    if aisec_maturity == "maintained"
                    else "experimental-or-incubating-hypothesis-only"
                )
                if result["status"] == "completed":
                    record_path = cpg_dir / "aisec-cpg-run.json"
                    semantic_path = cpg_dir / "aisec-cpg-semantic.json"
                    raw_path = cpg_dir / "aisec-cpg-raw.json"
                    index_path = cpg_dir / "aisec-cpg-index.sqlite"
                    if all(path.is_file() for path in (record_path, semantic_path, raw_path, index_path)):
                        result["evidence"] = [
                            relative_evidence(campaign_root, record_path),
                            relative_evidence(campaign_root, semantic_path),
                            relative_evidence(campaign_root, raw_path),
                            relative_evidence(campaign_root, index_path),
                        ]
                    else:
                        result["status"] = "failed"
                        result["reason"] = "adapter completed without its required evidence set"
                tools.append(result)

    if "cppcheck" in selected:
        executable = shutil.which("cppcheck")
        if not executable:
            tools.append({"name": "cppcheck", "status": "unavailable"})
        elif not language_inventory["cppcheckCompatible"]:
            capability = command_record(
                "cppcheck-capability", [executable, "--version"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "cppcheck", "the target contains no detected C/C++ source", capability
                )
            )
        else:
            cppcheck_cmd = [
                executable,
                "--enable=warning,style,performance,portability",
                "--xml",
                "--xml-version=2",
            ]
            if compile_commands_db is not None and compile_commands_db.read_text(encoding="utf-8").strip() not in {"", "[]"}:
                cppcheck_cmd.append(f"--project={compile_commands_db}")
            else:
                cppcheck_cmd.append(str(source))
            cppcheck_result = command_record(
                "cppcheck",
                cppcheck_cmd,
                run_dir,
                max(args.timeout, 300),
            )
            if cppcheck_result["status"] == "completed":
                stderr_xml = run_dir / str(cppcheck_result.get("stderr") or "")
                stdout_xml = run_dir / str(cppcheck_result.get("stdout") or "")
                xml_payload = ""
                evidence_files: list[str] = []
                for xml_candidate in (stderr_xml, stdout_xml):
                    if xml_candidate.is_file():
                        txt = xml_candidate.read_text(encoding="utf-8", errors="replace")
                        if "<results" in txt:
                            xml_payload = txt
                            evidence_files.append(relative_evidence(campaign_root, xml_candidate))
                            break
                if xml_payload:
                    cppcheck_result["evidence"] = evidence_files
                    cppcheck_result["staticLeadCandidates"] = parse_cppcheck_xml_leads(xml_payload)
            tools.append(cppcheck_result)

    if "codeql" in selected or args.codeql_database or args.sarif_report:
        if args.codeql_database:
            codeql_bin = shutil.which("codeql")
            if not codeql_bin:
                tools.append({"name": "codeql", "status": "unavailable"})
            else:
                sarif_out = run_dir / "codeql-results.sarif"
                cql_cmd = [
                    codeql_bin,
                    "database",
                    "analyze",
                    str(args.codeql_database.expanduser().resolve()),
                    "--format=sarifv2.1.0",
                    f"--output={sarif_out}",
                ]
                cql_result = command_record("codeql", cql_cmd, run_dir, max(args.timeout, 1200))
                if cql_result["status"] == "completed" and sarif_out.is_file():
                    cql_result["evidence"] = [relative_evidence(campaign_root, sarif_out)]
                    cql_result["staticLeadCandidates"] = parse_sarif_leads(sarif_out, default_tool="codeql")
                tools.append(cql_result)
        for index, sarif_path in enumerate(args.sarif_report or (), 1):
            retained_sarif = run_dir / f"sarif-{index}.sarif"
            shutil.copyfile(sarif_path.expanduser().resolve(), retained_sarif)
            s_leads = parse_sarif_leads(retained_sarif, default_tool="codeql")
            tools.append({
                "name": f"sarif-{index}",
                "status": "completed",
                "evidence": [relative_evidence(campaign_root, retained_sarif)],
                "staticLeadCandidates": s_leads,
            })

    if "svf" in selected:
        executable = shutil.which("wpa")
        if not executable:
            tools.append({"name": "svf", "status": "unavailable"})
        elif llvm_module is None:
            capability = command_record(
                "svf-capability", [executable, "--help"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool("svf", str(llvm_module_reason), capability)
            )
        else:
            extra = ["--module", str(llvm_module), "--svf-analysis", args.svf_analysis]
            if args.llvm_provenance:
                extra.extend(["--llvm-provenance", str(args.llvm_provenance.resolve())])
            tools.append(
                language_adapter_result(
                    tool="svf",
                    executable=executable,
                    source=source,
                    output_dir=run_dir / "svf",
                    run_dir=run_dir,
                    campaign_root=campaign_root,
                    timeout=max(args.timeout, 900),
                    extra=extra,
                )
            )

    if "phasar" in selected:
        executable = shutil.which("phasar-cli")
        if not executable:
            tools.append({"name": "phasar", "status": "unavailable"})
        elif llvm_module is None:
            capability = command_record(
                "phasar-capability", [executable, "--help"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool("phasar", str(llvm_module_reason), capability)
            )
        else:
            extra = ["--module", str(llvm_module)]
            if args.llvm_provenance:
                extra.extend(["--llvm-provenance", str(args.llvm_provenance.resolve())])
            if args.phasar_analysis:
                extra.extend(["--phasar-analysis", args.phasar_analysis])
            if args.phasar_config:
                extra.extend(["--analysis-config", str(args.phasar_config.resolve())])
            tools.append(
                language_adapter_result(
                    tool="phasar",
                    executable=executable,
                    source=source,
                    output_dir=run_dir / "phasar",
                    run_dir=run_dir,
                    campaign_root=campaign_root,
                    timeout=max(args.timeout, 900),
                    extra=extra,
                )
            )

    if "pysa" in selected:
        executable = shutil.which("pyre")
        source_root = source if source.is_dir() else source.parent
        configuration = source_root / ".pyre_configuration"
        if not executable:
            tools.append({"name": "pysa", "status": "unavailable"})
        elif not language_inventory["pysaCompatible"]:
            capability = command_record(
                "pysa-capability", [executable, "--version"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool("pysa", "the target contains no detected Python source", capability)
            )
        elif not configuration.is_file():
            capability = command_record(
                "pysa-capability", [executable, "--version"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "pysa",
                    "Python source is present but no reviewed .pyre_configuration exists",
                    capability,
                )
            )
        else:
            extra = ["--pysa-no-verify"] if args.pysa_no_verify else []
            tools.append(
                language_adapter_result(
                    tool="pysa",
                    executable=executable,
                    source=source_root,
                    output_dir=run_dir / "pysa",
                    run_dir=run_dir,
                    campaign_root=campaign_root,
                    timeout=max(args.timeout, 900),
                    extra=extra,
                )
            )

    if "infer" in selected:
        executable = shutil.which("infer")
        if not executable:
            tools.append({"name": "infer", "status": "unavailable"})
        elif not language_inventory["inferCompatible"]:
            capability = command_record(
                "infer-capability", [executable, "--version"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "infer", "the target contains no detected C, C++, Objective-C, or Java source", capability
                )
            )
        elif not args.infer_build_spec:
            capability = command_record(
                "infer-capability", [executable, "--version"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "infer",
                    "a reviewed --infer-build-spec argv recipe is required before build capture",
                    capability,
                )
            )
        else:
            tools.append(
                language_adapter_result(
                    tool="infer",
                    executable=executable,
                    source=source,
                    output_dir=run_dir / "infer",
                    run_dir=run_dir,
                    campaign_root=campaign_root,
                    timeout=max(args.timeout, 1800),
                    extra=["--build-spec", str(args.infer_build_spec.resolve())],
                )
            )

    if "go-callgraph" in selected:
        executable = shutil.which("callgraph")
        if not executable:
            tools.append({"name": "go-callgraph", "status": "unavailable"})
        elif not language_inventory["goCallgraphCompatible"]:
            capability = command_record(
                "go-callgraph-capability", [executable, "--help"], run_dir, args.timeout
            )
            tools.append(
                not_applicable_tool(
                    "go-callgraph", "the target contains no detected Go source", capability
                )
            )
        else:
            tools.append(
                language_adapter_result(
                    tool="go-callgraph",
                    executable=executable,
                    source=source if source.is_dir() else source.parent,
                    output_dir=run_dir / "go-callgraph",
                    run_dir=run_dir,
                    campaign_root=campaign_root,
                    timeout=max(args.timeout, 600),
                    extra=[
                        "--go-algorithm",
                        args.go_callgraph_algorithm,
                        "--go-pattern",
                        args.go_pattern,
                    ],
                )
            )

    if "differential" in selected:
        if not args.differential_spec:
            tools.append(
                {
                    "name": "differential-witness",
                    "status": "skipped",
                    "reason": "no --differential-spec supplied",
                }
            )
        for index, spec_path in enumerate(args.differential_spec or (), 1):
            retained_spec = run_dir / f"differential-{index}-spec.json"
            shutil.copyfile(spec_path.expanduser().resolve(), retained_spec)
            output = run_dir / f"differential-{index}.json"
            result = command_record(
                f"differential-{index}",
                [
                    sys.executable,
                    str(DIFFERENTIAL),
                    "--spec",
                    str(retained_spec),
                    "--output",
                    str(output),
                    "--timeout",
                    str(args.timeout),
                ],
                run_dir,
                args.timeout * 10,
            )
            tools.append(result)
            if result["status"] == "completed" and output.is_file():
                for lead in differential_leads(output):
                    raw_leads.append(
                        (
                            lead,
                            [
                                relative_evidence(campaign_root, retained_spec),
                                relative_evidence(campaign_root, output),
                            ],
                        )
                    )

    if "z3" in selected:
        if not args.z3_spec:
            executable = shutil.which("z3")
            if not executable:
                tools.append({"name": "z3", "status": "unavailable"})
            else:
                capability = command_record(
                    "z3-capability", [executable, "-version"], run_dir, args.timeout
                )
                tools.append(
                    not_applicable_tool(
                        "z3",
                        "no source-bound constraint was supplied; no model or lead was fabricated",
                        capability,
                    )
                )
        for index, spec_path in enumerate(args.z3_spec or (), 1):
            spec = parse_z3_spec(
                spec_path.expanduser().resolve(), allow_unbound=args.allow_unbound_z3
            )
            retained_spec = run_dir / f"z3-{index}-spec.json"
            write_json(retained_spec, spec)
            output = run_dir / f"z3-{index}.json"
            emit_dir = run_dir / f"z3-{index}-payloads"
            result = command_record(
                f"z3-{index}",
                z3_command(retained_spec, source, output, emit_dir),
                run_dir,
                args.timeout,
            )
            tools.append(result)
            if result["status"] == "completed" and output.is_file():
                model = read_json(output)
                binding = model.get("implementationBinding")
                binding = binding if isinstance(binding, dict) else {}
                if binding.get("sourceBound") is True:
                    raw_leads.append(
                        (
                            {
                                "tool": "z3",
                                "kind": "source-bound-constraint-input",
                                "title": f"Source-bound {spec['kind']} constraint model",
                                "location": (
                                    f"{binding.get('sourceFile')}:{binding.get('startLine')}"
                                ),
                                "approachFamily": "representation-parser",
                                "constraint": spec,
                                "model": model.get("model"),
                                "implementationBinding": binding,
                                "leadClass": "source-bound-constraint",
                                "priorityScore": 86,
                                "provenance": {
                                    "sourceBound": True,
                                    "implementationMatched": binding.get(
                                        "implementationMatched", False
                                    ),
                                    "constraintExtraction": binding.get(
                                        "constraintExtraction"
                                    ),
                                },
                            },
                            [
                                relative_evidence(campaign_root, retained_spec),
                                relative_evidence(campaign_root, output),
                                relative_evidence(campaign_root, emit_dir),
                            ],
                        )
                    )

    if "rea" in selected:
        if not args.rea_spec:
            tools.append(
                {
                    "name": "rea",
                    "status": "skipped",
                    "reason": "no shipped-artifact --rea-spec supplied",
                }
            )
        for index, spec_path in enumerate(args.rea_spec or (), 1):
            source_spec = read_json(spec_path.expanduser().resolve())
            retained_spec = run_dir / f"rea-{index}-spec.json"
            write_json(retained_spec, source_spec)
            output = run_dir / f"rea-{index}-run.json"
            timeout = int(source_spec.get("timeoutSeconds") or 900)
            result = command_record(
                f"rea-{index}",
                [
                    sys.executable,
                    str(REA_ADAPTER),
                    str(campaign_root),
                    "--spec",
                    str(retained_spec),
                    "--output",
                    str(output),
                ],
                run_dir,
                max(args.timeout, min(timeout, 3600) + 60),
            )
            tools.append(result)
            if result["status"] == "completed" and output.is_file():
                rea_result = read_json(output)
                rea_evidence = [
                    relative_evidence(campaign_root, retained_spec),
                    relative_evidence(campaign_root, output),
                ]
                for field in ("evidencePath", "stderrPath"):
                    value = rea_result.get(field)
                    if isinstance(value, str) and value:
                        rea_evidence.append(value)
                for lead in rea_result.get("hypotheses", []):
                    if isinstance(lead, dict):
                        raw_leads.append((lead, rea_evidence))

    for item in tools:
        candidates = item.get("staticLeadCandidates")
        if not isinstance(candidates, list):
            continue
        for candidate in candidates:
            if isinstance(candidate, dict):
                raw_leads.append((candidate, list(item.get("evidence") or [])))

    normalized, untruncated_lead_count = select_normalized_leads(
        raw_leads,
        run_id=run_id,
        run_path=run_record_relative,
        commit=str(campaign.get("commit") or "unknown"),
        max_leads=args.max_leads,
    )
    semantic_graph_artifacts = [
        {
            "provider": "fraunhofer-aisec-cpg",
            "frontend": item.get("frontend"),
            "claimBoundary": item.get("claimBoundary"),
            "evidence": item.get("evidence", []),
        }
        for item in tools
        if item.get("name") == "aisec-cpg"
        and item.get("status") == "completed"
        and item.get("evidence")
    ]
    language_semantic_artifacts = [
        {
            "provider": item.get("name"),
            "claimBoundary": item.get("claimBoundary"),
            "authoritativeForPromotion": False,
            "evidence": item.get("evidence", []),
            "aliasFacts": item.get("aliasFacts", []),
            "flowFacts": item.get("flowFacts", []),
        }
        for item in tools
        if item.get("name") in {"svf", "phasar", "pysa", "infer", "go-callgraph"}
        and item.get("status") == "completed"
        and item.get("evidence")
    ]
    run_record = {
        "schemaVersion": 1,
        "runId": run_id,
        "createdAt": utc_now(),
        "campaign": str(campaign_root),
        "campaignCommit": campaign.get("commit"),
        "source": str(source),
        "sourceIdentity": source_identity(source),
        "languageInventory": language_inventory,
        "selectedTools": sorted(selected),
        "mandatoryAvailableToolPolicy": {
            "tools": list(MANDATORY_AVAILABLE_TOOLS),
            "rule": "invoke every installed compatible tool; unavailable and not-applicable outcomes are explicit",
        },
        "analysisProvenance": {
            "firstPrinciplesOnly": True,
            "gitHistoryUsed": False,
            "changelogUsed": False,
            "advisoryMiningUsed": False,
            "patchedVersionDiffUsed": False,
            "internetPatchDiffUsed": False,
        },
        "tools": tools,
        "semanticGraphArtifacts": semantic_graph_artifacts,
        "languageSemanticArtifacts": language_semantic_artifacts,
        "leadCount": len(normalized),
        "untruncatedLeadCount": untruncated_lead_count,
        "leadSelection": "semantic-priority-not-tool-order",
        "leads": normalized,
    }
    write_json(run_record_path, run_record)
    print(run_record_path)
    if args.ingest:
        return ingest_run(campaign_root, run_record_path, args.max_leads)
    return 0


def task_exists(database: Path, task_id: str) -> bool:
    with sqlite3.connect(database) as connection:
        row = connection.execute("SELECT 1 FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    return row is not None


def ingest_run(campaign_root: Path, run_path: Path, max_leads: int) -> int:
    database = campaign_root / "orchestration.db"
    if not database.is_file():
        raise RuntimeError("orchestration.db is absent; run research_harness.py plan and queue first")
    run = read_json(run_path)
    registry_path = campaign_root / "tools" / "static-leads.json"
    registry = read_json(registry_path) if registry_path.is_file() else {
        "schemaVersion": 1,
        "createdAt": utc_now(),
        "updatedAt": utc_now(),
        "leads": [],
    }
    existing = {str(item["id"]): item for item in registry.get("leads", []) if isinstance(item, dict) and item.get("id")}
    created = 0
    for lead in run.get("leads", [])[:max_leads]:
        if not isinstance(lead, dict):
            continue
        lead_id = str(lead["id"])
        task_id = "static-" + lead_id.removeprefix("SL-").lower()
        if not task_exists(database, task_id):
            synthesis = lead.get("harnessSynthesis") if isinstance(lead.get("harnessSynthesis"), dict) else {}
            harness_instruction = (
                f" If the source path survives review, generate a {synthesis.get('preferredKind')} harness with "
                "scripts/harness_synthesizer.py and require an offline compile pass before fuzzing."
                if synthesis.get("eligible")
                else ""
            )
            objective = (
                f"Validate or falsify evidence lead {lead_id} at {lead.get('location')}. "
                f"Inspect the pinned source manually, establish attacker control and guards, then re-execute the recorded differential on a stock build. "
                f"Provenance: {lead['provenance']['runRecord']}; evidence: {', '.join(lead.get('evidence', []))}. "
                "Do not promote the analyzer or differential hit itself as a finding."
                + harness_instruction
            )
            command = [
                sys.executable,
                str(HARNESS),
                "task-add",
                str(campaign_root),
                task_id,
                "--title",
                f"Validate evidence lead: {lead.get('title')}",
                "--lane",
                "evidence-lead-validation",
                "--objective",
                objective,
                "--approach-family",
                str(lead.get("approachFamily") or "representation-parser"),
                "--success-criterion",
                "Retain a manual source slice confirming or falsifying the two consumers and guard ordering.",
                "--success-criterion",
                "Run a bounded positive/negative runtime discriminator on an unmodified supported build, or record the exact blocking mechanism.",
                "--success-criterion",
                "Link every conclusion to the static run, tool output, campaign commit, worker identity, and retained artifact paths.",
                "--priority",
                "650",
                "--max-attempts",
                "2",
            ]
            completed = subprocess.run(command, check=False, capture_output=True, text=True)
            if completed.returncode and not task_exists(database, task_id):
                raise RuntimeError(f"failed to create {task_id}: {completed.stderr.strip()}")
            if completed.returncode == 0:
                created += 1
        previous = existing.get(lead_id, {})
        observations = previous.get("observations", [])
        if not isinstance(observations, list):
            observations = []
        observation = {
            "runId": lead.get("provenance", {}).get("runId"),
            "runRecord": lead.get("provenance", {}).get("runRecord"),
            "campaignCommit": lead.get("provenance", {}).get("campaignCommit"),
            "evidence": lead.get("evidence", []),
            "observedAt": utc_now(),
        }
        if not any(item.get("runId") == observation["runId"] for item in observations if isinstance(item, dict)):
            observations.append(observation)
        saved = dict(lead)
        saved["taskId"] = task_id
        saved["status"] = "queued-validation"
        saved["ingestedAt"] = previous.get("ingestedAt") or utc_now()
        saved["observations"] = observations
        existing[lead_id] = saved
    registry["updatedAt"] = utc_now()
    registry["leads"] = sorted(existing.values(), key=lambda item: str(item["id"]))
    write_json(registry_path, registry)
    print(f"ingested {min(len(run.get('leads', [])), max_leads)} leads; created {created} validation tasks")
    print(registry_path)
    return 0


def ingest_command(args: argparse.Namespace) -> int:
    return ingest_run(
        args.campaign_dir.expanduser().resolve(),
        args.run.expanduser().resolve(),
        args.max_leads,
    )


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="execute selected analyzers and retain normalized leads")
    run.add_argument("campaign_dir", type=Path)
    run.add_argument("--source", type=Path)
    run.add_argument("--language")
    run.add_argument(
        "--tool",
        action="append",
        choices=(
            "trailmark", "joern", "aisec-cpg", "differential", "z3", "cppcheck", "codeql", "rea",
            "svf", "phasar", "pysa", "infer", "go-callgraph",
        ),
        help="add an analysis lane; installed core analyzers cannot be disabled",
    )
    run.add_argument(
        "--codeql-database",
        type=Path,
        help="optional prebuilt CodeQL database directory for SARIF v2.1.0 security query execution",
    )
    run.add_argument(
        "--sarif-report",
        action="append",
        type=Path,
        help="CodeQL or other SARIF v2.1.0 security report to normalize into static leads; repeatable",
    )
    run.add_argument(
        "--joern-findings",
        action="append",
        type=Path,
        help="Joern query JSON output from queries/joern/*.sc to normalize into static leads; repeatable",
    )
    run.add_argument(
        "--differential-spec",
        action="append",
        type=Path,
        help="two-consumer executable witness specification; repeatable",
    )
    run.add_argument("--z3-spec", action="append", type=Path)
    run.add_argument(
        "--aisec-cpg-language",
        choices=tuple(sorted(AISEC_CPG_MATURITY)),
        help="override the inferred AISEC CPG frontend for a mixed-language source tree",
    )
    run.add_argument(
        "--llvm-module",
        type=Path,
        help="exact .ll or .bc artifact for SVF and PhASAR; required when discovery is ambiguous",
    )
    run.add_argument(
        "--llvm-provenance",
        type=Path,
        help="reviewed build manifest containing source, dependency, compiler, flags, and patch identity",
    )
    run.add_argument(
        "--svf-analysis", choices=("ander", "fspta"), default="ander"
    )
    run.add_argument(
        "--phasar-analysis",
        help="optional built-in PhASAR analysis such as ifds-uninit or ide-xtaint",
    )
    run.add_argument(
        "--phasar-config",
        type=Path,
        help="reviewed PhASAR source/sink analysis configuration",
    )
    run.add_argument(
        "--pysa-no-verify",
        action="store_true",
        help="disable Pysa model verification and record the resulting coverage limitation",
    )
    run.add_argument(
        "--infer-build-spec",
        type=Path,
        help="JSON object with a reviewed argv command and optional in-tree workingDirectory",
    )
    run.add_argument(
        "--go-callgraph-algorithm",
        choices=("static", "cha", "rta", "vta"),
        default="cha",
    )
    run.add_argument("--go-pattern", default="./...")
    run.add_argument(
        "--rea-spec",
        action="append",
        type=Path,
        help="approved shipped-artifact REA analysis specification; repeatable",
    )
    run.add_argument(
        "--allow-unbound-z3",
        action="store_true",
        help="retain generic solver output but never enqueue it as a target-source lead",
    )
    run.add_argument("--timeout", type=int, default=120)
    run.add_argument("--max-leads", type=int, default=100)
    run.add_argument("--ingest", action="store_true")
    run.set_defaults(func=run_pipeline)
    ingest = sub.add_parser("ingest", help="create idempotent validation tasks from a retained run")
    ingest.add_argument("campaign_dir", type=Path)
    ingest.add_argument("--run", required=True, type=Path)
    ingest.add_argument("--max-leads", type=int, default=100)
    ingest.set_defaults(func=ingest_command)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if getattr(args, "timeout", 1) < 1 or args.max_leads < 1:
        raise SystemExit("timeouts and lead limits must be positive")
    try:
        return args.func(args)
    except (RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
