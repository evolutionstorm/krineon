"""Coverage ledger: every entry point x bug class is untested, clean, vulnerable or waived.

A cell only leaves ``untested`` with evidence, and falls back to ``untested`` when that
evidence stops holding: the verdict was retracted, or the reviewed file changed.
Scanner output is never evidence, because a pattern match is not a review.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from krineon.kernel.exclusions import check_finding_exclusions
from krineon.kernel.spec import OracleId as O
from krineon.store.dag import CampaignStore, get_node, hash_source_snippet, list_nodes, list_verdicts
from krineon.store.lifecycle import INVALIDATING_STATES, lifecycle_index

CELL_STATUSES = ("untested", "clean", "vulnerable", "waived")
SURFACE_KINDS = ("web", "parser", "native", "kernel", "codebase")  # codebase: one row for design-wide classes
_STATEFUL_SURFACE_KINDS = frozenset({"parser", "native", "web", "kernel"})
_REVIEWED_KINDS = frozenset({"run", "witness", "review_attestation", "experiment", "probe"})
_EXECUTABLE_KINDS = frozenset({"run", "experiment", "probe"})
_DYNAMIC_OBS_CATEGORIES = frozenset({"hunt_run", "explore_flow_run", "differential_run", "probe_run"})
_CLOSURE_ID = "CLOSE-CAMPAIGN"
_GUARD_SPEC_RE = re.compile(r"^(.+):(\d+)(?:-(\d+))?$")

_WAIVER_CONSTRUCT_RULES: dict[str, tuple[str, tuple[str, ...], re.Pattern[str] | None]] = {
    "memory-safety": (
        "C/C++ sources or unsafe Rust blocks exist in the repository",
        (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"),
        re.compile(r"\bunsafe\s*(?:\{|fn\b)"),
    ),
    "race-condition": (
        "locks, atomics, threads, goroutines, or concurrent/async handlers exist in the repository",
        (),
        re.compile(
            r"\b(?:pthread_(?:mutex|rwlock|create|cond)|std::(?:mutex|atomic|thread)|sync\.(?:Mutex|RWMutex|WaitGroup|Map)|"
            r"Atomic(?:Bool|Usize|Isize|U32|U64|I32|I64|Ptr)|Mutex::new|RwLock::new|ThreadingHTTPServer|"
            r"asyncio\.|threading\.Thread|Worker\(|go\s+func\b|async\s+(?:def|function|fn)\b)"
        ),
    ),
    "sql-injection": (
        "SQL queries or ORM database calls exist in the repository",
        (),
        re.compile(
            r"(?:\b(?:SELECT\s+[^\n]{1,80}\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|"
            r"\b(?:cursor\.execute|db\.query|db\.execute|knex\(|sequelize\.query|prisma\.\$queryRaw|sqlite3_exec|PQexec)\b)",
            re.IGNORECASE,
        ),
    ),
    "command-injection": (
        "subprocess or OS command execution calls exist in the repository",
        (),
        re.compile(
            r"\b(?:subprocess\.(?:run|Popen|call|check_output)|os\.system|os\.popen|exec\.Command|Command::new|"
            r"child_process|spawnSync|execFile|popen\(|system\(|execve\(|execvp\()"
        ),
    ),
    "path-traversal": (
        "filesystem path or archive extraction calls exist in the repository",
        (),
        re.compile(
            r"\b(?:send_file|send_from_directory|tarfile|zipfile|fs\.readFile|fs\.writeFile|os\.path\.join|path\.join|"
            r"filepath\.Join|fopen\(|openat\(|std::fs::(?:read|write|File::open))"
        ),
    ),
    "deserialization": (
        "deserialization primitives exist in the repository",
        (),
        re.compile(r"\b(?:pickle\.loads?|yaml\.(?:unsafe_)?load|marshal\.loads|unserialize\(|ObjectInputStream|BinaryFormatter|bincode::deserialize)"),
    ),
    "xxe": (
        "XML parser calls exist in the repository",
        (),
        re.compile(r"\b(?:xml\.etree|lxml\.etree|xml\.dom|xml\.sax|DocumentBuilder|SAXParser|xmlParse|xmlReadMemory|libxml)"),
    ),
    "ssrf": (
        "outbound HTTP/URL fetch calls exist in the repository",
        (),
        re.compile(r"\b(?:urllib\.request|requests\.(?:get|post|request)|httpx\.|aiohttp\.|http\.Get\(|http\.Client|axios\.|fetch\(|curl_easy_setopt|reqwest::)"),
    ),
    "jwt": (
        "JWT signing or verification calls exist in the repository",
        (),
        re.compile(r"\b(?:jwt\.(?:decode|encode|verify|sign)|jsonwebtoken|PyJWT|jose\.|HS256|RS256)"),
    ),
    "oauth": (
        "OAuth/OIDC authorization flows exist in the repository",
        (),
        re.compile(r"\b(?:redirect_uri|code_verifier|code_challenge|authorization_code|oauth2?|oidc)\b", re.IGNORECASE),
    ),
    "template-injection": (
        "template rendering engines exist in the repository",
        (),
        re.compile(r"\b(?:render_template_string|jinja2\.Template|Environment\(|ejs\.render|pug\.render|Handlebars\.compile|mustache\.render)"),
    ),
}


@dataclass(frozen=True)
class BugClass:
    """One ledger column: which oracles can prove it, where it applies, and how to hunt it."""

    class_id: str
    surfaces: tuple[str, ...]
    oracles: tuple[O, ...]
    guide: str


_PATTERNS = "references/variant-patterns.md"
BUG_CLASSES: dict[str, BugClass] = {
    item.class_id: item
    for item in (
        BugClass("access-control", ("web",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION, O.WEB_STATE_LEAK), "references/profile-web.md"),
        BugClass("browser-trust", ("codebase",), (O.WEB_XSS, O.WEB_AUTHZ_MUTATION), _PATTERNS),
        BugClass("cache-poisoning", ("web",), (O.WEB_CACHE_POISONING,), "references/profile-web.md"),
        BugClass(
            "command-injection", ("web", "native"), (O.WEB_SERVER_RCE, O.NATIVE_COMMAND_EXEC), "references/profile-control-plane.md"
        ),
        BugClass("confused-deputy", ("codebase",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION, O.WEB_SSRF_OOB), _PATTERNS),
        BugClass("data-exposure", ("codebase",), (O.WEB_CROSS_TENANT_READ, O.WEB_STATE_LEAK), _PATTERNS),
        BugClass("denial-of-service", ("web", "parser"), (O.WEB_DOS, O.WEB_COST_AMPLIFICATION), "references/profile-web.md"),
        BugClass(
            "deserialization",
            ("web", "parser"),
            (O.WEB_SERVER_RCE, O.NATIVE_COMMAND_EXEC, O.NATIVE_PATH_ESCAPE, O.WEB_DOS),
            "references/bug-classes/deserialization.md",
        ),
        BugClass("exposed-management", ("codebase",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION, O.WEB_SERVER_RCE), _PATTERNS),
        BugClass("jwt", ("web",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION), "references/bug-classes/jwt.md"),
        BugClass("llm-trust", ("codebase",), (O.WEB_SSRF_OOB, O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION), _PATTERNS),
        BugClass(
            "memory-safety",
            ("native", "parser", "kernel"),
            (O.ASAN_FAULT, O.UBSAN_FAULT, O.CONTROLLED_PC, O.KASAN_SPLAT),
            "references/profile-native.md",
        ),
        BugClass("oauth", ("web",), (O.WEB_CROSS_TENANT_READ, O.WEB_AUTHZ_MUTATION), "references/bug-classes/oauth.md"),
        BugClass(
            "parser-differential",
            ("codebase",),
            (O.WEB_AUTHZ_MUTATION, O.WEB_CROSS_TENANT_READ, O.WEB_SSRF_OOB, O.NATIVE_INTEGRITY_BYPASS),
            _PATTERNS,
        ),
        BugClass(
            "path-traversal",
            ("web", "parser", "native"),
            (O.NATIVE_PATH_ESCAPE, O.NATIVE_INTEGRITY_BYPASS),
            "references/profile-native.md",
        ),
        BugClass(
            "prototype-pollution",
            ("web", "parser"),
            (O.WEB_SERVER_RCE, O.WEB_AUTHZ_MUTATION, O.WEB_XSS, O.WEB_DOS),
            "references/bug-classes/prototype-pollution.md",
        ),
        BugClass(
            "race-condition",
            ("web", "native", "kernel"),
            (
                O.WEB_LIMIT_BYPASS,
                O.WEB_INTERFERENCE,
                O.WEB_STATE_LEAK,
                O.WEB_AUTHZ_MUTATION,
                O.WEB_CROSS_TENANT_READ,
                O.NATIVE_PATH_ESCAPE,
                O.NATIVE_INTEGRITY_BYPASS,
                O.KCSAN_RACE,
            ),
            "references/bug-classes/race-condition.md",
        ),
        BugClass("request-smuggling", ("web",), (O.WEB_REQUEST_SMUGGLING,), "references/http-protocol-harness.md"),
        BugClass(
            "sandbox-escape",
            ("codebase",),
            (
                O.WEB_SERVER_RCE,
                O.NATIVE_COMMAND_EXEC,
                O.NATIVE_PATH_ESCAPE,
                O.ELECTRON_IPC_RCE,
                O.ELECTRON_PRELOAD_ESCAPE,
                O.V8_SANDBOX_VIOLATION,
                O.CONTAINER_ESCAPE,
                O.KERNEL_LPE,
            ),
            _PATTERNS,
        ),
        BugClass("sql-injection", ("web",), (O.WEB_SQL_INJECTION,), "references/profile-web.md"),
        BugClass("ssrf", ("web",), (O.WEB_SSRF_OOB,), "references/profile-web.md"),
        BugClass(
            "template-injection", ("web",), (O.WEB_SERVER_RCE, O.WEB_XSS), "references/bug-classes/template-injection.md"
        ),
        BugClass("xss", ("web",), (O.WEB_XSS,), "references/profile-web.md"),
        BugClass("xxe", ("web", "parser"), (O.WEB_SSRF_OOB, O.WEB_DOS), "references/bug-classes/xxe.md"),
    )
}


def _digest(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _cell_id(surface_id: str, class_id: str) -> str:
    return f"CELL-{_digest(surface_id, class_id)[:16]}"


def _known_class(class_id: str) -> BugClass:
    if class_id not in BUG_CLASSES:
        raise ValueError(f"unknown bug class {class_id!r}; expected one of {', '.join(BUG_CLASSES)}")
    return BUG_CLASSES[class_id]


def surface_key(kind: str, name: str, file_path: str = "") -> str:
    return f"SURF-{_digest(kind, name.strip(), file_path.strip())[:14]}"


def add_surface(
    store: CampaignStore,
    *,
    kind: str,
    name: str,
    file_path: str = "",
    spec_id: str = "",
    extra_classes: Iterable[str] = (),
    risk_tier: str = "",
    risk_score: int = 0,
    risk_reasons: Iterable[str] = (),
    pure_accessor: bool = False,
) -> dict[str, Any]:
    """Add one entry point with a cell per applicable bug class. Existing cells are kept."""
    if kind not in SURFACE_KINDS:
        raise ValueError(f"surface kind must be one of {', '.join(SURFACE_KINDS)}")
    if not name.strip():
        raise ValueError("a coverage surface needs a name")
    extras = [_known_class(class_id).class_id for class_id in extra_classes]
    classes = sorted({c.class_id for c in BUG_CLASSES.values() if kind in c.surfaces} | set(extras))
    surface_id = surface_key(kind, name, file_path)
    with store.write_transaction():
        created = get_node(store.conn, surface_id) is None
        if created:
            payload: dict[str, Any] = {
                "kind": kind,
                "name": name.strip(),
                "filePath": file_path.strip(),
                "specId": spec_id,
            }
            if risk_tier:
                payload.update(
                    {
                        "riskTier": risk_tier,
                        "riskScore": int(risk_score),
                        "riskReasons": list(risk_reasons),
                        "pureAccessor": bool(pure_accessor),
                    }
                )
            store.upsert_node(
                surface_id,
                "coverage_surface",
                fingerprint=surface_id,
                payload=payload,
            )
        for class_id in classes:
            cell_id = _cell_id(surface_id, class_id)
            if get_node(store.conn, cell_id) is None:
                store.upsert_node(
                    cell_id,
                    "coverage_cell",
                    fingerprint=cell_id,
                    payload={"surfaceId": surface_id, "bugClass": class_id, "status": "untested", "history": []},
                )
                store.link(cell_id, surface_id, "covers")
    return {"surfaceId": surface_id, "created": created, "bugClasses": classes}


def standing_verdicts(store: CampaignStore) -> dict[str, dict[str, Any]]:
    """Receipts of confirmed verdicts that were not withdrawn, refuted or rejected, by verdict id."""
    lifecycles = lifecycle_index(store)
    valid: dict[str, dict[str, Any]] = {}
    for verdict in list_verdicts(store.conn):
        ids = (str(verdict["id"]), str(verdict["derivationId"]))
        if verdict["status"] != "confirmed" or any(lifecycles.get(i) in INVALIDATING_STATES for i in ids):
            continue
        receipt = json.loads(store.get_blob(str(verdict["receiptBlobSha256"])))
        if (receipt.get("differentialMatrix") or {}).get("rejected") or check_finding_exclusions(receipt=receipt):
            continue
        valid[ids[0]] = receipt
    return valid


def _valid_verdicts(store: CampaignStore) -> dict[str, str]:
    return {verdict_id: str(receipt.get("oracleId") or "") for verdict_id, receipt in standing_verdicts(store).items()}


def _proving(evidence: Iterable[str], class_id: str, valid: dict[str, str]) -> list[str]:
    wanted = {oracle.value for oracle in BUG_CLASSES[class_id].oracles}
    return [item for item in evidence if valid.get(item) in wanted]


def parse_guard_citation(raw: str, source_root: Path | None = None) -> dict[str, Any]:
    """Parse ``FILE:START-END`` (or ``FILE:LINE``) and snippet-hash it when ``source_root`` is given."""
    text = raw.strip()
    m = _GUARD_SPEC_RE.match(text)
    if not m:
        raise ValueError(f"guard citation {raw!r} must have format FILE:START-END or FILE:LINE")
    rel = m.group(1).strip().lstrip("./")
    start = int(m.group(2))
    end = int(m.group(3) or start)
    if start < 1 or end < start:
        raise ValueError(f"guard citation {raw!r} has invalid line range {start}-{end}")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError(f"guard citation path must be relative inside source root: {rel!r}")
    digest: str | None = None
    if source_root is not None:
        digest = hash_source_snippet(source_root, rel, start_line=start, end_line=end)
        if digest is None:
            raise ValueError(f"guard citation {raw!r} could not be resolved in {source_root}")
    return {"filePath": rel, "startLine": start, "endLine": end, "snippetSha256": digest}


def _load_cpg_doc(store: CampaignStore) -> dict[str, Any]:
    for name in ("unified-cpg.json", "prepass-cpg.json"):
        cpg_path = store.root / "cpg" / name
        if cpg_path.is_file():
            try:
                doc = json.loads(cpg_path.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    return doc
            except (OSError, ValueError):
                pass
    for node in reversed(list_nodes(store.conn, kind="observation")):
        p = node.get("payload") or {}
        if p.get("category") == "cpg_evidence":
            return p
    return {}


def _check_waiver_constructs(store: CampaignStore, class_id: str, source_root: Path | None) -> str | None:
    """Return a non-empty reason if CPG or source evidence shows ``class_id`` constructs exist in the repo."""
    rule = _WAIVER_CONSTRUCT_RULES.get(class_id)
    if rule is None:
        return None
    reason, exts, pattern = rule
    cpg = _load_cpg_doc(store)
    constructs = cpg.get("constructs") if isinstance(cpg.get("constructs"), dict) else {}
    cpg_key_map = {
        "memory-safety": ("c_cpp_files", "unsafe_rust"),
        "race-condition": ("concurrency_primitives",),
        "sql-injection": ("sql_orm_calls",),
        "command-injection": ("shell_exec_calls",),
        "path-traversal": ("path_fs_calls",),
        "deserialization": ("deser_calls",),
        "xxe": ("xml_calls",),
        "ssrf": ("ssrf_net_calls",),
        "jwt": ("jwt_calls",),
        "oauth": ("oauth_calls",),
        "template-injection": ("template_calls",),
    }
    for ck in cpg_key_map.get(class_id, ()):
        if int(constructs.get(ck) or 0) > 0:
            return f"{reason} (prepass-cpg.json: {ck}={constructs[ck]})"
    # Also inspect CPG pointsTo/edges symbols when constructs dict wasn't populated
    if cpg and pattern is not None:
        blob = " ".join(
            [*(str(k) for k in (cpg.get("pointsTo") or {}).keys()), *(str(e[1]) for e in (cpg.get("edges") or ()) if isinstance(e, list) and len(e) == 2)]
        )
        if blob and pattern.search(blob):
            return f"{reason} (matched in prepass-cpg.json)"
    if source_root is not None and source_root.is_dir():
        scanned = 0
        for path in sorted(source_root.rglob("*")):
            if scanned >= 300:
                break
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(source_root)
            if any(part.startswith(".") or part in {"node_modules", "target", "vendor", "tests", "test", "__tests__"} for part in rel.parts):
                continue
            suf = path.suffix.lower()
            if exts and suf in exts:
                return f"{reason} (found {rel.as_posix()})"
            if suf not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".rb", ".php"}:
                continue
            scanned += 1
            if pattern is not None:
                try:
                    txt = path.read_text(encoding="utf-8", errors="replace")[:65536]
                except OSError:
                    continue
                if pattern.search(txt):
                    return f"{reason} (matched in {rel.as_posix()})"
    return None


def _resolve_evidence(store: CampaignStore, item: str) -> str:
    """Accept a stored blob, a verdict, or a machine-recorded dynamic/review node."""
    ref = item.strip()
    if ref.upper().startswith(("OBS-TOOL-", "CPG-", "Z3-", "REA-")):
        raise ValueError(
            f"{ref} is an inert static microscope observation (OBS-TOOL-*/CPG-*/Z3-*/REA-*), "
            "which grants zero safety or odometer credit and cannot be cited as coverage evidence"
        )
    if any(ref == verdict["id"] for verdict in list_verdicts(store.conn)):
        return ref
    node = get_node(store.conn, ref)
    if node is not None:
        payload = node.get("payload") or {}
        if payload.get("category") == "tool_microscope" or payload.get("inert") is True:
            raise ValueError(
                f"{ref} is an inert static microscope observation, which grants zero safety credit and cannot be cited as coverage evidence"
            )
        analyst_lead = node["kind"] == "lead" and payload.get("stage") == "worker-lead"
        dynamic_obs = node["kind"] == "observation" and payload.get("category") in _DYNAMIC_OBS_CATEGORIES
        if node["kind"] in _REVIEWED_KINDS or analyst_lead or dynamic_obs:
            return ref
        raise ValueError(f"{ref} is {node['kind']} output from a scan, which is not evidence of a review")
    row = store.conn.execute("SELECT size FROM blobs WHERE sha256 = ?", (ref.lower(),)).fetchone()
    if row is None:
        raise ValueError(f"evidence {ref!r} is not a verdict, node or blob of this campaign")
    if not int(row[0]):
        raise ValueError(f"evidence blob {ref} is empty")
    return ref.lower()


def _validate_executable_clean_evidence(
    store: CampaignStore,
    proof: list[str],
    *,
    surface_kind: str,
    surface_file: str,
) -> None:
    """Enforce P0-5: ban prose-only blobs & auto-smoke runs for ``clean`` across all surfaces."""
    verdict_ids = {str(v["id"]) for v in list_verdicts(store.conn)}
    rejection_reasons: list[str] = []
    for ref in proof:
        if ref in verdict_ids:
            return  # Refuted ProofKernel control receipt (confirmed verdicts are rejected separately)
        node = get_node(store.conn, ref)
        if node is None:
            rejection_reasons.append(f"{ref[:12]} is a plain blob/note, not executable dynamic evidence")
            continue
        kind = str(node.get("kind") or "")
        payload = node.get("payload") or {}
        if payload.get("origin") == "auto-smoke":
            rejection_reasons.append(
                f"{ref} has origin='auto-smoke'; auto-generated harnesses/flows cannot mark surfaces clean"
            )
            continue
        if kind == "experiment":
            if payload.get("targetReached") is not True:
                rejection_reasons.append(
                    f"{ref} status is {payload.get('status') or 'INCONCLUSIVE_UNREACHED'} (reached is not true)"
                )
                continue
            exec_map = payload.get("executedLinesByFile")
            if surface_file and isinstance(exec_map, dict) and exec_map and surface_file not in exec_map:
                if not any(k.endswith(f"/{surface_file}") or surface_file.endswith(f"/{k}") for k in exec_map):
                    rejection_reasons.append(f"{ref} did not execute any lines in surface file {surface_file!r}")
                    continue
            return
        if kind == "probe":
            exec_map = payload.get("executedLines")
            if surface_file and isinstance(exec_map, dict) and exec_map and surface_file not in exec_map:
                if not any(k.endswith(f"/{surface_file}") or surface_file.endswith(f"/{k}") for k in exec_map):
                    rejection_reasons.append(f"{ref} did not execute any lines in surface file {surface_file!r}")
                    continue
            return
        if kind == "run":
            return
        if kind == "observation" and payload.get("category") in _DYNAMIC_OBS_CATEGORIES:
            covered = payload.get("coveredFiles") or {}
            if surface_file and isinstance(covered, dict) and covered and surface_file not in covered:
                if not any(k.endswith(f"/{surface_file}") or surface_file.endswith(f"/{k}") for k in covered):
                    rejection_reasons.append(f"{ref} did not measure execution on surface file {surface_file!r}")
                    continue
            return
        if kind == "review_attestation" and payload.get("reviewKind") == "challenge-clean" and payload.get("outcome") == "confirmed":
            return
        if kind == "subsystem_challenge" and payload.get("verdict") == "ATTEST_DEEP":
            return
        rejection_reasons.append(f"{ref} ({kind}) is not executable dynamic execution evidence")
    detail = "; ".join(rejection_reasons) if rejection_reasons else "no executable evidence provided"
    raise ValueError(
        f"clean on {surface_kind} surface requires executable dynamic evidence (reached:true experiment, probe, AI-authored hunt, or refuted ProofKernel receipt): {detail}"
    )


def mark_cells(
    store: CampaignStore,
    *,
    surfaces: Iterable[str],
    bug_classes: Iterable[str],
    status: str,
    actor: str,
    notes: str,
    evidence: Iterable[str] = (),
    guards: Iterable[str] = (),
    assumptions: Iterable[str] = (),
    source_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Decide cells. ``all`` only waives, for one side at a time, and only touches untested cells."""
    if status not in CELL_STATUSES:
        raise ValueError(f"coverage status must be one of {', '.join(CELL_STATUSES)}")
    if not actor.strip() or not notes.strip():
        raise ValueError("every coverage decision needs an actor and notes")
    wanted_surfaces, wanted_classes = list(surfaces), list(bug_classes)
    if "all" in wanted_surfaces:
        raise ValueError(
            "--surface all bulk waivers are banned (v2.4 P0-5); inspect and decide each surface individually"
        )
    wildcard = "all" in wanted_classes
    if wildcard and status != "waived":
        raise ValueError("'all' may only be waived: clean and vulnerable are decided cell by cell")
    for class_id in wanted_classes:
        if class_id != "all":
            _known_class(class_id)
    proof = [_resolve_evidence(store, item) for item in evidence]
    parsed_guards = [parse_guard_citation(g, source_root) for g in guards]
    linked_assumptions: list[str] = []
    for aid in assumptions:
        ref = aid.strip()
        if not ref:
            continue
        anode = get_node(store.conn, ref)
        if anode is None or anode.get("kind") != "assumption":
            raise ValueError(f"unknown assumption {ref!r}: record it first with `krineon assume`")
        if (anode.get("payload") or {}).get("status") == "falsified":
            raise ValueError(f"cannot cite falsified assumption {ref!r} to mark a cell clean")
        linked_assumptions.append(ref)
    if status == "clean" and not proof:
        raise ValueError("clean requires evidence of what was tested")

    # P0-1: CPG-gated bulk waivers when `--surface all` tries to waive a bug class present in the codebase
    if status == "waived" and "all" in wanted_surfaces:
        for class_id in wanted_classes:
            if class_id != "all":
                blocked = _check_waiver_constructs(store, class_id, source_root)
                if blocked:
                    raise ValueError(
                        f"cannot bulk-waive {class_id!r} across all surfaces: {blocked}; "
                        "inspect and decide affected surfaces individually"
                    )

    valid = _valid_verdicts(store)
    nodes = {node["id"]: node for node in list_nodes(store.conn, kind="coverage_cell")}
    known = {node["id"]: node["payload"] for node in list_nodes(store.conn, kind="coverage_surface")}
    selected = []
    for surface_id in known if "all" in wanted_surfaces else wanted_surfaces:
        if surface_id not in known:
            raise ValueError(f"unknown coverage surface: {surface_id}")
        for class_id in BUG_CLASSES if "all" in wanted_classes else wanted_classes:
            node = nodes.get(_cell_id(surface_id, class_id))
            if node is not None:
                selected.append(node)
            elif not wildcard:
                raise ValueError(f"{surface_id} has no {class_id} cell; add it with `coverage add --bug-class {class_id}`")

    updated: list[dict[str, Any]] = []
    with store.write_transaction():
        for node in selected:
            cell = node["payload"]
            class_id, surface = cell["bugClass"], known[cell["surfaceId"]]
            current = _effective(store, cell, surface, valid, source_root)[0]
            if wildcard and current != "untested":
                continue
            label = f"{surface['name']} x {class_id}"
            if current == "vulnerable" and status != "vulnerable":
                raise ValueError(f"{label} has a standing confirmed verdict; retract it before changing the cell")
            proving = _proving(proof, class_id, valid)
            if status == "vulnerable" and not proving:
                oracles = ", ".join(o.value for o in BUG_CLASSES[class_id].oracles)
                raise ValueError(f"{label} needs a confirmed verdict from one of: {oracles}")
            if status == "clean" and proving:
                raise ValueError(f"{label} cannot be clean: {proving[0]} confirms it is vulnerable")
            if status == "clean":
                _validate_executable_clean_evidence(
                    store,
                    proof,
                    surface_kind=str(surface.get("kind") or ""),
                    surface_file=str(surface.get("filePath") or ""),
                )
                if str(surface.get("kind") or "") in _STATEFUL_SURFACE_KINDS and not parsed_guards:
                    raise ValueError(
                        f"{label}: clean on {surface.get('kind')} surface requires at least one structured guard citation "
                        "(--guard FILE:START-END) naming the code enforcing the invariant"
                    )
            past = {k: cell[k] for k in ("status", "actor", "notes", "evidence", "guards", "assumptions") if k in cell}
            file_path = str(surface.get("filePath") or "")
            digest = hash_source_snippet(source_root, file_path) if source_root and file_path else None
            payload = {
                "surfaceId": cell["surfaceId"],
                "bugClass": class_id,
                "status": status,
                "actor": actor.strip(),
                "notes": notes.strip(),
                "evidence": proof,
                "guards": parsed_guards,
                "assumptions": linked_assumptions,
                "sourceSha256": digest,
                "history": [*cell["history"], past],
            }
            store.upsert_node(node["id"], "coverage_cell", fingerprint=node["id"], payload=payload)
            for aid in linked_assumptions:
                store.link_if_exists(node["id"], aid, "assumes")
            updated.append({"cellId": node["id"], "surface": surface["name"], "bugClass": class_id, "status": status})
    return updated


def _effective(
    store: CampaignStore, cell: dict[str, Any], surface: dict[str, Any], valid: dict[str, str], source_root: Path | None
) -> tuple[str, str]:
    """Return the status that still holds, and why a decided cell reopened."""
    status = str(cell["status"])
    if status == "vulnerable" and not _proving(cell.get("evidence") or [], cell["bugClass"], valid):
        return "untested", "its confirmed verdict no longer stands"
    if status == "clean":
        for aid in cell.get("assumptions") or ():
            anode = get_node(store.conn, str(aid))
            if anode is not None and (anode.get("payload") or {}).get("status") == "falsified":
                return "untested", f"linked global assumption {aid} was falsified"
    if status == "clean" and source_root is not None:
        if cell.get("sourceSha256") and surface.get("filePath"):
            if hash_source_snippet(source_root, surface["filePath"]) != cell["sourceSha256"]:
                return "untested", "the reviewed file changed"
        for guard in cell.get("guards") or ():
            if isinstance(guard, dict) and guard.get("snippetSha256"):
                cur = hash_source_snippet(
                    source_root,
                    str(guard["filePath"]),
                    start_line=int(guard["startLine"]),
                    end_line=int(guard["endLine"]),
                )
                if cur != guard["snippetSha256"]:
                    return "untested", f"cited guard {guard['filePath']}:{guard['startLine']}-{guard['endLine']} changed"
    return status, ""


def build_challenge_packet(
    store: CampaignStore,
    cell_id: str,
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Build an adversarial 'break-my-clean' packet for an originator-disjoint challenger subagent (P1-1)."""
    cell_node = get_node(store.conn, cell_id)
    if cell_node is None or cell_node.get("kind") != "coverage_cell":
        raise ValueError(f"unknown coverage cell: {cell_id!r}")
    cell = cell_node.get("payload") or {}
    surf_node = get_node(store.conn, str(cell.get("surfaceId") or ""))
    surface = (surf_node.get("payload") or {}) if surf_node else {}
    surf_file = str(surface.get("filePath") or "")

    # (a) Originator's cited guard snippets
    guards_out: list[dict[str, Any]] = []
    for g in cell.get("guards") or ():
        if not isinstance(g, dict):
            continue
        item = dict(g)
        if source_root is not None and source_root.is_dir():
            gpath = (source_root / str(g["filePath"])).resolve()
            if gpath.is_file():
                lines = gpath.read_text(encoding="utf-8", errors="replace").splitlines()
                lo, hi = max(1, int(g["startLine"])), min(len(lines), int(g["endLine"]))
                item["snippet"] = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
        guards_out.append(item)

    # (b) Unexecuted lines & frontier blockers in the module
    unreached: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="lead"):
        p = node.get("payload") or {}
        if p.get("ruleId") != "coverage-frontier-blocker":
            continue
        fp = str(p.get("filePath") or "")
        if not surf_file or fp == surf_file or Path(fp).parent == Path(surf_file).parent:
            unreached.append(
                {
                    "leadId": node["id"],
                    "filePath": fp,
                    "line": p.get("startLine"),
                    "predicate": p.get("blockingPredicate") or p.get("predicate") or p.get("summary"),
                    "hint": p.get("suggestedGrammarHint") or p.get("hint"),
                }
            )

    # (c) CPG callers, callbacks & dataflow slices touching this module
    cpg = _load_cpg_doc(store)
    module_stem = Path(surf_file).stem.lower() if surf_file else str(surface.get("name") or "").lower()
    edges = [
        e for e in (cpg.get("edges") or ())
        if isinstance(e, list) and len(e) == 2 and (not module_stem or module_stem in str(e[0]).lower() or module_stem in str(e[1]).lower())
    ][:30]
    slices = [
        s for s in (cpg.get("dataflowSlices") or ())
        if isinstance(s, dict) and (not module_stem or module_stem in str(s.get("caller", "")).lower() or module_stem in str(s.get("callee", "")).lower())
    ][:20]
    # (d) Compact <=25-line Target Mental Model Invariant Card + linked ASSUME-* + applicable SPEC-* rules (v2.3)
    model_nodes = [n for n in list_nodes(store.conn, kind="model_card")]
    card_lines: list[str] = []
    if model_nodes:
        card_lines.append("# Target Mental Model & Invariant Card")
        for mnode in model_nodes[:22]:
            mp = mnode.get("payload") or {}
            card_lines.append(f"- [{mp.get('category')}] {mp.get('subject')}: {mp.get('rule')}")
    linked_assumes: list[dict[str, Any]] = []
    for aid in cell.get("assumptions") or ():
        anode = get_node(store.conn, str(aid))
        if anode is not None:
            ap = anode.get("payload") or {}
            linked_assumes.append({"assumptionId": aid, "symbol": ap.get("symbol"), "precondition": ap.get("precondition"), "status": ap.get("status"), "writerCount": ap.get("writerCount", 0)})
    spec_rules = [
        {"specRuleId": n["id"], "sourceRef": (n.get("payload") or {}).get("sourceRef"), "modality": (n.get("payload") or {}).get("modality"), "ruleText": (n.get("payload") or {}).get("ruleText"), "status": (n.get("payload") or {}).get("status")}
        for n in list_nodes(store.conn, kind="spec_rule")
        if not (n.get("payload") or {}).get("surfaceId") or (n.get("payload") or {}).get("surfaceId") == cell.get("surfaceId")
    ][:10]
    return {
        "cellId": cell_id,
        "surfaceId": cell.get("surfaceId"),
        "surface": surface.get("name"),
        "surfaceKind": surface.get("kind"),
        "filePath": surf_file,
        "bugClass": cell.get("bugClass"),
        "status": cell.get("status"),
        "originator": cell.get("actor", ""),
        "originatorNotes": cell.get("notes", ""),
        "originatorEvidence": cell.get("evidence") or [],
        "guards": guards_out,
        "assumptions": linked_assumes,
        "specRules": spec_rules,
        "invariantCard": "\n".join(card_lines[:25]),
        "unexecutedBranches": unreached[:20],
        "cpgCallersAndSlices": {"edges": edges, "dataflowSlices": slices},
        "challengerDirective": (
            "Design one counter-experiment attempting to bypass the cited guard(s) or falsify linked ASSUME-* preconditions "
            "via re-entrancy, integer wrap, partial error-path rollback, spec-vs-code gap, or an alternate CPG caller/callback. "
            "Record outcome='refuted' if bypassed (reopens cell) or outcome='confirmed' if the guard held."
        ),
    }


def audit_ledger(store: CampaignStore, source_root: Path | None = None) -> dict[str, Any]:
    """Evaluate every cell. ``ledgerSha256`` identifies the decisions a campaign was finished with."""
    valid = _valid_verdicts(store)
    surfaces = {node["id"]: node["payload"] for node in list_nodes(store.conn, kind="coverage_surface")}
    counts = dict.fromkeys(CELL_STATUSES, 0)
    cells: list[dict[str, Any]] = []
    for node in list_nodes(store.conn, kind="coverage_cell"):
        cell = node["payload"]
        surface = surfaces[cell["surfaceId"]]
        status, reopened = _effective(store, cell, surface, valid, source_root)
        counts[status] += 1
        item = {
            "cellId": node["id"],
            "surfaceId": cell["surfaceId"],
            "surface": surface["name"],
            "surfaceKind": surface["kind"],
            "filePath": surface["filePath"],
            "bugClass": cell["bugClass"],
            "status": status,
            "actor": cell.get("actor", ""),
            "notes": cell.get("notes", ""),
            "evidence": cell.get("evidence", []),
            "guards": cell.get("guards", []),
            "challengeVerified": bool(cell.get("challengeVerified")),
            "challengeReviewId": cell.get("challengeReviewId"),
        }
        cells.append({**item, "reopened": reopened} if reopened else item)
    cells.sort(key=lambda item: (item["surface"], item["filePath"], item["bugClass"]))
    state = [[c["cellId"], c["status"], c["notes"], c["evidence"]] for c in sorted(cells, key=lambda c: c["cellId"])]
    return {
        "surfaces": len(surfaces),
        "cells": len(cells),
        "counts": counts,
        "ledgerSha256": hashlib.sha256(json.dumps(state).encode("utf-8")).hexdigest(),
        "items": cells,
    }


def record_closure(store: CampaignStore, ledger: dict[str, Any], source_root: Path | None) -> dict[str, Any]:
    payload = {
        "ledgerSha256": ledger["ledgerSha256"],
        "counts": ledger["counts"],
        "source": str(source_root) if source_root else "",
    }
    return store.upsert_node(_CLOSURE_ID, "campaign_closure", fingerprint=ledger["ledgerSha256"], payload=payload)


def coverage_status(store: CampaignStore) -> dict[str, Any]:
    """Short summary. A finished campaign reopens as soon as any ledger decision changes."""
    closure = (get_node(store.conn, _CLOSURE_ID) or {}).get("payload") or {}
    source = Path(closure["source"]) if closure.get("source") else None
    ledger = audit_ledger(store, source if source and source.is_dir() else None)
    return {
        "surfaces": ledger["surfaces"],
        "cells": ledger["cells"],
        "counts": ledger["counts"],
        "finished": bool(closure) and closure["ledgerSha256"] == ledger["ledgerSha256"],
    }
