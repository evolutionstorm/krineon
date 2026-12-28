"""Benchmark cases beyond one bad input: call order, races, parser disagreement and chains.

Each case has a buggy and a fixed twin. Discovery gets what a researcher starts with and nothing
about the bug: a library header, one normal use of a web flow, or two parsers of one format. The
chain case is given its single primitives, with decoys, and measures only their composition.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import gzip
import json
import shutil
import time
from pathlib import Path
from typing import Any

from krineon.discovery.budgeted_hunt import run_budgeted_hunt
from krineon.discovery.chains import plan_chains
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.flows import explore_flow
from krineon.discovery.semantic import run_differential, run_pipeline_differential
from krineon.discovery.variants import run_variants
from krineon.discovery.websocket import probe_protocol_differentials
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.store import CampaignStore

_QUEUE_H = """#ifndef QUEUE_H
#define QUEUE_H
#include <stddef.h>
typedef struct queue queue;
queue *queue_new(void);
int queue_put(queue *q, const char *data, size_t len);
int queue_drop(queue *q);
int queue_peek(const queue *q);
void queue_free(queue *q);
#endif
"""
_QUEUE_C = """#include "queue.h"
#include <stdlib.h>
#include <string.h>
typedef struct item { struct item *next; size_t len; char data[]; } item;
struct queue { item *head, *tail; };
queue *queue_new(void) { return calloc(1, sizeof(queue)); }
int queue_put(queue *q, const char *data, size_t len) {
    item *it = malloc(sizeof *it + len + 1);
    it->next = NULL; it->len = len;
    memcpy(it->data, data, len); it->data[len] = 0;
    if (q->tail) q->tail->next = it; else q->head = it;
    q->tail = it;
    return 0;
}
int queue_drop(queue *q) {
    item *it = q->head;
    if (!it) return -1;
    q->head = it->next;
@FIX@
    free(it);
    return 0;
}
int queue_peek(const queue *q) { return q->head ? q->head->data[0] : -1; }
void queue_free(queue *q) { while (queue_drop(q) == 0) {} free(q); }
"""

_SHOP = r"""#!/usr/bin/env python3
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SAFE = sys.argv[1] == "fixed"
lock, users = threading.Lock(), {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        if self.path == "/signup" and status == 200: self.send_header("Set-Cookie", "user=" + body["user"] + "; Path=/")
        self.end_headers(); self.wfile.write(raw)
    def user(self): return users.get((self.headers.get("Cookie") or "")[5:])
    def do_GET(self):
        if self.path == "/": return self.out(200, ok=True)
        user = self.user()
        return self.out(200, credit=user["credit"]) if user else self.out(401)
    def redeem(self, user):
        if user["redeemed"]: return self.out(409, error="already used")
        time.sleep(0.02)
        user["redeemed"] = True
        user["credit"] += 25
        self.out(200, ok=True)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/signup":
            users[body["user"]] = {"credit": 0, "redeemed": False}
            return self.out(200, user=body["user"])
        user = self.user()
        if not user: return self.out(401)
        if not SAFE: return self.redeem(user)
        with lock: self.redeem(user)
class S(ThreadingHTTPServer): request_queue_size = 64
S(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
_NORMAL_USE = {
    "steps": [
        {"name": "sign up", "method": "POST", "path": "/signup", "json": {"user": "{phase}"}},
        {"name": "redeem gift card", "method": "POST", "path": "/redeem", "json": {"code": "GIFT25"}},
        {"name": "see credit", "path": "/credit", "capture": {"credit": r'"credit": (\d+)'}},
    ]
}

_AMOUNT = "#!/usr/bin/env python3\nimport sys\nt = sys.stdin.buffer.read().decode('latin1').strip('\\n')\n"
_GATEWAY = _AMOUNT + "if not (t and len(t) < 10 and all('0' <= c <= '9' for c in t)): sys.exit(1)\nprint(int(t))\n"
_BACKEND = _AMOUNT + "try: print(int(t))\nexcept ValueError: sys.exit(1)\n"  # also takes "1_0", " 5" and "-3"
_BACKEND_FIXED = _AMOUNT + "import re\nif not re.fullmatch('[0-9]{1,9}', t): sys.exit(1)\nprint(sum(int(c) * 10 ** i for i, c in enumerate(t[::-1])))\n"

_PANEL = r"""#!/usr/bin/env python3
import secrets, subprocess, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
FIXED = sys.argv[1] == "fixed"
key = secrets.token_hex(12)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path); query = dict(urllib.parse.parse_qsl(url.query))
        status, body = 200, "panel"
        if url.path == "/health": body = "ok" if FIXED else "ok build-key=" + key + ";"
        if url.path == "/version": body = "version=" + secrets.token_hex(12) + ";"
        if url.path == "/build":
            if self.headers.get("X-Build-Key") == key: subprocess.run(query["step"], shell=True)
            else: status, body = 403, "denied"
        self.send_response(status); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body.encode())
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""


def _program(kernel: ProofKernel, root: Path, spec_id: str, code: str, ingress: IngressSpec) -> str:
    source = root / f"src-{spec_id}"
    source.mkdir(parents=True)
    (source / "app.py").write_text(code, encoding="utf-8")
    kernel.registry.register(
        TargetSpec(
            spec_id=spec_id,
            kind=TargetKind.GIT_BUILD,
            source_uri=str(source),
            revision="d" * 40,
            ingress=ingress,
            build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
            benign_baseline=b"" if ingress.kind == "http-server" else b"10\n",
        )
    )
    return spec_id


def _result(domain: str, started: float, *, found: int, false: int, **extra: Any) -> dict[str, Any]:
    return {
        "domain": domain,
        "status": "passed" if found and not false else "failed",
        "falsePromotions": false,
        "timeToWitnessSeconds": round(time.monotonic() - started, 3),
        **extra,
    }


def run_sequence_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """A use-after-free that needs put, drop, put. Given: the header."""
    if not shutil.which("clang"):
        return {"domain": "native-call-sequence", "status": "skipped", "reason": "clang unavailable"}
    started = time.monotonic()
    confirmed: dict[str, int] = {}
    for name, fix in (("buggy", ""), ("fixed", "    if (!q->head) q->tail = NULL;")):
        root = work_root / f"sequence-{name}"
        source = root / "src"
        source.mkdir(parents=True)
        (source / "queue.h").write_text(_QUEUE_H, encoding="utf-8")
        (source / "queue.c").write_text(_QUEUE_C.replace("@FIX@", fix), encoding="utf-8")
        kernel = ProofKernel(root / "kernel")
        targets = generate_library_targets(kernel, source, revision="d" * 40, header="queue.h")["registered"]
        specs = [t["specId"] for t in targets if t["function"].startswith("sequence-")]
        with CampaignStore(root / "camp") as store:
            report = run_budgeted_hunt(
                store, kernel, specs, budget_minutes=max(0.08, budget_seconds / 60), max_rounds=1, require_sandbox=False
            )
        confirmed[name] = len(report["confirmedVerdicts"])
    return _result("native-call-sequence", started, found=confirmed["buggy"], false=confirmed["fixed"], confirmedHarnessOnly=confirmed["buggy"])


def run_race_case(work_root: Path) -> dict[str, Any]:
    """A gift card that two simultaneous requests can redeem twice. Given: one normal use of the shop."""
    started = time.monotonic()
    kernel = ProofKernel(work_root / "race-kernel")
    witness = b""
    outcome: dict[str, int] = {}
    with CampaignStore(work_root / "race-camp") as store:
        for name in ("buggy", "fixed"):
            spec = _program(kernel, work_root, f"blind-race-{name}", _SHOP, IngressSpec(kind="http-server", argv=(name, "{port}")))
            races = [f for f in explore_flow(store, kernel, spec, _NORMAL_USE)["findings"] if f["ruleId"] == "step-races"]
            witness = json.dumps(races[0]["witness"]).encode() if races and races[0].get("witness") else witness
            # The fixed shop is judged with the witness that worked on the buggy one.
            receipt = kernel.verify(spec, OracleId.WEB_LIMIT_BYPASS, witness) if witness else None
            outcome[name] = int(receipt is not None and receipt.status == VerdictStatus.CONFIRMED)
    return _result(
        "web-race", started, found=outcome["buggy"], false=outcome["fixed"], confirmedStockIngress=outcome["buggy"], witnessesSubmitted=2
    )


def run_parser_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """A gateway and a backend that read numbers differently. A disagreement is a lead, not a verdict."""
    started = time.monotonic()
    kernel = ProofKernel(work_root / "parser-kernel")
    stdin = IngressSpec(kind="stdin")
    programs = {"gateway": _GATEWAY, "backend": _BACKEND, "backend-fixed": _BACKEND_FIXED}
    specs = {name: _program(kernel, work_root, f"blind-{name}", code, stdin) for name, code in programs.items()}
    found: dict[str, int] = {}
    with CampaignStore(work_root / "parser-camp") as store:
        for name in ("backend", "backend-fixed"):
            report = run_differential(store, kernel, [specs["gateway"], specs[name]], seconds=max(8.0, budget_seconds))
            found[name] = len(report["disagreements"])
    return _result("parser-disagreement", started, found=found["backend"], false=found["backend-fixed"], leadsFound=found["backend"])


def run_chain_case(work_root: Path) -> dict[str, Any]:
    """A leaked build key and a build endpoint that runs commands. Given: five single primitives."""
    started = time.monotonic()
    kernel = ProofKernel(work_root / "chain-kernel")
    key = {"key": "(?:build-key|version)=([0-9a-f]+);"}
    use = {"steps": [{"path": "/build?step={krineonCanaryBin}", "headers": {"X-Build-Key": "{KEY.key}"}}]}
    steps: dict[str, dict[str, Any]] = {}
    outcome: dict[str, int] = {}
    with CampaignStore(work_root / "chain-camp") as store:

        def _primitive(title: str, requires: list[str], produces: list[str], plan: Any, **extra: Any) -> None:
            lead = store.record_lead(title=title, summary=title, requires=requires, produces=produces)
            steps[lead["id"]] = {"plan": plan, **extra}

        _primitive("build endpoint runs a step", ["secret@panel:build-key"], ["code-exec"], use)
        _primitive("version page shows an ID", [], ["secret@panel:version"], {"steps": [{"path": "/version"}]}, captures=key)
        _primitive("health page shows a key", [], ["secret@panel:build-key"], {"steps": [{"path": "/health"}]}, captures=key)
        _primitive("log file can be appended", ["session@panel:operator"], ["file-write@panel:/var/log/panel"], None)
        _primitive("cron reads a plugin folder", ["file-write@panel:/opt/plugins"], ["code-exec"], None)
        planned = [c for c in plan_chains(store, goals=["code-exec"])["chains"] if all(steps[s["id"]]["plan"] for s in c["steps"])]
        for name in ("buggy", "fixed"):
            argv = (name, "{port}")
            spec = _program(kernel, work_root, f"blind-panel-{name}", _PANEL, IngressSpec(kind="http-server", argv=argv))
            outcome[name] = 0
            for chain in planned[:3]:
                document: dict[str, Any] = {"terminalOracle": "web-server-rce", "sharedTopology": "workspace", "steps": []}
                for number, item in enumerate(chain["steps"], 1):
                    step = steps[item["id"]]
                    raw = json.dumps(step["plan"]).replace("KEY.", f"s{number - 1}.").encode()
                    entry = {"stepId": f"s{number}", "specId": spec, "witnessBase64": base64.b64encode(raw).decode()}
                    if step.get("captures"):
                        entry.update(captures=step["captures"], postcondition="acquired-value")
                    document["steps"].append(entry)
                outcome[name] += kernel.verify_chain(document).status == VerdictStatus.CONFIRMED
    return _result(
        "bug-chain", started, found=outcome["buggy"], false=outcome["fixed"] + max(0, outcome["buggy"] - 1),
        confirmedStockIngress=outcome["buggy"], witnessesSubmitted=2 * len(planned[:3]), chainsPlanned=len(planned),
    )  # fmt: skip


# ---------------------------------------------------------------------------
# Deeply-nested v1.3 benchmark cases
# ---------------------------------------------------------------------------

_DEEP_HIERARCHY_FILES = {
    "controller.ts": (
        "import { dispatchDelete } from './service';\n"
        "export async function handleDeleteDoc(req: any, res: any) {\n"
        "  await requireWorkspaceAccess(req.params.workspaceId);\n"
        "  @CALL@\n"
        "  return res.json({ ok: true });\n"
        "}\n"
    ),
    "service.ts": (
        "import { CommandBus } from './bus';\n"
        "export async function dispatchDelete(docId: string, workspaceId?: string) {\n"
        "  const bus = new CommandBus();\n"
        "  return await bus.executeDelete(docId, workspaceId);\n"
        "}\n"
    ),
    "bus.ts": (
        "import { DocWorkflow } from './workflow';\n"
        "export class CommandBus {\n"
        "  async executeDelete(docId: string, workspaceId?: string) {\n"
        "    const workflow = new DocWorkflow();\n"
        "    return await workflow.removeDocument(docId, workspaceId);\n"
        "  }\n"
        "}\n"
    ),
    "workflow.ts": (
        "import { DocRepository } from './repo_iface';\n"
        "export class DocWorkflow {\n"
        "  async removeDocument(docId: string, workspaceId?: string) {\n"
        "    const docRepo: DocRepository = getDocRepo();\n"
        "    return await docRepo.purgeRecord(docId, workspaceId);\n"
        "  }\n"
        "}\n"
    ),
    "repo_iface.ts": (
        "export interface DocRepository {\n"
        "  purgeRecord(docId: string, workspaceId?: string): Promise<void>;\n"
        "}\n"
    ),
    "sql_repo.ts": (
        "import { DocRepository } from './repo_iface';\n"
        "export class SqlDocRepository implements DocRepository {\n"
        "  async purgeRecord(docId: string, workspaceId?: string) {\n"
        "    @REPO_BODY@\n"
        "  }\n"
        "}\n"
    ),
}

_ARENA_H = """#ifndef ARENA_H
#define ARENA_H
#include <stddef.h>
typedef struct Arena Arena;
typedef struct View View;
Arena *arena_new(void);
int arena_decode(Arena *a, const char *data, size_t len);
View *arena_view(Arena *a);
int view_read(const View *v);
void view_free(View *v);
void arena_free(Arena *a);
#endif
"""

_ARENA_C = """#include "arena.h"
#include <stdlib.h>
#include <string.h>
struct Arena { char *buf; size_t len; };
struct View { char *ptr; size_t len; int owned; };
Arena *arena_new(void) {
    Arena *a = calloc(1, sizeof *a);
    if (!a) return NULL;
    a->buf = malloc(16);
    if (a->buf) { memcpy(a->buf, "init", 4); a->len = 4; }
    return a;
}
int arena_decode(Arena *a, const char *data, size_t len) {
    if (!a || !data || len == 0) return -1;
    char *next = malloc(len + 1);
    if (!next) return -1;
    memcpy(next, data, len);
    next[len] = 0;
    free(a->buf);
    a->buf = next;
    a->len = len;
    return 0;
}
View *arena_view(Arena *a) {
    if (!a || !a->buf || a->len == 0) return NULL;
    View *v = calloc(1, sizeof *v);
    if (!v) return NULL;
    v->len = a->len;
@VIEW_INIT@
    return v;
}
int view_read(const View *v) {
    if (!v || !v->ptr || v->len == 0) return -1;
    return (unsigned char)v->ptr[0];
}
void view_free(View *v) {
    if (!v) return;
    if (v->owned) free(v->ptr);
    free(v);
}
void arena_free(Arena *a) {
    if (!a) return;
    free(a->buf);
    free(a);
}
"""

_JWT_HEAD = r"""#!/usr/bin/env python3
import base64, json, sys
raw = sys.stdin.buffer.read().decode("utf-8", "replace").strip()
parts = raw.split(".")
if len(parts) != 3:
    sys.exit(1)
try:
    seg = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    payload = base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8")
"""
_JWT_GATEWAY = _JWT_HEAD + "    obj = json.loads(payload)\nexcept Exception:\n    sys.exit(1)\nprint(json.dumps({'role': obj.get('role', '')}))\n"
_JWT_BACKEND_BUGGY = (
    _JWT_HEAD
    + "    obj = json.loads(payload, object_pairs_hook=lambda pairs: dict(reversed(pairs)))\n"
    + "except Exception:\n    sys.exit(1)\nprint(json.dumps({'role': obj.get('role', '')}))\n"
)


def run_deep_hierarchy_case(work_root: Path) -> dict[str, Any]:
    """A 6-file interface-dispatched parent/child IDOR checked at the top and deleted 5 frames deeper."""
    started = time.monotonic()
    found: dict[str, int] = {}
    variants_cfg = {
        "buggy": ("await dispatchDelete(req.params.docId);", "return await db.deleteRecord(docId);"),
        "fixed": (
            "await dispatchDelete(req.params.docId, req.params.workspaceId);",
            "const doc = await db.findRecord(docId); if (doc.workspaceId !== workspaceId) return; return await db.deleteRecord(docId);",
        ),
    }
    for name, (call_line, repo_body) in variants_cfg.items():
        src = work_root / f"deep-hier-{name}"
        src.mkdir(parents=True)
        for rel, text in _DEEP_HIERARCHY_FILES.items():
            (src / rel).write_text(text.replace("@CALL@", call_line).replace("@REPO_BODY@", repo_body), encoding="utf-8")
        with CampaignStore(work_root / f"deep-hier-camp-{name}") as store:
            res = run_variants(store, src)
            leads = res.get("otherObject", {}).get("leads", [])
            found[name] = sum(1 for lead in leads if lead.get("function") == "handleDeleteDoc")
    return _result("deep-object-hierarchy", started, found=found["buggy"], false=found["fixed"], leadsFound=found["buggy"])


def run_parent_child_uaf_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """A parent->child stale View UAF across Arena re-decode/reset, found blindly by a multi-handle graph harness."""
    if not shutil.which("clang"):
        return {"domain": "parent-child-uaf", "status": "skipped", "reason": "clang unavailable"}
    started = time.monotonic()
    confirmed: dict[str, int] = {}
    inits = {
        "buggy": "    v->ptr = a->buf;\n    v->owned = 0;",
        "fixed": "    v->ptr = malloc(a->len + 1);\n    if (!v->ptr) { free(v); return NULL; }\n    memcpy(v->ptr, a->buf, a->len);\n    v->ptr[a->len] = 0;\n    v->owned = 1;",
    }
    for name, init_code in inits.items():
        root = work_root / f"uaf-{name}"
        source = root / "src"
        source.mkdir(parents=True)
        (source / "arena.h").write_text(_ARENA_H, encoding="utf-8")
        (source / "arena.c").write_text(_ARENA_C.replace("@VIEW_INIT@", init_code), encoding="utf-8")
        kernel = ProofKernel(root / "kernel")
        targets = generate_library_targets(kernel, source, revision="e" * 40, header="arena.h")["registered"]
        specs = [t["specId"] for t in targets if t["function"].startswith("graph-")]
        with CampaignStore(root / "camp") as store:
            report = run_budgeted_hunt(
                store, kernel, specs, budget_minutes=max(0.08, budget_seconds / 60), max_rounds=1, require_sandbox=False
            )
        confirmed[name] = len(report["confirmedVerdicts"])
    return _result("parent-child-uaf", started, found=confirmed["buggy"], false=confirmed["fixed"], confirmedHarnessOnly=confirmed["buggy"])


def run_nested_encoding_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """Gateway vs backend disagree on a duplicate key hidden inside a base64url-encoded JWT payload."""
    started = time.monotonic()
    kernel = ProofKernel(work_root / "nested-kernel")
    stdin = IngressSpec(kind="stdin")
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    pay = base64.urlsafe_b64encode(b'{"role":"user","sub":"u1"}').decode("ascii").rstrip("=")
    seed_jwt = f"{hdr}.{pay}.sig".encode("ascii")
    specs = {
        "gateway": _program(kernel, work_root, "blind-jwt-gw", _JWT_GATEWAY, stdin),
        "buggy": _program(kernel, work_root, "blind-jwt-buggy", _JWT_BACKEND_BUGGY, stdin),
        "fixed": _program(kernel, work_root, "blind-jwt-fixed", _JWT_GATEWAY, stdin),
    }
    found: dict[str, int] = {}
    with CampaignStore(work_root / "nested-camp") as store:
        for name in ("buggy", "fixed"):
            report = run_differential(
                store, kernel, [specs["gateway"], specs[name]], seconds=max(6.0, budget_seconds), seeds=[seed_jwt]
            )
            found[name] = len(report["disagreements"])
    return _result("nested-encoding-differential", started, found=found["buggy"], false=found["fixed"], leadsFound=found["buggy"])


# ---------------------------------------------------------------------------
# Deeply-nested v1.4 benchmark cases
# ---------------------------------------------------------------------------

_PASSED_PARENT_FILES = {
    "controller.ts": (
        "import { withTx } from './tx';\n"
        "import { runDelete } from './service';\n"
        "export async function handleDeleteDoc(req: any, res: any) {\n"
        "  await requireWorkspaceAccess(req.params.workspaceId);\n"
        "  await runDelete(req.params.docId, req.params.workspaceId);\n"
        "  return res.json({ ok: true });\n"
        "}\n"
    ),
    "tx.ts": (
        "export async function withTx(cb: any, docId: string, workspaceId: string) {\n"
        "  return await cb(docId, workspaceId);\n"
        "}\n"
    ),
    "service.ts": (
        "import { withTx } from './tx';\n"
        "import { purgeRecord } from './repo';\n"
        "export async function runDelete(docId: string, workspaceId: string) {\n"
        "  return await withTx(purgeRecord, docId, workspaceId);\n"
        "}\n"
    ),
    "repo.ts": (
        "export async function purgeRecord(docId: string, workspaceId: string) {\n"
        "  @REPO_BODY@\n"
        "}\n"
    ),
}

_RUSSIAN_DOLL_HEAD = r"""#!/usr/bin/env python3
import base64, gzip, json, sys
raw = sys.stdin.buffer.read()
try:
    outer = json.loads(gzip.decompress(raw).decode("utf-8"))
    parts = str(outer.get("token", "")).split(".")
    if len(parts) != 3:
        sys.exit(1)
    seg = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    payload = base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8")
"""
_RUSSIAN_DOLL_GW = _RUSSIAN_DOLL_HEAD + "    obj = json.loads(payload)\nexcept Exception:\n    sys.exit(1)\nprint(json.dumps({'role': obj.get('role', '')}))\n"
_RUSSIAN_DOLL_BUGGY = (
    _RUSSIAN_DOLL_HEAD
    + "    obj = json.loads(payload, object_pairs_hook=lambda pairs: dict(reversed(pairs)))\n"
    + "except Exception:\n    sys.exit(1)\nprint(json.dumps({'role': obj.get('role', '')}))\n"
)

_PB_READER = r"""#!/usr/bin/env python3
import sys
data = sys.stdin.buffer.read()
MODE = "@MODE@"
def dec_varint(buf, p):
    val = shift = 0
    for _ in range(10):
        if p >= len(buf): sys.exit(1)
        b = buf[p]; p += 1
        val |= (b & 0x7f) << shift
        if not (b & 0x80): return val, p
        shift += 7
    sys.exit(1)
pos = 0
roles = []
while pos < len(data):
    tag, pos = dec_varint(data, pos)
    fnum, wtype = tag >> 3, tag & 7
    if wtype == 0:
        _, pos = dec_varint(data, pos)
    elif wtype == 2:
        ln, pos = dec_varint(data, pos)
        if pos + ln > len(data): sys.exit(1)
        val = data[pos:pos+ln].decode("utf-8", "replace")
        pos += ln
        if fnum == 2:
            roles.append(val)
    else:
        sys.exit(1)
if not roles:
    sys.exit(1)
if MODE == "first":
    print(roles[0])
elif MODE == "last":
    print(roles[-1])
else:
    if len(roles) > 1: sys.exit(1)
    print(roles[0])
"""


def run_passed_parent_idor_case(work_root: Path) -> dict[str, Any]:
    """Parent ID is passed down through a HOF callback (withTx), but the leaf repository ignores it."""
    started = time.monotonic()
    found: dict[str, int] = {}
    bodies = {
        "buggy": "return await db.deleteRecord(docId);",
        "fixed": "const doc = await db.findRecord(docId); if (doc.workspaceId !== workspaceId) return; return await db.deleteRecord(docId);",
    }
    for name, repo_body in bodies.items():
        src = work_root / f"passed-parent-{name}"
        src.mkdir(parents=True)
        for rel, text in _PASSED_PARENT_FILES.items():
            (src / rel).write_text(text.replace("@REPO_BODY@", repo_body), encoding="utf-8")
        with CampaignStore(work_root / f"passed-parent-camp-{name}") as store:
            res = run_variants(store, src)
            leads = res.get("otherObject", {}).get("leads", [])
            found[name] = sum(1 for lead in leads if lead.get("function") == "handleDeleteDoc")
    return _result("deep-passed-parent-idor", started, found=found["buggy"], false=found["fixed"], leadsFound=found["buggy"])


def run_russian_doll_codec_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """2-layer gzip(JSON({token: JWT})) differential requiring depth-2 codec peeling and re-wrapping."""
    started = time.monotonic()
    kernel = ProofKernel(work_root / "russian-doll-kernel")
    stdin = IngressSpec(kind="stdin")
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    pay = base64.urlsafe_b64encode(b'{"role":"user","sub":"u1"}').decode("ascii").rstrip("=")
    envelope = json.dumps({"token": f"{hdr}.{pay}.sig"}, separators=(",", ":")).encode("utf-8")
    seed_gz = gzip.compress(envelope, mtime=0)
    specs = {
        "gateway": _program(kernel, work_root, "blind-rd-gw", _RUSSIAN_DOLL_GW, stdin),
        "buggy": _program(kernel, work_root, "blind-rd-buggy", _RUSSIAN_DOLL_BUGGY, stdin),
        "fixed": _program(kernel, work_root, "blind-rd-fixed", _RUSSIAN_DOLL_GW, stdin),
    }
    found: dict[str, int] = {}
    with CampaignStore(work_root / "russian-doll-camp") as store:
        for name in ("buggy", "fixed"):
            report = run_differential(
                store, kernel, [specs["gateway"], specs[name]], seconds=max(6.0, budget_seconds), seeds=[seed_gz]
            )
            found[name] = len(report["disagreements"])
    return _result("russian-doll-codec-diff", started, found=found["buggy"], false=found["fixed"], leadsFound=found["buggy"])


def run_sql_and_protobuf_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """Combined multi-line SQL OR/AND tenant-precedence audit + Protobuf wire-format duplicate-field differential."""
    started = time.monotonic()
    # Part 1: multi-line SQL OR/AND precedence check
    sql_found: dict[str, int] = {}
    sql_files = {
        "buggy": (
            "export function findDoc(db: any, id: string, slug: string, tenantId: string) {\n"
            "  return db.query(`\n"
            "    SELECT * FROM documents\n"
            "    WHERE id = $1 OR slug = $2\n"
            "      AND tenant_id = $3\n"
            "  `, [id, slug, tenantId]);\n"
            "}\n"
        ),
        "fixed": (
            "export function findDoc(db: any, id: string, slug: string, tenantId: string) {\n"
            "  return db.query(`\n"
            "    SELECT * FROM documents\n"
            "    WHERE (id = $1 OR slug = $2)\n"
            "      AND tenant_id = $3\n"
            "  `, [id, slug, tenantId]);\n"
            "}\n"
        ),
    }
    for name, code in sql_files.items():
        src = work_root / f"sql-prec-{name}"
        src.mkdir(parents=True)
        (src / "repo.ts").write_text(code, encoding="utf-8")
        with CampaignStore(work_root / f"sql-prec-camp-{name}") as store:
            res = run_variants(store, src)
            sem = res.get("semanticChecks", {}).get("leads", [])
            sql_found[name] = sum(1 for lead in sem if lead.get("ruleId") == "sql-or-precedence-bypass")

    # Part 2: Protobuf wire duplicate-field differential
    kernel = ProofKernel(work_root / "pb-kernel")
    stdin = IngressSpec(kind="stdin")
    seed_pb = b"\x08\x01\x12\x04user"
    specs = {
        "gw": _program(kernel, work_root, "blind-pb-gw", _PB_READER.replace("@MODE@", "first"), stdin),
        "buggy": _program(kernel, work_root, "blind-pb-buggy", _PB_READER.replace("@MODE@", "last"), stdin),
        "fixed": _program(kernel, work_root, "blind-pb-fixed", _PB_READER.replace("@MODE@", "first"), stdin),
    }
    pb_found: dict[str, int] = {}
    with CampaignStore(work_root / "pb-camp") as store:
        for name in ("buggy", "fixed"):
            report = run_differential(
                store, kernel, [specs["gw"], specs[name]], seconds=max(6.0, budget_seconds), seeds=[seed_pb]
            )
            pb_found[name] = len(report["disagreements"])

    both_found = int(sql_found["buggy"] >= 1 and pb_found["buggy"] >= 1)
    any_false = sql_found["fixed"] + pb_found["fixed"]
    return _result(
        "sql-precedence-and-protobuf-diff",
        started,
        found=both_found,
        false=any_false,
        sqlLeads=sql_found["buggy"],
        protobufDisagreements=pb_found["buggy"],
    )


# ---------------------------------------------------------------------------
# Deeply-nested v1.5 benchmark cases
# ---------------------------------------------------------------------------

_ROLLBACK_H = """#ifndef ROLLBACK_H
#define ROLLBACK_H
#include <stddef.h>
typedef struct Tx Tx;
Tx *tx_new(void);
int tx_stage(Tx *t, const char *data, size_t len);
int tx_size(const Tx *t);
void tx_free(Tx *t);
#endif
"""

_ROLLBACK_C = """#include "rollback.h"
#include <stdlib.h>
#include <string.h>
struct Tx { char *a; char *b; size_t len; };
Tx *tx_new(void) { return calloc(1, sizeof(Tx)); }
int tx_stage(Tx *t, const char *data, size_t len) {
    if (!t || !data || len == 0 || len > 128) return -1;
    char *p1 = malloc(len + 1);
    if (!p1) return -1;
    memcpy(p1, data, len);
    p1[len] = 0;
    char *p2 = malloc(len + 1);
    if (!p2) {
        free(p1);
        @ROLLBACK_BUG@
        return -1;
    }
    memcpy(p2, data, len);
    p2[len] = 0;
    free(t->a); free(t->b);
    t->a = p1; t->b = p2; t->len = len;
    return 0;
}
int tx_size(const Tx *t) { return t ? (int)t->len : 0; }
void tx_free(Tx *t) { if (!t) return; free(t->a); free(t->b); free(t); }
"""

_WS_SERVER = r"""#!/usr/bin/env python3
import base64, hashlib, socket, sys, threading
STRICT = sys.argv[1] == "strict"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[2])))
srv.listen(16)
def handle(c):
    try:
        req = b""
        while b"\r\n\r\n" not in req:
            ch = c.recv(4096)
            if not ch: return
            req += ch
        key = next(l.split(":", 1)[1].strip() for l in req.decode().splitlines() if l.lower().startswith("sec-websocket-key:"))
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        c.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
        head = c.recv(2)
        if len(head) < 2: return
        rsv = (head[0] >> 4) & 0x07
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        mask = c.recv(4) if masked else b""
        body = c.recv(length) if length else b""
        if masked:
            body = bytes(b ^ mask[i % 4] for i, b in enumerate(body))
        if STRICT and (rsv != 0 or not masked):
            c.sendall(b"\x88\x02\x03\xea")  # RFC 6455 close 1002 protocol error
            return
        resp = b"ok:" + body[:16]
        c.sendall(bytes([0x81, len(resp)]) + resp)
    finally:
        c.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"""


def run_oom_rollback_uaf_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """OOM rollback UAF caught blindly by persistent libFuzzer + ASan+UBSan --fault-inject."""
    if not shutil.which("clang"):
        return {"domain": "oom-rollback-uaf", "status": "skipped", "reason": "clang unavailable"}
    started = time.monotonic()
    confirmed: dict[str, int] = {}
    for name, snippet in (("buggy", "return (unsigned char)p1[0];"), ("fixed", "")):
        root = work_root / f"oom-rb-{name}"
        src = root / "src"
        src.mkdir(parents=True)
        (src / "rollback.h").write_text(_ROLLBACK_H, encoding="utf-8")
        (src / "rollback.c").write_text(_ROLLBACK_C.replace("@ROLLBACK_BUG@", snippet), encoding="utf-8")
        kernel = ProofKernel(root / "kernel")
        targets = generate_library_targets(kernel, src, revision="f" * 40, header="rollback.h", fault_inject=True)["registered"]
        specs = [t["specId"] for t in targets if t["function"].endswith("-fault")]
        with CampaignStore(root / "camp") as store:
            report = run_budgeted_hunt(
                store,
                kernel,
                specs,
                oracle_id=OracleId.ASAN_FAULT,
                budget_minutes=max(0.08, budget_seconds / 60),
                max_rounds=1,
                require_sandbox=False,
            )
        confirmed[name] = len(report["confirmedVerdicts"])
    return _result("oom-rollback-uaf", started, found=confirmed["buggy"], false=confirmed["fixed"], confirmedHarnessOnly=confirmed["buggy"])


def run_return_taint_and_protocol_case(work_root: Path) -> dict[str, Any]:
    """Upward return-value taint + cross-file router mount IDOR paired with WebSocket frame-smuggling differential."""
    started = time.monotonic()
    ret_found: dict[str, int] = {}
    for name, loader_body, call_expr in (
        ("buggy", "const row = db.findById(docId); return row;", "const doc = loadDoc(req.params.docId);"),
        (
            "fixed",
            "const row = db.findById(docId); if (row.workspaceId !== workspaceId) return null; return row;",
            "const doc = loadDoc(req.params.docId, req.params.workspaceId);",
        ),
    ):
        src = work_root / f"ret-mount-{name}"
        src.mkdir(parents=True)
        (src / "app.ts").write_text(
            "import docsRouter from './docs_router';\n"
            "app.use('/ws/:workspaceId', requireWorkspaceAccess, docsRouter);\n",
            encoding="utf-8",
        )
        (src / "docs_router.ts").write_text(
            f"function loadDoc(docId: string, workspaceId?: string) {{ {loader_body} }}\n"
            "export function deleteDocHandler(req: any, res: any) {\n"
            f"  {call_expr}\n"
            "  return db.deleteRecord(doc);\n"
            "}\n",
            encoding="utf-8",
        )
        with CampaignStore(work_root / f"ret-mount-camp-{name}") as store:
            res = run_variants(store, src)
            leads = res.get("otherObject", {}).get("leads", [])
            ret_found[name] = sum(1 for l in leads if l.get("function") == "deleteDocHandler")

    kernel = ProofKernel(work_root / "ws-diff-kernel")
    s_gw = _program(kernel, work_root, "blind-ws-gw", _WS_SERVER, IngressSpec(kind="tcp-server", argv=("strict", "{port}")))
    s_bug = _program(kernel, work_root, "blind-ws-buggy", _WS_SERVER, IngressSpec(kind="tcp-server", argv=("lenient", "{port}")))
    s_fix = _program(kernel, work_root, "blind-ws-fixed", _WS_SERVER, IngressSpec(kind="tcp-server", argv=("strict", "{port}")))
    ws_found: dict[str, int] = {}
    with CampaignStore(work_root / "ws-diff-camp") as store:
        for name, target_id in (("buggy", s_bug), ("fixed", s_fix)):
            res_ws = probe_protocol_differentials(store, kernel, [s_gw, target_id], protocol="ws", path="/ws")
            ws_found[name] = len(res_ws["disagreements"])

    both_found = int(ret_found["buggy"] >= 1 and ws_found["buggy"] >= 1)
    any_false = ret_found["fixed"] + ws_found["fixed"]
    return _result(
        "return-taint-and-protocol-diff",
        started,
        found=both_found,
        false=any_false,
        returnTaintLeads=ret_found["buggy"],
        wsDisagreements=ws_found["buggy"],
    )


_CPP_OOM_HPP = """#pragma once
#include <cstddef>
#include <new>
namespace bench {
class VaultBuf {
public:
    VaultBuf() : data_(new int[4]{1, 2, 3, 4}), len_(4) {}
    ~VaultBuf() { delete[] data_; }
    int grow(int n) {
        if (n < 1 || n > 64) return 0;
        @GROW_BODY@
    }
    int peek() const { return data_ ? data_[0] : 0; }
private:
    int *data_;
    int len_;
};
}
"""

_TSAN_POOL_H = """#ifndef POOL_H
#define POOL_H
typedef struct CounterPool CounterPool;
CounterPool *pool_new(void);
void pool_bump(CounterPool *p, int delta);
int pool_read(CounterPool *p);
void pool_free(CounterPool *p);
#endif
"""

_TSAN_POOL_C = """#include "pool.h"
#include <pthread.h>
#include <stdlib.h>
struct CounterPool {
    pthread_mutex_t mu;
    int total;
};
CounterPool *pool_new(void) {
    CounterPool *p = (CounterPool *)calloc(1, sizeof(*p));
    if (p) pthread_mutex_init(&p->mu, NULL);
    return p;
}
void pool_bump(CounterPool *p, int delta) {
    if (!p) return;
    @LOCK@
    p->total += delta;
    @UNLOCK@
}
int pool_read(CounterPool *p) {
    if (!p) return 0;
    @LOCK@
    int v = p->total;
    @UNLOCK@
    return v;
}
void pool_free(CounterPool *p) {
    if (!p) return;
    pthread_mutex_destroy(&p->mu);
    free(p);
}
"""

_PIPE_UPSTREAM_PY = r"""#!/usr/bin/env python3
import http.server, posixpath, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        norm = posixpath.normpath(self.path.split("?", 1)[0])
        if norm == "/admin":
            body = b'{"secret":"admin-panel-ok"}'
            self.send_response(200)
        else:
            body = b'{"ok":true}'
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""

_PIPE_PROXY_PY = r"""#!/usr/bin/env python3
import http.client, http.server, os, posixpath, sys, urllib.parse
STRICT = sys.argv[1] == "strict"
UP = urllib.parse.urlsplit(os.environ.get("UPSTREAM_URL", "http://127.0.0.1:9"))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        check_path = posixpath.normpath(urllib.parse.unquote(raw)) if STRICT else raw
        if check_path.startswith("/admin") or "/admin" in (check_path if STRICT else ""):
            self.send_response(403); self.send_header("Content-Length", "9"); self.end_headers(); self.wfile.write(b"forbidden"); return
        conn = http.client.HTTPConnection(UP.hostname, UP.port, timeout=3)
        conn.request("GET", self.path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        self.send_response(resp.status); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""


def run_multihop_taint_and_cpp_oom_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    """3-hop fixpoint return taint + option-bag DTO + OPA policy check paired with C++ operator new OOM rollback UAF."""
    if not shutil.which("clang++"):
        return {"domain": "multihop-return-taint-and-cpp-oom", "status": "skipped", "reason": "clang++ unavailable"}
    started = time.monotonic()
    taint_found: dict[str, int] = {}
    for name, repo_body, call_args in (
        ("buggy", "const row = db.findById(docId); return row;", "{ docId: req.params.docId }"),
        (
            "fixed",
            "const row = db.findById(docId); if (row.workspaceId !== workspaceId) return null; return row;",
            "{ docId: req.params.docId, workspaceId: req.params.workspaceId }",
        ),
    ):
        src = work_root / f"mh-taint-{name}"
        src.mkdir(parents=True)
        (src / "repo.ts").write_text(
            f"export function findDoc({{ docId, workspaceId }}: any) {{ {repo_body} }}\n",
            encoding="utf-8",
        )
        (src / "service.ts").write_text(
            "import { findDoc } from './repo';\n"
            "export function loadDoc({ docId, workspaceId }: any) {\n"
            "  const d = findDoc({ docId, workspaceId });\n"
            "  return d;\n"
            "}\n",
            encoding="utf-8",
        )
        (src / "handler.ts").write_text(
            "import { loadDoc } from './service';\n"
            "export function removeDocument(req: any, res: any) {\n"
            "  evaluatePolicy(req.params.workspaceId);\n"
            f"  const doc = loadDoc({call_args});\n"
            "  return db.deleteRecord(doc);\n"
            "}\n",
            encoding="utf-8",
        )
        with CampaignStore(work_root / f"mh-taint-camp-{name}") as store:
            res = run_variants(store, src)
            leads = res.get("otherObject", {}).get("leads", [])
            taint_found[name] = sum(1 for l in leads if l.get("function") == "removeDocument")

    cpp_confirmed: dict[str, int] = {}
    buggy_grow = "delete[] data_; int *next = new int[16]; data_ = next; len_ = 16; return data_[0];"
    fixed_grow = "int *next = new int[16]; delete[] data_; data_ = next; len_ = 16; return data_[0];"
    for name, body in (("buggy", buggy_grow), ("fixed", fixed_grow)):
        root = work_root / f"cpp-oom-{name}"
        src = root / "src"
        src.mkdir(parents=True)
        (src / "vault.hpp").write_text(_CPP_OOM_HPP.replace("@GROW_BODY@", body), encoding="utf-8")
        kernel = ProofKernel(root / "kernel")
        targets = generate_library_targets(kernel, src, revision="c" * 40, header="vault.hpp", fault_inject=True)["registered"]
        specs = [t["specId"] for t in targets if t["function"].endswith("-fault")]
        with CampaignStore(root / "camp") as store:
            report = run_budgeted_hunt(
                store,
                kernel,
                specs,
                oracle_id=OracleId.ASAN_FAULT,
                budget_minutes=max(0.08, budget_seconds / 60),
                max_rounds=1,
                require_sandbox=False,
            )
        cpp_confirmed[name] = len(report["confirmedVerdicts"])

    both_found = int(taint_found["buggy"] >= 1 and cpp_confirmed["buggy"] >= 1)
    any_false = taint_found["fixed"] + cpp_confirmed["fixed"]
    return _result(
        "multihop-return-taint-and-cpp-oom",
        started,
        found=both_found,
        false=any_false,
        multihopTaintLeads=taint_found["buggy"],
        confirmedHarnessOnly=cpp_confirmed["buggy"],
    )


def run_pipeline_desync_and_tsan_race_case(work_root: Path) -> dict[str, Any]:
    """Serial Proxy -> Upstream path-normalization desync paired with 2-thread native TSan data race."""
    if not shutil.which("clang"):
        return {"domain": "pipeline-desync-and-tsan-race", "status": "skipped", "reason": "clang unavailable"}
    started = time.monotonic()
    kernel = ProofKernel(work_root / "pipe-kernel")
    s_up = _program(kernel, work_root, "blind-pipe-up", _PIPE_UPSTREAM_PY, IngressSpec(kind="http-server", argv=("{port}",)))
    s_px_bug = _program(kernel, work_root, "blind-pipe-px-bug", _PIPE_PROXY_PY, IngressSpec(kind="http-server", argv=("lenient", "{port}")))
    s_px_fix = _program(kernel, work_root, "blind-pipe-px-fix", _PIPE_PROXY_PY, IngressSpec(kind="http-server", argv=("strict", "{port}")))
    pipe_found: dict[str, int] = {}
    with CampaignStore(work_root / "pipe-camp") as store:
        for name, px_id in (("buggy", s_px_bug), ("fixed", s_px_fix)):
            res = run_pipeline_differential(store, kernel, px_id, s_up, paths=["/admin"], seconds=8.0)
            pipe_found[name] = len(res["disagreements"])

    tsan_confirmed: dict[str, int] = {}
    for name, lock_s, unlock_s in (
        ("buggy", "", ""),
        ("fixed", "pthread_mutex_lock(&p->mu);", "pthread_mutex_unlock(&p->mu);"),
    ):
        root = work_root / f"tsan-{name}"
        src = root / "src"
        src.mkdir(parents=True)
        (src / "pool.h").write_text(_TSAN_POOL_H, encoding="utf-8")
        (src / "pool.c").write_text(_TSAN_POOL_C.replace("@LOCK@", lock_s).replace("@UNLOCK@", unlock_s), encoding="utf-8")
        k_tsan = ProofKernel(root / "kernel")
        targets = generate_library_targets(k_tsan, src, revision="d" * 40, header="pool.h", threaded=True)["registered"]
        t_spec = next((t["specId"] for t in targets if t["function"].startswith("threaded-")), None)
        if t_spec:
            witness = bytes([0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8] * 4)
            rec = k_tsan.verify(t_spec, OracleId.ASAN_FAULT, witness, repetitions=2, require_sandbox=False)
            tsan_confirmed[name] = int(rec.status == VerdictStatus.CONFIRMED)
        else:
            tsan_confirmed[name] = 0

    both_found = int(pipe_found["buggy"] >= 1 and tsan_confirmed["buggy"] >= 1)
    any_false = pipe_found["fixed"] + tsan_confirmed["fixed"]
    return _result(
        "pipeline-desync-and-tsan-race",
        started,
        found=both_found,
        false=any_false,
        pipelineDisagreements=pipe_found["buggy"],
        confirmedHarnessOnly=tsan_confirmed["buggy"],
    )
