"""Benchmark cases beyond one bad input: call order, races, parser disagreement and chains.

Each case has a buggy and a fixed twin. Discovery gets what a researcher starts with and nothing
about the bug: a library header, one normal use of a web flow, or two parsers of one format. The
chain case is given its single primitives, with decoys, and measures only their composition.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import json
import shutil
import time
from pathlib import Path
from typing import Any

from krineon.discovery.budgeted_hunt import run_budgeted_hunt
from krineon.discovery.chains import plan_chains
from krineon.discovery.harness_gen import generate_library_targets
from krineon.discovery.flows import explore_flow
from krineon.discovery.semantic import run_differential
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
