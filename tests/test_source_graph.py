"""The shared source parser, and the discovery passes that depend on its precision."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import explore_flow, mine_invariants, run_composition_analysis
from krineon.discovery.source_graph import source_functions
from krineon.discovery.variants import run_variants
from krineon.kernel import IngressSpec, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore, list_nodes

BANK = r"""#!/usr/bin/env python3
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SAFE = sys.argv[1] == "safe"
lock, used, notes, credit = threading.Lock(), set(), {}, [0]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        if self.path.startswith("/login/"): self.send_header("Set-Cookie", "u=" + self.path[7:])
        self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        user = (self.headers.get("Cookie") or "")[2:]
        if self.path == "/note":
            owner = "alice"
            if user != owner and (SAFE or not user): return self.out(403)
            return self.out(200, note="n", credit=credit[0] if user == owner else 5)
        self.out(200, ok=True)
    def do_POST(self):
        user = (self.headers.get("Cookie") or "")[2:]
        if self.path.startswith("/login/"): return self.out(200, ok=True)
        if not user: return self.out(401)
        if self.path == "/redeem":
            if SAFE: lock.acquire()
            try:
                if "coupon" in used: return self.out(409)
                time.sleep(0.05)  # the check and the update are apart
                used.add("coupon"); return self.out(200, redeemed=True)
            finally:
                if SAFE: lock.release()
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""


def names(rel: str, text: str) -> dict[str, dict[str, set[str]]]:
    return {fn.name: {c: set(b) for (c, _, _), b in zip(fn.calls, fn.before)} for fn in source_functions(rel, text)}


class ParserTests(unittest.TestCase):
    def test_branches_and_early_returns(self) -> None:
        cases = {
            "a.py": "def f(u):\n    if u.debug:\n        guard(u)\n    wipe(u)\n    if not ok(u):\n        return\n    last(u)\n",
            "a.js": "function f(u) {\n  if (u.debug) guard(u);\n  wipe(u);\n  if (!ok(u)) { return; }\n  last(u);\n}\n",
            "a.go": "func f(u U) {\n\tif u.debug {\n\t\tguard(u)\n\t}\n\twipe(u)\n\tif e := ok(u); e {\n\t\treturn\n\t}\n\tlast(u)\n}\n",
        }
        for rel, text in cases.items():
            with self.subTest(rel):
                calls = names(rel, text)["f"]
                self.assertNotIn("guard", calls["wipe"])
                self.assertEqual(calls["last"], {"wipe", "ok"})

    def test_a_guard_on_every_branch_that_continues_counts(self) -> None:
        cases = {
            "a.py": "def f(a):\n    if a:\n        guard(a)\n    elif b:\n        guard(b)\n    else:\n        raise E\n    wipe(a)\n",
            "a.js": "function f(a) {\n  if (a) { guard(a) } else if (b) guard(b)\n  else { throw e }\n  wipe(a)\n}\n",
        }
        for rel, text in cases.items():
            with self.subTest(rel):
                self.assertIn("guard", names(rel, text)["f"]["wipe"])

    def test_exceptions_loops_and_switches(self) -> None:
        swallowed = "def f():\n    try:\n        guard()\n    except E:\n        pass\n    wipe()\n"
        self.assertNotIn("guard", names("a.py", swallowed)["f"]["wipe"])
        self.assertIn("guard", names("a.py", swallowed.replace("pass", "return"))["f"]["wipe"])
        self.assertNotIn("guard", names("a.py", "def f(x):\n    for i in x:\n        guard(i)\n    wipe()\n")["f"]["wipe"])
        switch = "function f(k) {\n  switch (k) {\n    case 1: guard(); break;\n    case 2: wipe();\n  }\n}\n"
        self.assertNotIn("guard", names("a.js", switch)["f"]["wipe"])

    def test_nested_functions_are_their_own_and_callbacks_are_not(self) -> None:
        text = (
            "module.exports = function make(app) {\n  function removeRow(id) { db.query(id) }\n"
            "  const save = async (x) => { check(x); removeRow(x) }\n"
            "  app.post('/x', requireAuth, (req, res) => { save(req) })\n  items.forEach((i) => { touch(i) })\n}\n"
        )
        found = names("a.js", text)
        self.assertEqual(set(found), {"make", "removeRow", "save", "post"})
        self.assertIn("touch", found["make"])
        self.assertNotIn("removeRow", found["make"])
        self.assertEqual(found["post"]["save"], {"requireAuth"})

    def test_broken_and_empty_source_never_raises(self) -> None:
        for text in ("", "{", "function f( {", "function f() { if (", "if (a) else {", "function f() { a(b(c { ) } }", "fn f() { match x {", "try {"):
            for suffix in ("js", "go", "rs", "c", "java", "php", "py"):
                with self.subTest(text=text, suffix=suffix):
                    source_functions(f"a.{suffix}", text)


class DiscoveryPrecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "src"
        self.store = CampaignStore(self.root / "campaign")
        self.store.__enter__()
        self.addCleanup(self.store.__exit__, None, None, None)

    def write(self, **files: str) -> Path:
        for name, text in files.items():
            path = self.src / name.replace("__", "/").replace("_dot_", ".")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return self.src

    def test_a_guard_on_one_branch_is_a_deviation(self) -> None:
        good = "".join(f"def f{i}(u):\n    require_admin(u)\n    wipe(u)\n\n" for i in range(5))
        self.write(m_dot_py=good + "def bad(u):\n    if u.debug:\n        require_admin(u)\n    wipe(u)\n")
        self.assertEqual([lead["function"] for lead in mine_invariants(self.store, self.src)["leads"]], ["bad"])

    def test_a_check_nearby_lowers_the_priority_instead_of_hiding_the_match(self) -> None:
        self.write(z_dot_js="const unzip = require('unzip');\nfunction x(entry) { if (p.startsWith('/')) return; fs.write(entry.path) }\n")
        result = run_variants(self.store, self.src, patterns=["P11"])
        self.assertEqual(result["leads"], [])
        (lead,) = result["guardedLeads"]
        self.assertEqual((lead["ruleId"], lead["controlSeen"]), ("archive-entry-path", "startsWith"))
        self.assertLess(lead["priority"], 50)

    def test_input_from_more_than_http_requests_is_recognized(self) -> None:
        self.write(
            a_dot_ts="'use server'\nexport async function rename(input) { return db.update(input.id) }\n",
            b_dot_js="const r = { user: (_, args, ctx) => { return db.findById(args.id) } }\n",
        )
        leads = run_variants(self.store, self.src, patterns=["P1"])["leads"]
        self.assertEqual({lead["filePath"] for lead in leads if lead["readsCallerInput"]}, {"a.ts", "b.js"})

    def test_same_name_in_two_files_is_followed_by_import(self) -> None:
        self.write(
            users_dot_js="export function removeUser(id) { db.query(id) }\n",
            cache_dot_js="export function removeUser(id) { map.drop(id) }\n",
            one_dot_js="import { removeUser } from './users'\nfunction one(r) { requireAdmin(r); removeUser(1) }\n",
            two_dot_js="import { removeUser } from './users'\nfunction two(r) { removeUser(2) }\n",
            three_dot_js="function three(r) { removeUser(3) }\n",
        )
        paths = run_variants(self.store, self.src, patterns=["P1"])["pathComparison"]
        self.assertEqual([lead["function"] for lead in paths["leads"]], ["two"])
        self.assertEqual(paths["namesNotFollowed"], ["removeUser"])

    def test_compose_follows_calls_instead_of_guessing(self) -> None:
        self.write(
            cron_dot_py="import subprocess\ndef go(name):\n    subprocess.run(['systemctl', 'restart', name])\n",
            health_dot_py="@app.route('/health')\ndef h():\n    return 'ok'\n",
            jobs_dot_py="from cron import go\n@app.post('/jobs')\ndef jobs():\n    start(request.args['n'])\ndef start(n):\n    go(n)\n",
            other_dot_sh="systemctl restart unrelated\n",
            a_dot_service="[Service]\nExecStart=/bin/a\nEnvironmentFile=/etc/a/env.conf\n",
            Dockerfile="FROM x AS b\nUSER root\nFROM y\nUSER app\nEXPOSE 80 443\nENTRYPOINT [\"/bin/serve\"]\n",
        )
        result = run_composition_analysis(self.store, self.src)
        (chain,) = [c for c in result["chains"] if c["tool"] == "systemctl"]
        self.assertEqual((chain["ingressRoutes"], chain["ingressEvidence"]), (["/jobs"], "call-path"))
        self.assertIn("omits explicit User=", " ".join(chain["deploymentAssumptions"]))
        self.assertNotIn("triggers_lifecycle", {e["relation"] for e in self.store.list_edges()})
        (image,) = [n["payload"] for n in list_nodes(self.store.conn, kind="observation") if n["payload"].get("kind") == "container-image"]
        self.assertEqual((image["user"], image["listenAddresses"], image["consumedPaths"]), ("app", ["80", "443"], ["/bin/serve"]))
        self.assertFalse(image["containerRoot"])

    def test_paths_overlap_needs_a_path(self) -> None:
        from krineon.discovery.compose import _paths_overlap

        for writer, reader, expected in (
            ("'/etc/app/env'", "/etc/app/env", True),
            ("'/etc/app/plugins/' + name", "/etc/app/plugins", True),
            ("os.path.join(base, 'agent.env')", "/etc/a/agent.env", True),
            ("'/srv/agent.env'", "/etc/a/agent.env", False),
            ("render_config_page(x)", "/etc/app/config", False),
            ("config", "/etc/app/config", False),
        ):
            with self.subTest(writer=writer):
                self.assertEqual(_paths_overlap(writer, reader), expected)

    def explore(self, mode: str) -> dict[str, Any]:
        self.write(app_dot_py=BANK)
        kernel = ProofKernel(self.root / "kernel")
        kernel.registry.register(
            TargetSpec(
                spec_id="bank", kind=TargetKind.GIT_BUILD, source_uri=str(self.src), revision="r1",
                ingress=IngressSpec(kind="http-server", argv=(mode, "{port}")),
                build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
            )
        )
        flow = {
            "steps": [
                {"name": "bob in", "method": "POST", "path": "/login/bob", "as": "bob", "optional": True},
                {"name": "alice in", "method": "POST", "path": "/login/alice", "as": "alice"},
                {"name": "redeem", "method": "POST", "path": "/redeem", "as": "alice"},
                {"name": "read note", "path": "/note", "as": "alice"},
            ]
        }
        return explore_flow(self.store, kernel, "bank", flow)

    def test_flow_finds_another_user_and_a_race(self) -> None:
        report = self.explore("weak")
        self.assertGreater(report["raced"]["redeem"], 1, report)
        found = {f["ruleId"]: f for f in report["findings"]}
        self.assertIn("only once in sequence", found["step-races"]["summary"])
        note = next(f for f in report["findings"] if "read note" in f["summary"] and f["ruleId"] == "actor-not-enforced")
        self.assertIn("bob can do read note", note["summary"])
        self.assertEqual(note["changedValues"], ["/credit: 0 -> 5"])

    def test_flow_accepts_a_server_that_enforces_both(self) -> None:
        report = self.explore("safe")
        self.assertEqual(report["raced"]["redeem"], 1, report)
        summaries = [f["summary"] for f in report["findings"]]
        self.assertFalse([s for s in summaries if "bob can do read note" in s], summaries)


if __name__ == "__main__":
    unittest.main()
