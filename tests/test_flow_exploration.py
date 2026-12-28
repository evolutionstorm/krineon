"""Shared limits, overlapping steps, several users and warm servers in ``explore-flow``."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.discovery import explore_flow
from krineon.kernel import IngressSpec, KernelError, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.store import CampaignStore

APP = r"""#!/usr/bin/env python3
import contextlib, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SAFE = sys.argv[1] == "safe"
guard = threading.Lock()
money, hits, orders, last, purse, docs = {}, {}, {}, {}, {}, []
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw)))
        if "user" in body: self.send_header("Set-Cookie", "u=" + body["user"])
        self.end_headers(); self.wfile.write(raw)
    def run(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        user = (self.headers.get("Cookie") or "")[2:]
        kind, _, key = self.path[1:].partition("/")
        with guard if SAFE else contextlib.nullcontext():
            if kind == "in":
                return self.out(200, user=key)
            if kind == "spend":  # 100 at the start, 30 each time
                if user != key: return self.out(401)
                if money.get(key, 100) < 30: return self.out(409)
                time.sleep(0.05); money[key] = money.get(key, 100) - 30; return self.out(200, ok=True)
            if kind == "balance": return self.out(200, balance=money.get(key, 100))
            if kind == "hit":
                seen = hits.get(key, 0); time.sleep(0.05); hits[key] = seen + 1; return self.out(200, ok=True)
            if kind == "hits": return self.out(200, hits=hits.get(key, 0))
            if kind == "ship":
                if orders.get(key) == "cancelled": return self.out(409)
                time.sleep(0.05); orders[key + "/sent"] = True; return self.out(200, ok=True)
            if kind == "cancel":
                if orders.get(key + "/sent"): return self.out(409)
                time.sleep(0.05); orders[key] = "cancelled"; return self.out(200, ok=True)
            if kind == "order": return self.out(200, state=orders.get(key, "open"), sent=bool(orders.get(key + "/sent")))
            if kind == "new":
                docs.append(user); return self.out(200, doc=len(docs))
            if kind == "doc":
                owner = docs[int(key) - 1] if key.isdigit() and 0 < int(key) <= len(docs) else None
                if not owner: return self.out(404)
                return self.out(200, text="note of " + owner) if user == owner or not SAFE else self.out(403)
            if kind == "page": return self.out(200, page=key, text="for everybody")
            if kind == "whoami":  # the name waits in a place that all requests share
                here = {} if SAFE else last
                here["now"] = user; time.sleep(0.02)
                return self.out(200, name=here["now"])
            if kind == "move":
                time.sleep(0.03); purse[key] = (70, 0); time.sleep(0.15); purse[key] = (70, 30); return self.out(200, ok=True)
            if kind == "purse": return self.out(200, a=purse.get(key, (100, 0))[0], b=purse.get(key, (100, 0))[1])
            if kind == "me":
                if user: last["name"] = user
                return self.out(200, name=user if SAFE else last.get("name", ""))
        self.out(200, ok=True)
    do_GET = do_POST = run
class S(ThreadingHTTPServer): request_queue_size = 64
S(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""


def post(name: str, path: str, **more: Any) -> dict[str, Any]:
    return {"name": name, "method": "POST", "path": path, **more}


BALANCE = {"name": "balance", "path": "/balance/{phase}", "capture": {"left": r'"balance": (-?\d+)'}}


class FlowExplorationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.kernel = ProofKernel(self.root / "kernel")
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text(APP, encoding="utf-8")
        for mode in ("weak", "safe"):
            self.kernel.registry.register(
                TargetSpec(
                    spec_id=mode, kind=TargetKind.GIT_BUILD, source_uri=str(self.root / "src"), revision="r1",
                    ingress=IngressSpec(kind="http-server", argv=(mode, "{port}")),
                    build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
                )
            )  # fmt: skip

    def explore(self, mode: str, *steps: dict[str, Any], **extra: Any) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
        with CampaignStore(self.root / f"campaign-{mode}") as store:
            report = explore_flow(store, self.kernel, mode, {"steps": list(steps), **extra})
        return report, {f["ruleId"]: f for f in report["findings"]}

    def test_a_limit_that_allows_several_uses_is_raced_and_proved(self) -> None:
        # Another user is part of the flow: the witness keeps both logins apart.
        flow = (post("in", "/in/{phase}"), post("bob in", "/in/bob", **{"as": "bob"}), post("spend", "/spend/{phase}"), BALANCE)
        report, found = self.explore("weak", *flow)
        self.assertEqual(report["limits"], {"spend": 3}, report)
        self.assertIn("only 3 times in sequence", found["step-races"]["summary"])
        witness = json.dumps(found["step-races"]["witness"]).encode()
        self.assertEqual(self.kernel.verify("weak", OracleId.WEB_LIMIT_BYPASS, witness).status.value, "confirmed")
        self.assertEqual(self.kernel.verify("safe", OracleId.WEB_LIMIT_BYPASS, witness).status.value, "refuted")
        report, found = self.explore("safe", *flow)
        self.assertEqual((report["limits"], report["raced"]), ({"spend": 3}, {"spend": 3}))
        self.assertNotIn("step-races", found)

    def test_updates_that_get_lost(self) -> None:
        flow = (post("hit", "/hit/{phase}"), {"name": "hits", "path": "/hits/{phase}"})
        report, found = self.explore("weak", *flow)
        self.assertIn("8 times hit", found["steps-interfere"]["summary"], report)
        self.assertIn("/hits: 8 ->", found["steps-interfere"]["differences"][0])
        self.assertNotIn("steps-interfere", self.explore("safe", *flow)[1])

    def test_two_different_steps_that_exclude_each_other(self) -> None:
        flow = (post("ship", "/ship/{phase}"), {"name": "order", "path": "/order/{phase}"})
        rivals = [post("cancel", "/cancel/{phase}")]
        report, found = self.explore("weak", *flow, rivals=rivals)
        self.assertIn("ship and cancel at the same moment", found["steps-interfere"]["summary"], report)
        self.assertNotIn("steps-interfere", self.explore("safe", *flow, rivals=rivals)[1])

    def test_the_next_visitor_of_a_running_server(self) -> None:
        flow = (post("in", "/in/{phase}"), {"name": "me", "path": "/me"})
        report, found = self.explore("weak", *flow)
        self.assertIn("a visitor without a login receives data of the visitor before them from me", found["visitor-data-leak"]["summary"], report)
        report, found = self.explore("safe", *flow)
        self.assertNotIn("visitor-data-leak", found)
        self.assertEqual(report["leakCheck"], "a stranger, a second visitor, 4 visitors at once")
        report, _ = self.explore("safe", post("in", "/in/alice"), flow[1])
        self.assertIn("not possible", report["leakCheck"])

    def test_an_object_of_the_visitor_before(self) -> None:
        new = post("new", "/new", capture={"doc": r'"doc": (\d+)'})
        flow = (post("in", "/in/{phase}"), new, {"name": "read", "path": "/doc/{doc}"})
        report, found = self.explore("weak", *flow)
        summaries = [f["summary"] for f in report["findings"] if f["ruleId"] == "foreign-object-read"]
        self.assertEqual(len(summaries), 2, report)
        self.assertIn("a visitor without a login can read read with the ID that another visitor was given", summaries)
        self.assertNotIn("foreign-object-read", self.explore("safe", *flow)[1])
        # A page that answers the same for every ID belongs to nobody.
        self.assertNotIn("foreign-object-read", self.explore("weak", *flow[:2], {"name": "page", "path": "/page/{doc}"})[1])

    def test_visitors_at_the_same_moment(self) -> None:
        flow = (post("in", "/in/{phase}"), {"name": "whoami", "path": "/whoami"})
        report, found = self.explore("weak", *flow)
        self.assertIn("a visitor at the same moment receives data of another visitor from whoami", found["visitor-data-leak"]["summary"], report)
        self.assertNotIn("visitor-data-leak", self.explore("safe", *flow)[1])

    def test_a_read_in_the_middle_of_a_write(self) -> None:
        flow = (post("move", "/move/{phase}"), {"name": "purse", "path": "/purse/{phase}"})
        report, found = self.explore("weak", *flow)
        self.assertIn("purse during move shows a state that is neither", found["dirty-read"]["summary"], report)
        self.assertNotIn("dirty-read", self.explore("safe", *flow)[1])

    def test_malformed_flows_are_refused(self) -> None:
        step = {"path": "/"}
        for steps, extra in (([step], {}), ([step, step], {"rivals": [step] * 7}), ([step, {"parallel": [step, step]}], {})):
            with self.subTest(steps=steps, extra=extra), self.assertRaises(KernelError):
                self.explore("safe", *steps, **extra)


if __name__ == "__main__":
    unittest.main()
