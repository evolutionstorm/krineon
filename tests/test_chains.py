"""Bug chains: every link must be necessary, and nothing else may make a chain pass."""

from __future__ import annotations

import base64
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from typing import Any
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.kernel import (
    IngressSpec,
    KernelError,
    PrincipalCredentials,
    ProofKernel,
    TargetKind,
    TargetSpec,
)
from krineon.kernel import captures
from krineon.kernel.captures import capture_value, expand_bytes, parse_captures, resolve_tokens
from krineon.kernel.drivers.http_lab import build_request, substitute

APP = r'''#!/usr/bin/env python3
"""One small program per mode. Bugs are marked with BUG."""
import http.server, os, pathlib, secrets, subprocess, sys, time, urllib.parse, urllib.request

mode = sys.argv[1]
if mode == "store":  # BUG: saves any upload where the loader looks for plugins
    data = sys.stdin.read()
    if data.startswith("PUT "):
        name, _, body = data[4:].partition("\n")
        pathlib.Path(os.path.basename(name)).write_text(body)
elif mode == "load":  # BUG: runs every stored plugin
    if sys.stdin.read().strip() == "load":
        for plugin in sorted(pathlib.Path(".").glob("*.plugin")):
            subprocess.run(["/bin/sh", str(plugin)])
elif mode == "read":  # BUG: prints any file
    name = sys.stdin.read().strip()
    print(open(name).read() if os.path.exists(name) else "no such file")
elif mode == "unlock":  # accepts whoever knows the secret
    secret, _, note = sys.stdin.read().strip().partition("|")
    if secret == open(sys.argv[2] + "/sentinel.txt").read().strip() or os.environ.get("OPEN"):
        open(sys.argv[2] + "/note.txt", "w").write(note)
elif mode == "write":  # BUG: writes into the protected directory
    name, _, note = sys.stdin.read().partition("|")
    if note:
        open(name, "w").write(note)
elif mode == "slow":
    if sys.stdin.read().startswith("wait"):
        time.sleep(30)
elif mode == "crash":
    if sys.stdin.read().startswith("die"):
        os.abort()
else:
    token = "fixed-admin-token" if mode == "fixed" else secrets.token_hex(12)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            query = dict(urllib.parse.parse_qsl(url.query))
            status, body = 200, "hello"
            if url.path == "/debug":
                body = '{"admin": {"token": "%s"}}' % token  # BUG: leaks the token
            elif url.path == "/admin":
                if mode == "open" or self.headers.get("X-Token") == token:
                    subprocess.run(query["run"], shell=True)
                else:
                    status, body = 403, "denied"
            elif url.path == "/internal":
                subprocess.run(query["run"], shell=True)  # BUG: trusts the internal network
            elif url.path == "/late":  # BUG: runs the command after it has answered
                subprocess.Popen("sleep 0.8; " + query["run"], shell=True)
            elif url.path == "/fetch":
                with urllib.request.urlopen(query["url"]) as reply:  # BUG: fetches any URL
                    body = reply.read().decode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):
            pass

    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler).serve_forever()
'''
LEAK_LINE = """body = '{"admin": {"token": "%s"}}' % token  # BUG: leaks the token"""
INTERNAL_LINE = "subprocess.run(query[\"run\"], shell=True)  # BUG: trusts the internal network"
RUN = "/admin?run={krineonCanaryBin}"


LATE = "/late?run={krineonCanaryBin}"


def one_line_patch(old: str, new: str) -> str:
    lines = APP.splitlines()
    at = next(i for i, line in enumerate(lines) if line.strip() == old)
    pad = lines[at][: len(lines[at]) - len(old)]
    body = [f" {lines[at - 1]}", f"-{lines[at]}", f"+{pad}{new}", f" {lines[at + 1]}"]
    return "\n".join(["--- a/app.py", "+++ b/app.py", f"@@ -{at},3 +{at},3 @@", *body]) + "\n"


def b64(value: Any) -> str:
    raw = value if isinstance(value, bytes) else (value if isinstance(value, str) else json.dumps(value)).encode()
    return base64.b64encode(raw).decode()


def step(step_id: str, spec: str, witness: Any, control: Any = None, **extra: Any) -> dict[str, Any]:
    item = {"stepId": step_id, "specId": spec, "witnessBase64": b64(witness), **extra}
    if control is not None:
        item["controlBase64"] = b64(control)
    if "patch" in item:
        item["patchDiffBase64"] = b64(item.pop("patch"))
    return item


def get(*paths: str, **headers: str) -> dict[str, Any]:
    return {"steps": [{"method": "GET", "path": p, "headers": {k.replace("_", "-"): v for k, v in headers.items()}} for p in paths]}


TOKEN = {"token": {"from": "json", "pointer": "/admin/token"}}


class ChainCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "src"
        self.src.mkdir()
        (self.src / "app.py").write_text(APP, encoding="utf-8")
        self.kernel = ProofKernel(self.root / "camp" / "store" / "verifier", timeout_seconds=5)

    def register(self, mode: str, *argv: str, kind: str = "stdin", spec_id: str = "", **overrides: Any) -> None:
        self.kernel.registry.register(
            TargetSpec(
                spec_id=spec_id or mode,
                kind=TargetKind.GIT_BUILD,
                source_uri=str(self.src),
                revision="r1",
                ingress=IngressSpec(kind=kind, argv=(mode, *argv), **overrides),
                build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
                test_command=("python3", "-B", "-m", "py_compile", "{src}/app.py"),
                benign_baseline=b"" if kind == "http-server" else b"hello",
            )
        )

    def server(self, mode: str, spec_id: str = "") -> None:
        self.register(mode, "{port}", kind="http-server", spec_id=spec_id)

    def verify(self, oracle: str, steps: list[dict[str, Any]], topology: str = "workspace", **extra: Any) -> dict[str, Any]:
        chain = {"terminalOracle": oracle, "sharedTopology": topology, "steps": steps, **extra}
        return self.kernel.verify_chain(chain).to_dict()

    def assertVerdict(self, receipt: dict[str, Any], status: str, reason: str = "") -> dict[str, Any]:
        self.assertEqual(receipt["status"], status, receipt["reason"])
        self.assertIn(reason, receipt["reason"])
        return receipt["differentialMatrix"]["chain"]

    def token_theft(self, mode: str = "web", **first: Any) -> list[dict[str, Any]]:
        return [
            step("leak", mode, get("/debug"), captures=TOKEN, **first),
            step("admin", mode, get(RUN, X_Token="{leak.token}")),
        ]


class ChainVerificationTests(ChainCase):
    def test_a_leaked_token_and_an_admin_command_form_a_chain(self) -> None:
        self.server("web")
        receipt = self.verify("web-server-rce", self.token_theft(postcondition="acquired-value"))
        chain = self.assertVerdict(receipt, "confirmed", "2 necessary links, 0 shown")
        self.assertEqual([s["evidence"] for s in chain["steps"]], ["capability", "final-effect"])
        self.assertEqual(chain["steps"][0]["ablation"]["missingCaptures"], ["token"])
        self.assertFalse(chain["steps"][0]["ablation"]["terminalViolated"])
        self.assertEqual(chain["warnings"], [])
        self.assertEqual(len(receipt["differentialMatrix"]["witnessRuns"]), 2)

    def test_a_link_that_is_not_needed_refutes_the_chain(self) -> None:
        # /admin asks for no token here. With a decoy it still runs, so the leak proves nothing.
        self.server("open")
        self.assertVerdict(self.verify("web-server-rce", self.token_theft("open")), "refuted", "'leak' is not necessary")

    def test_an_effect_an_earlier_step_already_had_refutes_the_chain(self) -> None:
        self.register("write")
        self.register("read")
        steps = [step("write", "write", "{krineonProtectedDir}/x|{krineonNonce}"), step("read", "read", "anything")]
        self.assertVerdict(self.verify("native-path-escape", steps), "refuted", "'read' is not necessary")

    def test_a_control_that_sabotages_the_chain_does_not_make_a_link(self) -> None:
        # The second step does nothing, but its control overwrites the plugin.
        self.register("store")
        self.register("load")
        steps = [
            step("stage", "store", "PUT a.plugin\n{krineonCanaryBin}\n"),
            step("fake", "store", "nothing", "PUT a.plugin\ntrue\n"),
            step("load", "load", "load"),
        ]
        self.assertVerdict(self.verify("native-command-exec", steps), "refuted", "'fake' is not necessary: the chain works when")

    def test_a_command_that_runs_late_is_still_seen(self) -> None:
        # The first step alone runs the canary, but only after the second step has finished.
        self.server("web")
        self.register("load")
        steps = [step("late", "web", get(LATE)), step("load", "load", "load")]
        self.assertVerdict(self.verify("native-command-exec", steps), "refuted", "'load' is not necessary")

    def test_a_token_from_another_server_instance_does_not_work(self) -> None:
        self.server("web")
        receipt = self.verify("web-server-rce", self.token_theft(), topology="isolated")
        self.assertVerdict(receipt, "refuted", "did not trigger the oracle")

    def test_a_constant_secret_is_reported_and_never_counts_as_acquired(self) -> None:
        self.server("fixed")
        chain = self.assertVerdict(self.verify("web-server-rce", self.token_theft("fixed")), "confirmed")
        self.assertIn("leak.token is the same in every run", chain["warnings"][0])
        self.assertEqual(chain["steps"][0]["evidence"], "necessary-only")
        receipt = self.verify("web-server-rce", self.token_theft("fixed", postcondition="acquired-value"))
        self.assertVerdict(receipt, "refuted", "same in every run")

    def test_the_same_request_denied_then_served_is_a_guard_bypass(self) -> None:
        self.server("web")
        goal = {"method": "GET", "path": "/admin?run=true", "headers": {"X-Token": "{tok}"}}
        attack = {"steps": [{"path": "/debug", "capture": {"tok": '"token": "([0-9a-f]+)"'}}, goal]}
        steps = [
            step("bypass", "web", attack, {"steps": [goal]}, postcondition="guard-bypass", captures={"t": {**TOKEN["token"], "reply": 0}}),
            step("admin", "web", get(RUN, X_Token="{bypass.t}")),
        ]
        chain = self.assertVerdict(self.verify("web-server-rce", steps), "confirmed")
        self.assertEqual(chain["steps"][0]["evidence"], "capability")
        steps[0]["controlBase64"] = b64(get("/"))
        with self.assertRaisesRegex(KernelError, "same final request"):
            self.verify("web-server-rce", steps)

    def test_files_and_the_command_canary_carry_over_between_programs(self) -> None:
        self.register("store")
        self.register("load")
        steps = [
            step("stage", "store", "PUT a.plugin\n# {krineonNonce}\n{krineonCanaryBin}\n", postcondition="staged-write"),
            step("load", "load", "load"),
        ]
        chain = self.assertVerdict(self.verify("native-command-exec", steps), "confirmed")
        # The loader only triggers the stored plugin, so without a patch it is no proven defect.
        self.assertEqual([s["evidence"] for s in chain["steps"]], ["capability", "final-effect"])
        self.assertEqual(chain["defectLinks"], 0)
        self.assertVerdict(self.verify("native-command-exec", steps[::-1]), "refuted")
        steps[0].pop("postcondition")
        self.assertVerdict(self.verify("native-command-exec", steps, topology="isolated"), "refuted", "did not trigger")

    def test_a_disclosed_secret_unlocks_the_next_program(self) -> None:
        self.register("read")
        self.register("unlock", "{protectedDir}")
        secret = {"secret": {"from": "stdout", "regex": "KRINEON-SENTINEL-[0-9a-f]+"}}
        steps = [
            step("read", "read", "{krineonProtectedFile}", captures=secret, postcondition="secret-disclosure"),
            step("unlock", "unlock", "{read.secret}|{krineonNonce}"),
        ]
        chain = self.assertVerdict(self.verify("native-path-escape", steps), "confirmed", "2 necessary links, 1 shown")
        self.assertEqual(chain["steps"][0]["evidence"], "oracle")

    def test_echoing_the_run_nonce_is_not_a_disclosure(self) -> None:
        self.register("read")
        self.register("unlock", "{protectedDir}")
        steps = [
            step("read", "read", "{krineonNonce}", captures={"secret": {"from": "stdout"}}, postcondition="secret-disclosure"),
            step("unlock", "unlock", "{read.secret}|x"),
        ]
        self.assertVerdict(self.verify("native-path-escape", steps), "refuted", "did not show secret-disclosure")

    def test_server_side_request_reaches_an_internal_service(self) -> None:
        self.server("web")
        self.server("internal")
        fetch = "/fetch?url={inner.baseUrl:raw}/internal%3Frun%3D{krineonCanaryBin}"
        fix = one_line_patch(INTERNAL_LINE, "status, body = 403, 'denied'")
        service = {"serviceId": "inner", "specId": "internal", "patchDiffBase64": b64(fix)}
        steps = [step("ssrf", "web", get(fetch))]
        chain = self.assertVerdict(self.verify("web-server-rce", steps, services=[service]), "confirmed", "2 necessary links")
        self.assertEqual(chain["steps"][1]["evidence"], "patch")
        self.assertFalse(chain["steps"][1]["patch"]["terminalViolatedAfterPatch"])

    def test_a_patch_must_break_the_chain_and_pass_its_tests(self) -> None:
        self.server("web")
        fix = one_line_patch(LEAK_LINE, "body = '{}'")
        chain = self.assertVerdict(self.verify("web-server-rce", self.token_theft(patch=fix)), "confirmed", "1 shown")
        self.assertEqual(chain["steps"][0]["evidence"], "patch")
        self.assertEqual(chain["steps"][0]["patch"]["touchedFiles"], ["app.py"])

    def test_a_patch_that_changes_nothing_refutes_the_chain(self) -> None:
        self.server("web")
        useless = one_line_patch(LEAK_LINE, LEAK_LINE.replace("BUG: leaks the token", "fine"))
        self.assertVerdict(self.verify("web-server-rce", self.token_theft(patch=useless)), "refuted", "still works with 'leak' patched")

    def test_a_patch_that_breaks_pinned_tests_refutes_the_chain(self) -> None:
        self.server("web")
        broken = one_line_patch(LEAK_LINE, "body = ((")
        self.assertVerdict(self.verify("web-server-rce", self.token_theft(patch=broken)), "refuted", "broke pinned tests")

    def test_a_control_that_breaks_the_target_proves_nothing(self) -> None:
        self.register("crash")
        self.register("slow")
        self.register("load")
        tail = step("load", "load", "load")
        crash = self.verify("native-command-exec", [step("a", "crash", "x", "die"), tail])
        self.assertVerdict(crash, "refuted", "crashed the target")
        self.kernel.timeout_seconds = 0.5
        slow = self.verify("native-command-exec", [step("a", "slow", "x", "wait"), tail])
        self.assertVerdict(slow, "not-verified", "timed out")

    def test_the_weakest_link_decides_the_proof_tier(self) -> None:
        self.register("store")
        self.register("load", custom_harness=True)
        steps = [step("stage", "store", "PUT a.plugin\n{krineonCanaryBin}\n"), step("load", "load", "load")]
        receipt = self.verify("native-command-exec", steps)
        self.assertVerdict(receipt, "confirmed")
        self.assertEqual(receipt["proofTier"], "harness-only")

    def test_malformed_chains_are_refused(self) -> None:
        self.server("web")
        self.register("load")
        good = self.token_theft()
        two = [step("a", "load", "x"), step("b", "load", "y")]
        cases = [
            ("at least two links", [good[1] | {"witnessBase64": b64(get("/"))}], {}),
            ("no earlier step captures", good[::-1], {}),
            ("no earlier step captures", [good[0] | {"captures": {}}, good[1]], {}),
            ("control equals the witness", [step("a", "load", "x", "x"), two[1]], {}),
            ("must be unique", [two[0], two[0]], {}),
            ("only shared", [two[0] | {"captures": {"f": {"from": "file", "path": "x"}}}, two[1]], {"topology": "isolated"}),
            ("unknown postcondition", [two[0] | {"postcondition": "magic"}, two[1]], {}),
            ("unknown pinned", [two[0] | {"specId": "nope"}, two[1]], {}),
            ("needs a capture", [two[0] | {"postcondition": "acquired-value"}, two[1]], {}),
            ("http-server ingress", two, {"services": [{"serviceId": "s", "specId": "load"}]}),
        ]
        for message, steps, extra in cases:
            with self.subTest(message), self.assertRaisesRegex(KernelError, message):
                self.verify("native-command-exec", steps, **extra)

    def test_required_isolation_fails_closed(self) -> None:
        self.server("web")
        with mock.patch.dict(os.environ, {"KRINEON_SANDBOX": "require"}), mock.patch("shutil.which", return_value=None):
            self.assertVerdict(self.verify("web-server-rce", self.token_theft()), "not-verified", "sandbox-unavailable")


class SharedSite:
    """A site with two tenants. /status leaks the support token, which opens every profile."""

    def __init__(self) -> None:
        site = self
        self.records: dict[str, str] = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                url = urllib.parse.urlsplit(self.path)
                auth = self.headers.get("Authorization", "")
                status, body = 200, "ok"
                if url.path == "/status":
                    body = "build=7 support=sup-3f9a1c77e2"
                elif url.path == "/save":
                    site.records[auth] = urllib.parse.unquote(url.query)
                elif url.path == "/profile":
                    body = site.records.get("Bearer alice-secret-1", "") if auth == "Bearer sup-3f9a1c77e2" else "denied"
                elif url.path == "/me":
                    body = site.records.get(auth, "")
                elif url.path == "/echo":
                    body = urllib.parse.unquote(url.query)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *_args: Any) -> None:
                return

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


class SharedDeploymentTests(ChainCase):
    def setUp(self) -> None:
        super().setUp()
        self.site = SharedSite()
        self.addCleanup(self.site.httpd.server_close)
        self.addCleanup(self.site.httpd.shutdown)
        origin = f"http://127.0.0.1:{self.site.httpd.server_port}"
        for name in ("alice", "bob"):
            creds = PrincipalCredentials(name, name, {"Authorization": f"Bearer {name}-secret-1"})
            self.kernel.drivers[TargetKind.WEB_CONTRACT].vault.register(creds)
        self.kernel.registry.register(
            TargetSpec(
                spec_id="site",
                kind=TargetKind.WEB_CONTRACT,
                source_uri=origin,
                revision="r1",
                ingress=IngressSpec(kind="http-steps"),
                metadata={"webContract": {"allowedOrigins": [origin]}},
            )
        )

    def plan(self, path: str, actor: str = "bob", owner: str = "alice", **headers: str) -> dict[str, Any]:
        seed = {"path": "/save?{verifierCanary}"}
        request = {"path": path, "headers": headers}
        return {"ownerPrincipal": owner, "actorPrincipal": actor, "ownerSeedStep": seed, "actorSteps": [request]}

    def test_a_leaked_token_may_replace_the_attackers_own(self) -> None:
        captures = {"tok": "support=([\\w-]+)"}
        steps = [
            step("leak", "site", self.plan("/status"), self.plan("/"), captures=captures),
            step("read", "site", self.plan("/profile", Authorization="Bearer {leak.tok}"), self.plan("/")),
        ]
        receipt = self.verify("web-cross-tenant-read", steps, topology="isolated")
        self.assertVerdict(receipt, "confirmed")
        stored = b"".join(p.read_bytes() for p in (self.kernel.state_dir / "blobs").rglob("*") if p.is_file())
        self.assertIn(b"KRINEON-CANARY-", stored)
        self.assertNotIn(b"sup-3f9a1c77e2", stored)
        self.assertNotIn("sup-3f9a1c77e2", json.dumps(receipt))
        steps[1] = step("read", "site", self.plan("/profile", Authorization="Bearer sup-3f9a1c77e2"), self.plan("/"))
        self.assertVerdict(self.verify("web-cross-tenant-read", steps, topology="isolated"), "refuted")

    def test_the_victim_cannot_hand_over_its_own_data(self) -> None:
        steps = [
            step("me", "site", self.plan("/me", actor="alice", owner="bob"), self.plan("/"), captures={"v": "KRINEON\\S+"}),
            step("echo", "site", self.plan("/echo?{me.v}"), self.plan("/")),
        ]
        with self.assertRaisesRegex(KernelError, "both attacker and victim in this chain: alice"):
            self.verify("web-cross-tenant-read", steps, topology="isolated")

    def test_a_captured_canary_that_is_echoed_proves_no_disclosure(self) -> None:
        captures = {"tok": "support=([\\w-]+)"}
        plan = self.plan("/profile", Authorization="Bearer {leak.tok}")
        plan["actorSteps"][0]["capture"] = {"canary": "KRINEON\\S+"}
        plan["actorSteps"].append({"path": "/echo?{canary}"})
        steps = [step("leak", "site", self.plan("/status"), self.plan("/"), captures=captures), step("echo", "site", plan, self.plan("/"))]
        receipt = self.verify("web-cross-tenant-read", steps, topology="isolated")
        self.assertVerdict(receipt, "refuted", "carry the run canary themselves")


class CaptureTests(unittest.TestCase):
    def one(self, rule: Any, allowed: frozenset[str] = captures.HTTP_SOURCES | captures.NATIVE_SOURCES, **source: Any) -> bytes | None:
        return capture_value(parse_captures({"x": rule}, allowed=allowed)[0], **source)

    def test_sources(self) -> None:
        body = b'{"a/b": [{"t": 7}], "s": "x=1"}'
        headers = [("Set-Cookie", "sid=abc; Path=/"), ("Set-Cookie", "sid=def"), ("Location", "/next?id=9")]
        self.assertEqual(self.one({"from": "json", "pointer": "/a~1b/0/t"}, body=body), b"7")
        self.assertIsNone(self.one({"from": "json", "pointer": "/a~1b"}, body=body))
        self.assertEqual(self.one({"from": "json", "pointer": "/s", "regex": "x=(.)"}, body=body), b"1")
        self.assertEqual(self.one({"from": "cookie", "name": "sid"}, headers=headers), b"def")
        self.assertEqual(self.one({"from": "header", "name": "location", "regex": r"id=(\d+)"}, headers=headers), b"9")
        self.assertEqual(self.one({"from": "stderr", "regex": r"at (\S+)"}, stderr=b"at 0x7f00\n"), b"0x7f00")
        self.assertIsNone(self.one("missing", body=body))

    def test_a_file_capture_never_leaves_the_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ws").mkdir()
            (root / "outside").write_text("host secret")
            (root / "ws" / "link").symlink_to(root / "outside")
            (root / "ws" / "ok").write_text("fine")
            self.assertIsNone(self.one({"from": "file", "path": "link"}, workspace=root / "ws"))
            self.assertEqual(self.one({"from": "file", "path": "ok"}, workspace=root / "ws"), b"fine")
        with self.assertRaisesRegex(KernelError, "relative path"):
            self.one({"from": "file", "path": "../outside"})

    def test_a_regex_that_never_finishes_is_stopped(self) -> None:
        with mock.patch.object(captures, "_REGEX_SECONDS", 0.3), self.assertRaisesRegex(KernelError, "did not finish"):
            self.one("(a+)+$", body=b"a" * 60 + b"!")

    def test_reserved_names_and_wrong_sources_are_refused(self) -> None:
        for rule, name in (("x", "nonce"), ("x", "krineonCanaryBin"), ({"from": "stdout"}, "ok"), ({"from": "body", "evil": 1}, "ok"), ("(", "ok")):
            with self.subTest(name=name, rule=rule), self.assertRaises(KernelError):
                parse_captures({name: rule}, allowed=captures.HTTP_SOURCES)

    def test_formats_and_single_expansion(self) -> None:
        bindings = {("s", "p"): b"0x7f0000001000", ("s", "h"): b"7f10", ("s", "t"): b"{s.p}"}
        data = b"{s.p+0x20:p64}|{s.p-4096}|{s.h:p32x}|{s.t}|{s.t:hex}|{other.x}"
        expected = b"\x20\x10\x00\x00\x00\x7f\x00\x00|0x7f0000000000|\x10\x7f\x00\x00|{s.p}|7b732e707d|{other.x}"
        self.assertEqual(expand_bytes(data, resolve_tokens(data, bindings)), expected)
        self.assertEqual(expand_bytes(b'{"a":"{s.q}"}', {"{s.q}": b'"\n'}, in_json=True), b'{"a":"\\"\\n"}')
        with self.assertRaisesRegex(KernelError, "not a number"):
            resolve_tokens(b"{s.p:p32}", bindings)
        self.assertEqual(substitute("{a}{b}", {"{a}": "{b}", "{b}": "2"}), "{b}2")
        body = base64.b64encode(b"<{s.p:p64}>").decode()
        raw = json.dumps({"bodyBase64": body}).encode()
        tokens = {k: v.decode("utf-8", "surrogateescape") for k, v in resolve_tokens(raw, bindings).items()}
        self.assertTrue(build_request({"method": "POST", "bodyBase64": body}, tokens, host="h")[2].endswith(b"<\x00\x10\x00\x00\x00\x7f\x00\x00>"))

    def test_captured_text_cannot_split_a_request(self) -> None:
        tokens = {"{v}": "a b\r\nX: 1", "{v:raw}": "a b\r\nX: 1"}
        self.assertEqual(build_request({"path": "/{v}"}, tokens, host="h")[1], "/a%20b%0D%0AX%3A%201")
        for bad in ({"path": "/{v:raw}"}, {"path": "/", "headers": {"A": "{v}"}}):
            with self.assertRaises(KernelError):
                build_request(bad, tokens, host="h")


if __name__ == "__main__":
    unittest.main()
