"""Limits that only break under load, chains with an unreliable step, and chains across containers."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.kernel import IngressSpec, KernelError, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.spec import ChainDerivation

SHOP = r"""#!/usr/bin/env python3
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
MODE = sys.argv[1]
lock, users = threading.Lock(), {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        self.out(200, credit=users.get(self.path[8:], {}).get("credit", 0))
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/signup":
            users[body["user"]] = {"credit": 0, "used": False}; return self.out(200, token="t-" + body["user"])
        user = users[self.headers["Authorization"][2:]]
        if MODE == "safe": lock.acquire()
        try:
            if user["used"] and MODE != "nolimit":
                return self.out(200 if MODE == "replay" else 409, state="used")
            if MODE == "replay": user["used"] = True
            time.sleep(0.03)
            user["used"] = True
            with lock if MODE == "weak" else threading.Lock(): user["credit"] += 10
            self.out(200, state="ok")
        finally:
            if MODE == "safe": lock.release()
class S(ThreadingHTTPServer): request_queue_size = 64
S(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""
LIMIT = {
    "setupSteps": [{"method": "POST", "path": "/signup", "json": {"user": "{phase}"}, "capture": {"tok": r'"token": "([^"]+)"'}}],
    "step": {"method": "POST", "path": "/redeem", "headers": {"Authorization": "{tok}"}, "json": {}},
    "stateStep": {"path": "/credit/{phase}", "capture": {"credit": r'"credit": (\d+)'}},
}

# The token is only issued when two requests overlap, and even then only for about half of the runs.
FLAKY = r"""#!/usr/bin/env python3
import json, os, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
RATE, SECRET = int(sys.argv[1]), os.urandom(8).hex()
LUCKY = os.urandom(1)[0] * 100 < RATE * 256
busy = [0]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, status, **body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self): self.out(200, ok=True)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/switch":
            busy[0] += 1; time.sleep(0.05); both = busy[0] > 1; time.sleep(0.05); busy[0] -= 1
            return self.out(200, token=SECRET) if both and LUCKY else self.out(200, token=None)
        if body.get("token") != SECRET: return self.out(403)
        subprocess.run([body["cmd"]], check=False); self.out(200)
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""

PERL_SERVER = (
    "use IO::Socket; my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $ARGV[0], Listen => 9, "
    "ReuseAddr => 1) or die; while (my $c = $s->accept) { my $line = <$c>; while (<$c>) { last if /^\\r?$/ } "
    "my $out = ''; my ($q) = $line =~ m{^\\w+ (\\S+)}; %s "
    "print $c \"HTTP/1.1 200 OK\\r\\nContent-Length: \" . length($out) . \"\\r\\nConnection: close\\r\\n\\r\\n$out\"; close $c }"
)
# Hands its key to, and runs a command for, whoever reaches it. Only the front end is meant to.
INTERNAL = "my $key = int(rand(1e9)); " + PERL_SERVER % (
    "if ($q =~ m{^/key}) { $out = \"key=$key;\" } elsif ($q =~ m{^/run/$key/(/.*)}) { system($1); $out = 'ran' }"
)
# Fetches any address the caller names.
FRONT = PERL_SERVER % (
    "$q =~ s/%%(..)/chr(hex($1))/ge; if ($q =~ m{^/fetch/http://([^:/]+):(\\d+)(/.*)}) { "
    "my $u = IO::Socket::INET->new(PeerAddr => $1, PeerPort => $2, Timeout => 2); "
    "if ($u) { print $u \"GET $3 HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n\"; local $/; $out = <$u> } }"
).replace("%%", "%")


def b64(data: Any) -> str:
    return base64.b64encode(json.dumps(data).encode() if not isinstance(data, bytes) else data).decode()


class Case(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.kernel = ProofKernel(self.root / "kernel")

    def server(self, spec_id: str, code: str, *argv: str) -> None:
        source = self.root / f"src-{spec_id}"
        source.mkdir()
        (source / "app.py").write_text(code, encoding="utf-8")
        self.kernel.registry.register(
            TargetSpec(
                spec_id=spec_id,
                kind=TargetKind.GIT_BUILD,
                source_uri=str(source),
                revision="r1",
                ingress=IngressSpec(kind="http-server", argv=(*argv, "{port}")),
                build_command=("install", "-m", "755", "{src}/app.py", "{out}/target"),
            )
        )


class LimitTests(Case):
    def check(self, mode: str, **changes: Any) -> dict[str, Any]:
        self.server(mode, SHOP, mode)
        witness = json.dumps({"limitCheck": {**LIMIT, **changes}}).encode()
        return self.kernel.verify(mode, OracleId.WEB_LIMIT_BYPASS, witness).to_dict()

    def test_a_coupon_that_can_be_used_twice_at_once(self) -> None:
        receipt = self.check("weak")
        self.assertEqual(receipt["status"], "confirmed", receipt["reason"])
        details = receipt["differentialMatrix"]["witnessRuns"][0]["details"]
        self.assertEqual(details["sequential"][0], {"effect": 10, "accepted": 1, "limitReached": True})
        self.assertGreater(details["race"]["effect"], 10)

    def test_a_locked_coupon_is_refuted(self) -> None:
        receipt = self.check("safe")
        self.assertEqual(receipt["status"], "refuted")
        self.assertIn("the limit held in 5 races", receipt["reason"])

    def test_no_limit_and_repeated_answers_are_not_findings(self) -> None:
        self.assertIn("no limit", self.check("nolimit")["reason"])
        # Every request is answered with 200, but only the first one changes anything.
        self.assertIn("the limit held", self.check("replay")["reason"])

    def test_a_check_that_could_mislead_is_rejected(self) -> None:
        for changes in ({"requests": 2}, {"stateStep": {"path": "/"}}, {"step": {"path": "/x"}, "setupSteps": []}):
            with self.subTest(changes=changes), self.assertRaises(KernelError):
                self.check("weak", **changes) if not (self.root / "src-weak").exists() else self.kernel.verify(
                    "weak", OracleId.WEB_LIMIT_BYPASS, json.dumps({"limitCheck": {**LIMIT, **changes}}).encode()
                )


class UnreliableChainTests(Case):
    def chain(self, rate: int, **extra: Any) -> dict[str, Any]:
        self.server(f"app{rate}", FLAKY, str(rate))
        switch = {"method": "POST", "path": "/switch", "json": {}}
        grab = {"steps": [{"parallel": [switch, switch]}]}
        run = {"steps": [{"method": "POST", "path": "/run", "json": {"token": "{grab.tok}", "cmd": "{krineonCanaryBin}"}}]}
        return {
            "terminalOracle": "web-server-rce",
            "sharedTopology": "workspace",
            "steps": [
                {
                    "stepId": "grab",
                    "specId": f"app{rate}",
                    "witnessBase64": b64(grab),
                    "controlBase64": b64({"steps": [switch]}),
                    "captures": {"tok": {"from": "json", "pointer": "/token"}},
                    "postcondition": "acquired-value",
                },
                {"stepId": "run", "specId": f"app{rate}", "witnessBase64": b64(run)},
            ],
            **extra,
        }

    def test_a_chain_that_works_now_and_then(self) -> None:
        receipt = self.kernel.verify_chain(self.chain(75, repetitions=3, minViolations=2)).to_dict()
        rate = receipt["differentialMatrix"]["reproduction"]
        if rate["violations"] >= 2:  # five times in six
            self.assertEqual(receipt["status"], "confirmed", receipt["reason"])
            steps = receipt["differentialMatrix"]["chain"]["steps"]
            self.assertTrue(all(s["ablation"]["runs"] >= 3 for s in steps), steps)

    def test_too_few_working_runs_are_refuted(self) -> None:
        receipt = self.kernel.verify_chain(self.chain(0, repetitions=3, minViolations=2)).to_dict()
        self.assertEqual((receipt["status"], receipt["reason"]), ("refuted", "chain triggered the oracle in 0 of 3 runs, 2 required"))

    def test_limits_and_identity(self) -> None:
        document = self.chain(100, repetitions=20)
        with self.assertRaisesRegex(KernelError, "between 2 and 10"):
            ChainDerivation.from_dict(document, self.kernel.registry)
        for wanted in (1, 21):
            with self.assertRaisesRegex(KernelError, "minViolations"):
                ChainDerivation.from_dict({**document, "minViolations": wanted}, self.kernel.registry)
        ids = {
            ChainDerivation.from_dict({**document, **extra}, self.kernel.registry).derivation_sha256()
            for extra in ({"repetitions": 2}, {"repetitions": 5}, {"minViolations": 2}, {"minViolations": 3})
        }
        self.assertEqual(len(ids), 3)  # an N-of-M proof is another claim, a longer every-run proof is not


class ContainerNetworkTests(Case):
    def setUp(self) -> None:
        super().setUp()
        self.docker = shutil.which("docker") or "false"
        listing = self.run_docker("image", "inspect", "ubuntu:22.04", "--format", "{{index .RepoDigests 0}}")
        if "@sha256:" not in listing:
            self.skipTest("docker with a pulled ubuntu:22.04 image is required")
        for spec_id, code in (("front", FRONT), ("internal", INTERNAL)):
            self.kernel.registry.register(
                TargetSpec(
                    spec_id=spec_id,
                    kind=TargetKind.OCI_IMAGE,
                    source_uri="docker://ubuntu",
                    revision=listing.strip(),
                    ingress=IngressSpec(kind="http-server", argv=("perl", "-e", code, "{port}")),
                )
            )

    def run_docker(self, *args: str) -> str:
        return subprocess.run([self.docker, *args], capture_output=True, text=True, check=False).stdout

    def test_a_request_travels_between_two_containers(self) -> None:
        names = lambda: set(self.run_docker("ps", "-a", "--filter", "name=krineon-", "--format", "{{.Names}}").split())  # noqa: E731
        before = names()
        key = {"steps": [{"path": "/fetch/{internal.baseUrl}/key"}]}
        run = {"steps": [{"path": "/fetch/{internal.baseUrl}/run/{key.value}/{krineonCanaryBin}"}]}
        steps = [
            {"stepId": "key", "specId": "front", "witnessBase64": b64(key), "postcondition": "acquired-value"},
            {"stepId": "run", "specId": "front", "witnessBase64": b64(run)},
        ]
        steps[0]["captures"] = {"value": "key=([0-9]+);"}
        document = {
            "terminalOracle": "web-server-rce",
            "sharedTopology": "workspace",
            "steps": steps,
            "services": [{"serviceId": "internal", "specId": "internal"}],
        }
        receipt = self.kernel.verify_chain(document, require_sandbox=True).to_dict()
        self.assertEqual(receipt["status"], "confirmed", receipt["reason"])
        self.assertEqual({r["sandboxKind"] for r in receipt["telemetryBlobs"]["witnessRuns"]}, {"container-docker"})
        self.assertEqual(names() - before, set())

    def test_a_local_target_cannot_join(self) -> None:
        self.server("local", SHOP, "weak")
        steps = [{"stepId": i, "specId": s, "witnessBase64": b64({"steps": [{"path": f"/{i}"}]})} for i, s in (("a", "front"), ("b", "local"))]
        document = {
            "terminalOracle": "web-server-rce",
            "sharedTopology": "workspace",
            "steps": steps,
            "services": [{"serviceId": "internal", "specId": "internal"}],
        }
        receipt = self.kernel.verify_chain(document).to_dict()
        self.assertEqual(receipt["status"], "not-verified")
        self.assertIn("all targets must run in containers", receipt["reason"])

    def test_the_private_network_reaches_only_its_own_containers(self) -> None:
        from krineon.kernel.drivers.server import private_network

        image = self.kernel.registry.get("front").revision
        with private_network(self.docker) as network:
            gateway = self.run_docker("network", "inspect", network, "--format", "{{(index .IPAM.Config 0).Gateway}}{{.Internal}}")
            self.assertTrue(gateway.endswith("true\n"), gateway)
            routes = self.run_docker("run", "--rm", f"--network={network}", image, "cat", "/proc/net/route")
            self.assertEqual([r for r in routes.splitlines()[1:] if r.split()[1] == "00000000"], [])  # no default route
            host = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True, check=False).stdout
            bridge = f"br-{self.run_docker('network', 'inspect', network, '--format', '{{.Id}}')[:12]}"
            self.assertNotIn(bridge, host)  # the host has no address on it
        self.assertNotIn(network, self.run_docker("network", "ls"))


if __name__ == "__main__":
    unittest.main()
