"""HTTP lab oracles: every vulnerable server is paired with a safe look-alike that must be refuted."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.kernel import IngressSpec, KernelError, OracleId, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.drivers.http_lab import find_chromium, free_port

APP = r'''#!/usr/bin/env python3
import html, os, socket, sqlite3, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("CREATE TABLE u(id INTEGER, n TEXT); INSERT INTO u VALUES (1, 'alice');")
CACHE, NOTES, LOCK = {}, [], threading.Lock()

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def reply(self, body, status=200, kind="text/html"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        path = urlsplit(self.path).path
        if path == "/run": subprocess.run(body, shell=True); return self.reply("done")
        if path == "/echo": return self.reply(body)
        if path == "/upload": open(body.split("|", 1)[0], "w").write(body.split("|", 1)[1]); return self.reply("ok")
        if path == "/note": NOTES.append(body); return self.reply("saved")
        self.reply("no", 404)
    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/die": os._exit(1)
        if url.path == "/hang": LOCK.acquire(); return self.reply("held")
        if url.path == "/slow": time.sleep(1); return self.reply("slow")
        if url.path == "/boom": return self.reply("error", 500)
        if url.path == "/locked":
            with LOCK: return self.reply("ok")
        if url.path == "/user":
            row = DB.execute("SELECT n FROM u WHERE id = " + q["id"]).fetchone()
            return self.reply("hello alice" if row else "nobody")
        if url.path == "/safe-user":
            row = DB.execute("SELECT n FROM u WHERE id = ?", (q["id"],)).fetchone()
            return self.reply("hello alice" if row else "nobody")
        if url.path == "/search": return self.reply("<p>" + q.get("q", "") + "</p>")
        if url.path == "/safe-search": return self.reply("<p>" + html.escape(q.get("q", "")) + "</p>")
        if url.path == "/notes": return self.reply("".join(NOTES))
        if url.path == "/cached":
            if self.path not in CACHE:
                CACHE[self.path] = "<script src=//" + self.headers.get("X-Forwarded-Host", "cdn") + "/a.js></script>"
            return self.reply(CACHE[self.path])
        if url.path == "/banner":
            if "X-Banner" in self.headers: NOTES[:] = [self.headers["X-Banner"]]
            return self.reply("".join(NOTES))
        self.reply("home " + self.path)

def desync_proxy(port, backend, strict):
    """Front end that frames by Content-Length while the shared back end connection honors chunked."""
    pool, lock = [], threading.Lock()
    def read_head(f):
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            line = f.readline()
            if not line: return b""
            head += line
        return head
    def length(head):
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"): return int(line.split(b":")[1])
        return 0
    def serve(client):
        f = client.makefile("rb")
        head = read_head(f)
        if not head: return client.close()
        body = f.read(length(head))
        if strict and b"transfer-encoding" in head.lower():
            client.sendall(b"HTTP/1.1 400 Bad\r\nContent-Length: 0\r\n\r\n"); return client.close()
        with lock:
            if not pool:
                s = socket.create_connection(("127.0.0.1", backend)); pool.append((s, s.makefile("rb")))
            s, r = pool[0]
            s.sendall(head.replace(b"Connection: close\r\n", b"") + body)
            rhead = read_head(r)
            rbody = r.read(length(rhead))
        client.sendall(rhead + rbody); client.close()
    srv = socket.create_server(("127.0.0.1", port))
    while True: threading.Thread(target=serve, args=(srv.accept()[0],), daemon=True).start()

class Backend(H):
    def do_POST(self):
        if "chunked" in self.headers.get("Transfer-Encoding", ""):
            self.rfile.readline(); self.rfile.readline()  # only the empty body "0" is ever sent
        else: self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.reply("posted")

mode, port = sys.argv[1], int(sys.argv[2])
if mode.startswith("proxy"):
    back = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    threading.Thread(target=back.serve_forever, daemon=True).start()
    desync_proxy(port, back.server_port, mode == "proxy-strict")
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
'''

C_SERVER = r'''
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
volatile int out;
int main(int argc, char **argv) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[1])), .sin_addr.s_addr = htonl(0x7f000001)};
    int one = 1, s = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (void *)&a, sizeof a) || listen(s, 16)) return 1;
    for (;;) {
        int c = accept(s, 0, 0);
        if (fork() == 0) {
            static char req[8192];
            ssize_t n = read(c, req, sizeof req - 1);
            char *arg = strstr(req, "\r\n\r\n");
            if (n > 0 && arg && !strncmp(req, "POST /run", 9)) system(arg + 4);
            if (n > 0 && arg && !strncmp(req, "POST /copy", 10)) { char b[8]; strcpy(b, arg + 4); out = b[3]; }
            const char *r = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            write(c, r, strlen(r));
            _exit(0);
        }
        close(c);
        while (waitpid(-1, 0, WNOHANG) > 0) {}
    }
}
'''


@unittest.skipUnless(sys.platform.startswith("linux"), "disposable server targets are tested on Linux")
def containers() -> set[str]:
    return set(subprocess.run(["docker", "ps", "-aq"], capture_output=True, text=True, check=False).stdout.split())


def leaked(before: set[str]) -> set[str]:
    """New containers that stay. Those of tests running at the same time go away by themselves."""
    left, deadline = containers() - before, time.monotonic() + 30
    while left and time.monotonic() < deadline:
        time.sleep(0.2)
        left &= containers()
    return left


class WebOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.kernel = ProofKernel(self.root / "kernel", timeout_seconds=5)
        self.src = self.root / "src"
        self.src.mkdir()
        (self.src / "app.py").write_text(APP, encoding="utf-8")
        (self.src / "app.c").write_text(C_SERVER, encoding="utf-8")

    def register(self, mode: str = "app", **overrides: Any) -> None:
        spec: dict[str, Any] = {
            "spec_id": "web",
            "kind": TargetKind.GIT_BUILD,
            "source_uri": str(self.src),
            "revision": "r1",
            "ingress": IngressSpec(kind="http-server", argv=(mode, "{port}")),
            "build_command": ("install", "-m", "755", "{src}/app.py", "{out}/target"),
        }
        self.kernel.registry.register(TargetSpec(**{**spec, **overrides}))

    def verdict(self, oracle: OracleId, plan: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        if not any(self.kernel.registry.list_specs()):
            self.register()
        return self.kernel.verify("web", oracle, json.dumps(plan).encode(), **kwargs).to_dict()

    def assertStatus(self, receipt: dict[str, Any], status: str) -> None:
        self.assertEqual(receipt["status"], status, json.dumps(receipt["differentialMatrix"], indent=1) + receipt["reason"])

    def test_server_rce(self) -> None:
        run = {"steps": [{"method": "POST", "path": "/run", "body": "{krineonCanaryBin}"}]}
        receipt = self.verdict(OracleId.WEB_SERVER_RCE, run)
        self.assertStatus(receipt, "confirmed")
        self.assertEqual(receipt["proofTier"], "stock-ingress")
        background = {"steps": [{"method": "POST", "path": "/run", "body": "(sleep 0.5; {krineonCanaryBin}) &"}]}
        self.assertStatus(self.verdict(OracleId.WEB_SERVER_RCE, background), "confirmed")
        # Reflecting the canary path is not execution, and neither is running something else.
        for path, body in (("/echo", "{krineonCanaryBin}"), ("/run", "echo {krineonCanaryBin}")):
            plan = {"steps": [{"method": "POST", "path": path, "body": body}]}
            self.assertStatus(self.verdict(OracleId.WEB_SERVER_RCE, plan), "refuted")

    def test_file_write_through_http_uses_the_existing_boundary_oracle(self) -> None:
        plan = {"steps": [{"method": "POST", "path": "/upload", "body": "{krineonProtectedDir}/x|{krineonNonce}"}]}
        self.assertStatus(self.verdict(OracleId.NATIVE_PATH_ESCAPE, plan), "confirmed")
        plan["steps"][0]["body"] = "{krineonAllowedDir}/x|{krineonNonce}"
        self.assertStatus(self.verdict(OracleId.NATIVE_PATH_ESCAPE, plan), "refuted")

    def test_denial_of_service(self) -> None:
        def dos(*paths: str) -> dict[str, Any]:
            return self.verdict(OracleId.WEB_DOS, {"dosCheck": {"attackSteps": [{"path": p} for p in paths]}})

        self.register(metadata={"http": {"readyPath": "/locked"}})
        self.assertStatus(dos("/die"), "confirmed")
        self.assertStatus(dos("/hang"), "confirmed")
        self.assertStatus(dos("/boom", "/slow"), "refuted")
        with self.assertRaises(KernelError):  # a flood is not a finding
            dos(*["/slow"] * 11)

    def test_sql_injection(self) -> None:
        def sqli(path: str) -> dict[str, Any]:
            return self.verdict(OracleId.WEB_SQL_INJECTION, {"sqlCheck": {"step": {"path": path}, "trueMarker": "alice"}})

        self.assertStatus(sqli("/user?id=1 AND {sqlCond}".replace(" ", "%20")), "confirmed")
        self.assertStatus(sqli("/safe-user?id=1%20AND%20{sqlCond}"), "refuted")
        self.assertStatus(sqli("/user?id=1&x={sqlCond}"), "refuted")

    @unittest.skipUnless(find_chromium(), "a headless Chromium is required")
    def test_cross_site_scripting(self) -> None:
        def xss(**check: Any) -> dict[str, Any]:
            return self.verdict(OracleId.WEB_XSS, {"xssCheck": check})

        tag = "<script>{xssPayload}</script>"
        quoted = tag.replace("<", "%3C").replace(">", "%3E")
        self.assertStatus(xss(visitPath="/search?q=" + quoted), "confirmed")
        self.assertStatus(xss(visitPath="/safe-search?q=" + quoted), "refuted")
        store = [{"method": "POST", "path": "/note", "body": tag}]
        self.assertStatus(xss(visitPath="/notes", storeSteps=store), "confirmed")

    def test_cache_poisoning(self) -> None:
        def poison(path: str, header: str) -> dict[str, Any]:
            check = {
                "poisonStep": {"path": path, "headers": {header: "{verifierCanary}"}},
                "victimStep": {"path": path},
            }
            return self.verdict(OracleId.WEB_CACHE_POISONING, {"cacheCheck": check})

        self.assertStatus(poison("/cached?v={nonce}", "X-Forwarded-Host"), "confirmed")
        self.assertStatus(poison("/banner", "X-Banner"), "refuted")  # stored content shown under every key
        self.assertStatus(poison("/search?q=x", "X-Forwarded-Host"), "refuted")

    def smuggle(self, mode: str) -> dict[str, Any]:
        self.register(mode)
        inner = "GET /{verifierCanary} HTTP/1.1\r\nX-Ignore: "
        body = "0\r\n\r\n" + inner
        # The Kernel expands the canary (48 characters instead of 16) after this length is fixed.
        size = len(body) - len("{verifierCanary}") + len("KRINEON-CANARY-") + 32
        raw = (
            "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            f"Content-Length: {size}\r\n\r\n{body}"
        )
        return self.verdict(
            OracleId.WEB_REQUEST_SMUGGLING, {"smuggleCheck": {"attackRaw": raw, "victimStep": {"path": "/me"}}}
        )

    def test_request_smuggling(self) -> None:
        self.assertStatus(self.smuggle("proxy"), "confirmed")

    def test_request_smuggling_is_refuted_behind_a_strict_proxy(self) -> None:
        self.assertStatus(self.smuggle("proxy-strict"), "refuted")

    @unittest.skipUnless(shutil.which("clang"), "clang is required")
    def test_memory_fault_in_a_forked_worker(self) -> None:
        build = ("clang", "-w", "-g", "-fsanitize=address", "{src}/app.c", "-o", "{out}/target")
        self.register(build_command=build, ingress=IngressSpec(kind="http-server", argv=("{port}",)))
        plan = {"steps": [{"method": "POST", "path": "/copy", "body": "A" * 64}]}
        self.assertStatus(self.verdict(OracleId.ASAN_FAULT, plan), "confirmed")
        plan["steps"][0]["body"] = "A"
        self.assertStatus(self.verdict(OracleId.ASAN_FAULT, plan), "refuted")

    def test_server_rce_inside_a_networkless_container(self) -> None:
        image = "ubuntu:22.04"
        docker = shutil.which("docker")
        if not docker or not shutil.which("clang") or subprocess.run(
            [docker, "image", "inspect", image], capture_output=True, check=False
        ).returncode:
            self.skipTest(f"docker with a local {image} image is required")
        build = ("clang", "-w", "-static", "{src}/app.c", "-o", "{out}/target")
        self.register(
            build_command=build,
            ingress=IngressSpec(kind="http-server", argv=("{port}",)),
            metadata={"containerImage": image},
        )
        before = containers()
        plan = {"steps": [{"method": "POST", "path": "/run", "body": "{krineonCanaryBin}"}]}
        receipt = self.verdict(OracleId.WEB_SERVER_RCE, plan, require_sandbox=True)
        self.assertStatus(receipt, "confirmed")
        self.assertEqual(receipt["telemetryBlobs"]["witnessRuns"][0]["sandboxKind"], "container-docker")
        plan["steps"][0]["body"] = "true"
        self.assertStatus(self.verdict(OracleId.WEB_SERVER_RCE, plan, require_sandbox=True), "refuted")
        self.assertEqual(leaked(before), set())

    def test_server_rce_in_a_pinned_oci_image(self) -> None:
        """The image starts as its own user (root without capabilities), not as the user running the Kernel."""
        docker = shutil.which("docker")
        listing = subprocess.run(
            [docker or "false", "image", "inspect", "ubuntu:22.04", "--format", "{{index .RepoDigests 0}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if listing.returncode or "@sha256:" not in listing.stdout:
            self.skipTest("docker with a pulled ubuntu:22.04 image is required")
        server = (
            "use IO::Socket; my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $ARGV[0], Listen => 9, "
            "ReuseAddr => 1) or die; while (my $c = $s->accept) { my ($n, $b) = (0, ''); while (<$c>) { "
            "$n = $1 if /^Content-Length: (\\d+)/i; last if /^\\r?$/ } read($c, $b, $n) if $n; system($b) if $b; "
            "print $c \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok\"; close $c }"
        )
        self.register(
            kind=TargetKind.OCI_IMAGE,
            source_uri="docker://ubuntu",
            revision=listing.stdout.strip(),
            ingress=IngressSpec(kind="http-server", argv=("perl", "-e", server, "{port}")),
            build_command=(),
        )
        plan = {"steps": [{"method": "POST", "path": "/", "body": "{krineonCanaryBin}"}]}
        receipt = self.verdict(OracleId.WEB_SERVER_RCE, plan, require_sandbox=True)
        self.assertStatus(receipt, "confirmed")
        self.assertEqual(receipt["differentialMatrix"]["witnessRuns"][0]["details"]["childEuid"], 0)
        plan["steps"][0]["body"] = "echo {krineonNonce} > {krineonProtectedDir}/x"
        self.assertStatus(self.verdict(OracleId.NATIVE_PATH_ESCAPE, plan, require_sandbox=True), "confirmed")

    def test_server_that_never_starts_is_not_a_verdict(self) -> None:
        self.register(build_command=("install", "-m", "755", "/bin/false", "{out}/target"))
        receipt = self.verdict(OracleId.WEB_DOS, {"dosCheck": {"attackSteps": [{"path": "/"}]}})
        self.assertStatus(receipt, "not-verified")

    def test_deployed_web_contract(self) -> None:
        """The same checks through the scoped broker, against a server the Kernel does not control."""
        (self.root / "t.py").write_text(APP, encoding="utf-8")
        port = free_port()
        server = subprocess.Popen([sys.executable, str(self.root / "t.py"), "app", str(port)])
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        origin = f"http://127.0.0.1:{port}"
        self.register(
            kind=TargetKind.WEB_CONTRACT,
            source_uri=origin,
            ingress=IngressSpec(kind="http-steps"),
            build_command=(),
            benign_baseline=json.dumps({"actorSteps": [{"path": "/user?id=1"}]}).encode(),
            metadata={"webContract": {"allowedOrigins": [origin], "allowedPathPrefixes": ["/user", "/cached"]}},
        )
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        sql = {"sqlCheck": {"step": {"path": "/user?id=1%20AND%20{sqlCond}"}, "trueMarker": "alice"}}
        self.assertStatus(self.verdict(OracleId.WEB_SQL_INJECTION, sql), "confirmed")
        cache = {
            "poisonStep": {"path": "/cached?v={nonce}", "headers": {"X-Forwarded-Host": "{verifierCanary}"}},
            "victimStep": {"path": "/cached?v={nonce}"},
        }
        self.assertStatus(self.verdict(OracleId.WEB_CACHE_POISONING, {"cacheCheck": cache}), "confirmed")

        shared = {step: {**cfg, "path": "/cached"} for step, cfg in cache.items()}
        refused = {
            "a cache key real visitors share": {"cacheCheck": shared},
            "an out-of-scope path": {"sqlCheck": {"step": {"path": "/safe-user?id={sqlCond}"}, "trueMarker": "alice"}},
            "denial of service": {"dosCheck": {"attackSteps": [{"path": "/user"}]}},
            "desynchronizing a shared front end": {
                "smuggleCheck": {"attackRaw": "{verifierCanary}", "victimStep": {"path": "/user"}}
            },
        }
        for label, plan in refused.items():
            with self.subTest(label), self.assertRaises(KernelError):
                self.verdict(OracleId.WEB_SQL_INJECTION, plan)
        # Remote code execution needs a server the Kernel started itself.
        rce = {"actorSteps": [{"path": "/user?id=1"}]}
        self.assertStatus(self.verdict(OracleId.WEB_SERVER_RCE, rce), "refuted")


if __name__ == "__main__":
    unittest.main()
