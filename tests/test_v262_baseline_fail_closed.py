"""Regression tests for Krineon v2.6.2 fail-closed baseline verification & Electron CDP teardown."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from krineon.kernel import IngressSpec, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.drivers.base import ExecutionRequest
from krineon.kernel.drivers.electron import ElectronDriver


def _make_script(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _init_git_repo(repo: Path) -> str:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()


class KrineonV262BaselineFailClosedTests(unittest.TestCase):
    def test_broken_wrapper_nonzero_exit_fails_baseline_with_stderr_tail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v262-cli-") as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            _make_script(
                src / "broken_wrapper.py",
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stderr.write('fatal: unrecognized flag --bad-flag\\n')\n"
                "sys.exit(1)\n",
            )
            rev = _init_git_repo(src)
            kernel = ProofKernel(root / "state")
            spec = TargetSpec(
                spec_id="broken-cli",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="stdin"),
                build_command=("sh", "-c", "cp {src}/broken_wrapper.py {out}/target && chmod +x {out}/target"),
                benign_baseline=b"hello\n",
            )
            kernel.registry.register(spec)
            res = kernel.verify_target_baseline("broken-cli", require_sandbox=False)
            self.assertFalse(res["ok"])
            self.assertEqual(res["stage"], "baseline")
            self.assertEqual(res["baselineExitCode"], 1)
            self.assertIn("exitCode=1", res["error"])
            self.assertIn("unrecognized flag --bad-flag", res.get("stderrTail", ""))

    def test_allowed_baseline_exit_codes_metadata_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v262-allow-") as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            _make_script(
                src / "exit2.py",
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.exit(2)\n",
            )
            rev = _init_git_repo(src)
            kernel = ProofKernel(root / "state")
            spec = TargetSpec(
                spec_id="custom-exit2",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="stdin"),
                build_command=("sh", "-c", "cp {src}/exit2.py {out}/target && chmod +x {out}/target"),
                benign_baseline=b"ok\n",
                metadata={"allowedBaselineExitCodes": [0, 2]},
            )
            kernel.registry.register(spec)
            res = kernel.verify_target_baseline("custom-exit2", require_sandbox=False)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["stage"], "complete")
            self.assertEqual(res["baselineExitCode"], 2)

    def test_http_server_live_baseline_passes_and_step_error_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v262-http-") as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            srv_py = _make_script(
                src / "srv.py",
                "#!/usr/bin/env python3\n"
                "import http.server, socketserver, sys\n"
                "port = int(sys.argv[1])\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        self.send_response(200)\n"
                "        self.end_headers()\n"
                "        self.wfile.write(b'ok')\n"
                "    def log_message(self, *a): pass\n"
                "socketserver.TCPServer.allow_reuse_address = True\n"
                "with socketserver.TCPServer(('127.0.0.1', port), H) as httpd:\n"
                "    httpd.serve_forever()\n",
            )
            drop_py = _make_script(
                src / "drop_srv.py",
                "#!/usr/bin/env python3\n"
                "import http.server, socket, socketserver, sys\n"
                "port = int(sys.argv[1])\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        if self.path in ('/', '/health'):\n"
                "            self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
                "            return\n"
                "        try: self.connection.shutdown(socket.SHUT_RDWR)\n"
                "        except OSError: pass\n"
                "        self.connection.close()\n"
                "    def log_message(self, *a): pass\n"
                "socketserver.TCPServer.allow_reuse_address = True\n"
                "with socketserver.TCPServer(('127.0.0.1', port), H) as httpd:\n"
                "    httpd.serve_forever()\n",
            )
            rev = _init_git_repo(src)
            kernel = ProofKernel(root / "state")
            healthy = TargetSpec(
                spec_id="healthy-http",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="http-server", argv=("{port}",)),
                build_command=("sh", "-c", "cp {src}/srv.py {out}/target && chmod +x {out}/target"),
                benign_baseline=json.dumps({"steps": [{"method": "GET", "path": "/"}]}).encode("utf-8"),
                metadata={"healthPath": "/"},
            )
            kernel.registry.register(healthy)
            ok_res = kernel.verify_target_baseline("healthy-http", require_sandbox=False)
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertIsNone(ok_res["baselineExitCode"])
            self.assertIsNone(ok_res["baselineSignal"])

            broken = TargetSpec(
                spec_id="broken-http-step",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="http-server", argv=("{port}",)),
                build_command=("sh", "-c", "cp {src}/drop_srv.py {out}/target && chmod +x {out}/target"),
                benign_baseline=json.dumps({"steps": [{"method": "GET", "path": "/boom"}]}).encode("utf-8"),
                metadata={"healthPath": "/health"},
            )
            kernel.registry.register(broken)
            bad_res = kernel.verify_target_baseline("broken-http-step", require_sandbox=False)
            self.assertFalse(bad_res["ok"], bad_res)
            self.assertTrue(bad_res.get("webErrors"))
            self.assertIn("webErrors=1", bad_res["error"])

    def test_electron_cdp_teardown_reports_none_not_sigterm_while_startup_crash_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="krineon-v262-elec-") as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()

            mock_cdp_electron = _make_script(
                src / "mock_cdp_electron.py",
                "#!/usr/bin/env python3\n"
                "import base64, hashlib, json, os, socket, struct, sys, time\n"
                "port = int(os.environ['KRINEON_CDP_PORT'])\n"
                "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                "srv.bind(('127.0.0.1', port))\n"
                "srv.listen(4)\n"
                "def read_ws_frame(c):\n"
                "    hdr = c.recv(2)\n"
                "    if len(hdr) < 2: return None\n"
                "    masked = bool(hdr[1] & 0x80)\n"
                "    ln = hdr[1] & 0x7F\n"
                "    if ln == 126: ln = struct.unpack('!H', c.recv(2))[0]\n"
                "    mask = c.recv(4) if masked else b''\n"
                "    data = b''\n"
                "    while len(data) < ln: data += c.recv(ln - len(data))\n"
                "    if masked: data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))\n"
                "    return data.decode('utf-8', 'replace')\n"
                "def send_ws_text(c, text):\n"
                "    b = text.encode('utf-8')\n"
                "    hdr = bytes([0x81, len(b)]) if len(b) < 126 else struct.pack('!BBH', 0x81, 126, len(b))\n"
                "    c.sendall(hdr + b)\n"
                "while True:\n"
                "    c, _ = srv.accept()\n"
                "    req = c.recv(4096).decode('utf-8', 'replace')\n"
                "    if req.startswith('GET /json '):\n"
                "        body = json.dumps([{'type': 'page', 'webSocketDebuggerUrl': f'ws://127.0.0.1:{port}/ws'}]).encode()\n"
                "        c.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: ' + str(len(body)).encode() + b'\\r\\n\\r\\n' + body)\n"
                "        c.close()\n"
                "    elif 'Upgrade: websocket' in req:\n"
                "        key = [l.split(':', 1)[1].strip() for l in req.splitlines() if l.lower().startswith('sec-websocket-key:')][0]\n"
                "        acc = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()\n"
                "        c.sendall(f'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: {acc}\\r\\n\\r\\n'.encode())\n"
                "        while True:\n"
                "            msg = read_ws_frame(c)\n"
                "            if not msg: break\n"
                "            obj = json.loads(msg)\n"
                "            send_ws_text(c, json.dumps({'id': obj['id'], 'result': {'result': {'value': 'ok'}}}))\n"
                "        c.close()\n"
                "        time.sleep(5)\n",
            )
            crashing_electron = _make_script(
                src / "crash_electron.py",
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stderr.write('Error: missing libgbm.so.1\\n')\n"
                "sys.exit(1)\n",
            )
            rev = _init_git_repo(src)

            drv = ElectronDriver(which_fn=lambda _: None)
            spec_ok = TargetSpec(
                spec_id="electron-cdp-ok",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="electron-app", argv=()),
                build_command=("sh", "-c", "cp {src}/mock_cdp_electron.py {out}/target && chmod +x {out}/target"),
                benign_baseline=json.dumps({"url": "https://example.invalid/safe", "evalJs": "1+1"}).encode("utf-8"),
                metadata={"electronBin": str(mock_cdp_electron), "skipXvfb": True},
            )
            tel_ok = drv.execute(
                ExecutionRequest(
                    target_spec=spec_ok,
                    work_dir=src,
                    binary_path=mock_cdp_electron,
                    witness_bytes=spec_ok.benign_baseline,
                    nonce_hex="abcd1234",
                    timeout_seconds=8.0,
                )
            )
            self.assertTrue(tel_ok.boundary_observations.get("cdpConnected"))
            self.assertIsNone(tel_ok.exit_code)
            self.assertIsNone(tel_ok.signal_name)

            kernel = ProofKernel(root / "state")
            kernel.registry.register(spec_ok)
            pre_ok = kernel.verify_target_baseline("electron-cdp-ok", require_sandbox=False)
            self.assertTrue(pre_ok["ok"], pre_ok)
            self.assertIsNone(pre_ok["baselineExitCode"])
            self.assertIsNone(pre_ok["baselineSignal"])

            spec_bad = TargetSpec(
                spec_id="electron-cdp-crash",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(src),
                revision=rev,
                ingress=IngressSpec(kind="electron-app", argv=()),
                build_command=("sh", "-c", "cp {src}/crash_electron.py {out}/target && chmod +x {out}/target"),
                benign_baseline=json.dumps({"url": "https://example.invalid/safe"}).encode("utf-8"),
                metadata={"electronBin": str(crashing_electron), "skipXvfb": True},
            )
            kernel.registry.register(spec_bad)
            pre_bad = kernel.verify_target_baseline("electron-cdp-crash", require_sandbox=False)
            self.assertFalse(pre_bad["ok"], pre_bad)
            self.assertEqual(pre_bad["baselineExitCode"], 1)
            self.assertIn("missing libgbm.so.1", pre_bad.get("stderrTail", ""))


if __name__ == "__main__":
    unittest.main()
