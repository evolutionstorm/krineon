"""Focused regression tests for all Krineon v2.6.1 hardening fixes (P0-1, P0-2, P1-1, P1-2, Heuristic Purge)."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import socket
import struct
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

from krineon.discovery.hypotheses import run_experiment
from krineon.discovery.microscopes import cpg_index
from krineon.discovery.probe_polyglot import build_compose_coverage_override, build_kcov_wrapped_reproducer
from krineon.discovery.research_loop import push_tension, record_territory_map
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.kernel.drivers.electron import ElectronDriver, drive_cdp_session
from krineon.kernel.drivers.microvm import MicroVMDriver
from krineon.kernel.oracles import RawTelemetry, evaluate_oracle
from krineon.store import CampaignStore

REPO_ROOT = Path(__file__).resolve().parents[1]
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _has_node() -> bool:
    return bool(shutil.which("node"))


def _has_cc() -> bool:
    return bool(shutil.which("clang") or shutil.which("gcc") or shutil.which("cc"))


def _vlq_encode(value: int) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    v = (-value << 1) | 1 if value < 0 else (value << 1)
    out = []
    while True:
        digit = v & 31
        v >>= 5
        if v > 0:
            digit |= 32
        out.append(alphabet[digit])
        if v == 0:
            break
    return "".join(out)


class KrineonV261HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v261-")
        self.root = Path(self._tmp.name)
        self.campaign = self.root / "campaign"
        self.store = CampaignStore(self.campaign)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # P0-1: Close Out-of-Band Oracle Spoofing (MicroVM cmdline & V8 stderr quit(1))
    # ------------------------------------------------------------------
    def test_p0_1_close_microvm_cmdline_and_v8_stderr_spoofing(self) -> None:
        # 1. V8 stderr spoofing: `console.error("## V8 sandbox violation detected!"); quit(1)` MUST be REFUTED!
        tel_spoof = RawTelemetry(
            exit_code=1,
            signal_name=None,
            target_pid=42,
            timed_out=False,
            stderr=b"Sandbox testing mode is enabled.\n## V8 sandbox violation detected!\n",
        )
        ev_spoof = evaluate_oracle(OracleId.V8_SANDBOX_VIOLATION, tel_spoof)
        self.assertFalse(ev_spoof.violated, "JS quit(1) stderr echo must NOT pass v8-sandbox-violation")
        self.assertIn("fatal crash/abort signal", ev_spoof.reason)

        # Genuine fatal signal (SIGABRT / SIGTRAP / SIGSEGV) passes
        tel_real = RawTelemetry(
            exit_code=-6,
            signal_name="SIGABRT",
            target_pid=42,
            timed_out=False,
            stderr=b"## V8 sandbox violation detected!\n",
        )
        self.assertTrue(evaluate_oracle(OracleId.V8_SANDBOX_VIOLATION, tel_real).violated)

        # 2. MicroVMDriver MUST NOT leak any nonce or canary secret on `-append` (/proc/cmdline),
        #    and spoofing request.nonce_hex in serial stdout MUST be REFUTED!
        bz = self.root / "bzImage"
        bz.write_bytes(b"FAKE_BZ")
        rfs = self.root / "rootfs.img"
        rfs.write_bytes(b"FAKE_RFS")
        seen_appends: list[str] = []

        def _mock_qemu_spoof(cmd: list[str], *, timeout: float):
            append = cmd[cmd.index("-append") + 1]
            seen_appends.append(append)
            # Attacker cannot read host-canary.raw and tries to spoof stdout using a fake nonce
            return 0, b"KRINEON_UID_BEFORE:1000\nKRINEON_LPE_ROOT:deadbeef:uid=0\nKRINEON_HOST_CANARY_ESCAPED:deadbeef\n", b"", False

        vm_drv = MicroVMDriver(
            require_kvm=False,
            which_fn=lambda n: f"/usr/bin/{n}",
            kvm_check_fn=lambda: True,
            runner_fn=_mock_qemu_spoof,
            overlay_fn=lambda _qi, _b, ov, _f: ov.write_bytes(b"QFI"),
        )
        vm_kernel = ProofKernel(self.root / "vm-spoof", drivers={TargetKind.KERNEL_IMAGE: vm_drv})
        vm_spec = TargetSpec(
            spec_id="lpe-spoof-vm",
            kind=TargetKind.KERNEL_IMAGE,
            source_uri=str(bz),
            revision=hashlib.sha256(bz.read_bytes()).hexdigest(),
            ingress=IngressSpec(kind="syz-prog"),
            benign_baseline=b"BENIGN",
            metadata={
                "arch": "x86_64",
                "rootfsPath": str(rfs),
                "rootfsSha256": hashlib.sha256(rfs.read_bytes()).hexdigest(),
                "rootfsFormat": "raw",
                "lpeLab": True,
            },
        )
        vm_kernel.registry.register(vm_spec)

        rec_lpe = vm_kernel.verify("lpe-spoof-vm", OracleId.KERNEL_LPE, b"SPOOF")
        self.assertEqual(rec_lpe.status, VerdictStatus.REFUTED)
        rec_ce = vm_kernel.verify("lpe-spoof-vm", OracleId.CONTAINER_ESCAPE, b"SPOOF")
        self.assertEqual(rec_ce.status, VerdictStatus.REFUTED)
        self.assertTrue(seen_appends and all("krineon.nonce" not in a for a in seen_appends))

        # Direct RawTelemetry spoofing without virtio-disk-only secret source MUST also fail
        tel_cmdline_spoof = RawTelemetry(
            exit_code=0,
            signal_name=None,
            target_pid=0,
            timed_out=False,
            vm_serial_log=b"KRINEON_UID_BEFORE:1000\nKRINEON_LPE_ROOT:abcd:uid=0\n",
            sandbox_kind="microvm-kvm",
            nonce_hex="abcd",
        )
        self.assertFalse(evaluate_oracle(OracleId.KERNEL_LPE, tel_cmdline_spoof).violated)
        self.assertFalse(evaluate_oracle(OracleId.CONTAINER_ESCAPE, tel_cmdline_spoof).violated)

    # ------------------------------------------------------------------
    # P0-2: Source-Map Remapping (.next/server/*.js -> src/app/*.tsx) & Compose Auto-Mount Override
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_node(), "node required for V8 source-map remapping test")
    def test_p0_2_v8_sourcemap_remapping_and_compose_override(self) -> None:
        src = self.root / "next-sm-repo"
        (src / "src" / "app" / "api").mkdir(parents=True)
        (src / ".next" / "server" / "app" / "api").mkdir(parents=True)

        # Original TSX file where line 6 is the target handler branch
        tsx_lines = [
            "export function handleApi(token: string) {",
            "  if (!token) {",
            "    return 'missing';",
            "  }",
            "  if (token === 'SECRET_PATH') {",
            "    return 'REACHED_TSX_LINE_6';",
            "  }",
            "  return 'normal';",
            "}",
        ]
        (src / "src" / "app" / "api" / "route.tsx").write_text("\n".join(tsx_lines) + "\n", encoding="utf-8")

        # Compiled JS bundle with inline v3 source map mapping JS line 4 -> TSX line 6 (0-based 5)
        # VLQ mapping: line 1 -> orig line 1 (0), line 2 -> orig line 2 (+1), line 3 -> orig line 5 (+3), line 4 -> orig line 6 (+1)
        mappings = ";".join(
            [
                _vlq_encode(0) + _vlq_encode(0) + _vlq_encode(0) + _vlq_encode(0),
                _vlq_encode(0) + _vlq_encode(0) + _vlq_encode(1) + _vlq_encode(0),
                _vlq_encode(0) + _vlq_encode(0) + _vlq_encode(3) + _vlq_encode(0),
                _vlq_encode(0) + _vlq_encode(0) + _vlq_encode(1) + _vlq_encode(0),
            ]
        )
        sm_json = json.dumps(
            {
                "version": 3,
                "sources": ["../../../../src/app/api/route.tsx"],
                "mappings": mappings,
            }
        ).encode("utf-8")
        sm_b64 = base64.b64encode(sm_json).decode("ascii")
        compiled_js = src / ".next" / "server" / "app" / "api" / "route.js"
        compiled_js.write_text(
            "function handleApi(token) {\n"
            "  if (!token) return 'missing';\n"
            "  if (token === 'SECRET_PATH') {\n"
            "    return 'REACHED_TSX_LINE_6';\n"
            "  }\n"
            "  return 'normal';\n"
            "}\n"
            "module.exports = { handleApi };\n"
            f"//# sourceMappingURL=data:application/json;base64,{sm_b64}\n",
            encoding="utf-8",
        )

        drv = self.root / "drv_next.js"
        drv.write_text(
            textwrap.dedent(
                """\
                const fs = require('fs');
                const path = require('path');
                const { handleApi } = require(path.join(process.cwd(), '.next/server/app/api/route.js'));
                handleApi(fs.readFileSync(0, 'utf8').trim());
                """
            ),
            encoding="utf-8",
        )

        record_territory_map(
            self.store,
            source_root=src,
            file_path="src/app/api/route.tsx",
            start_line=1,
            end_line=len(tsx_lines),
            actor="worker-a",
            invariants="handles missing token before dispatching SECRET_PATH branch",
            state_flow="token string -> handler return status string",
        )
        ten = push_tension(
            self.store,
            title="Reach TSX line 6 through compiled Next.js bundle",
            site="src/app/api/route.tsx:6",
            question="Does SECRET_PATH reach original TSX line 6?",
            source_root=src,
            actor="worker-a",
        )
        exp = run_experiment(self.store, tension_id=ten["tensionId"], harness_file=drv, source_root=src, input_bytes=b"SECRET_PATH")
        self.assertTrue(exp["reached"], f"expected remapped TSX line 6 reached, got {exp['executedLinesByFile']}")
        self.assertIn(6, exp["executedLinesByFile"].get("src/app/api/route.tsx", []))

        # Compose override auto-mount verification
        cfile = self.root / "docker-compose.yml"
        cfile.write_text(
            "services:\n  proxy:\n    image: nginx:alpine\n  app:\n    image: node:20\n  redis:\n    image: redis:7\n",
            encoding="utf-8",
        )
        cov_dir = self.root / "cov_out"
        cov_dir.mkdir()
        ov = build_compose_coverage_override(cfile, cov_dir, self.root / "override.yml")
        ov_txt = ov.read_text(encoding="utf-8")
        for svc in ("proxy:", "app:", "redis:"):
            self.assertIn(svc, ov_txt)
        self.assertIn(f"{cov_dir.resolve()}:/krineon-cov", ov_txt)
        self.assertIn("NODE_V8_COVERAGE: /krineon-cov", ov_txt)
        self.assertIn("LLVM_PROFILE_FILE: /krineon-cov/probe-%p.profraw", ov_txt)

    # ------------------------------------------------------------------
    # P1-1: ElectronDriver Drives CDP (Page.navigate / Runtime.evaluate) & Never Sets KRINEON_PRELOAD_SECRET in env
    # ------------------------------------------------------------------
    def test_p1_1_electron_cdp_driving_and_no_secret_in_env(self) -> None:
        # 1. Verify ElectronDriver NEVER puts KRINEON_PRELOAD_SECRET into child process env
        mock_electron = self.root / "check-env-electron.sh"
        mock_electron.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env sh
                set -eu
                if [ -n "${KRINEON_PRELOAD_SECRET:-}" ]; then
                    echo "ENV_EXPOSED_BUG" >&2
                    exit 99
                fi
                SECRET=$(cat "$KRINEON_PRELOAD_SECRET_FILE")
                rm -f "$KRINEON_PRELOAD_SECRET_FILE"
                if grep -q "leak" "$KRINEON_ELECTRON_WITNESS"; then
                    printf "%s\\n" "$SECRET"
                fi
                exit 0
                """
            ),
            encoding="utf-8",
        )
        mock_electron.chmod(0o755)
        app_dir = self.root / "el-env-app"
        app_dir.mkdir()
        (app_dir / "main.js").write_text("// ok\n", encoding="utf-8")
        kernel = ProofKernel(self.root / "el-state")
        kernel.registry.register(
            TargetSpec(
                spec_id="el-no-env",
                kind=TargetKind.GIT_BUILD,
                source_uri=str(app_dir),
                revision="HEAD",
                build_command=("sh", "-c", f"cp {mock_electron} {{out}}/target && chmod +x {{out}}/target"),
                ingress=IngressSpec(kind="electron-app"),
                benign_baseline=b'{"url":"about:blank"}',
                metadata={"skipXvfb": True},
            )
        )
        rec = kernel.verify("el-no-env", OracleId.ELECTRON_PRELOAD_ESCAPE, b'{"leak":true}')
        self.assertEqual(rec.status, VerdictStatus.CONFIRMED, rec.reason)

        # 2. Test live RFC 6455 CDP driver (`drive_cdp_session`) against a local mock CDP HTTP+WS server
        cdp_calls: list[str] = []
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        cdp_port = srv_sock.getsockname()[1]
        srv_sock.listen(4)

        def _serve_cdp() -> None:
            for _ in range(2):
                conn, _ = srv_sock.accept()
                with conn:
                    req = b""
                    while b"\r\n\r\n" not in req:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        req += chunk
                    hdrs = req.decode("latin1", "replace")
                    if hdrs.startswith("GET /json "):
                        body = json.dumps([{"type": "page", "webSocketDebuggerUrl": f"ws://127.0.0.1:{cdp_port}/devtools/page/1"}]).encode()
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                            + str(len(body)).encode()
                            + b"\r\n\r\n"
                            + body
                        )
                    else:
                        key = [ln.split(":", 1)[1].strip() for ln in hdrs.splitlines() if ln.lower().startswith("sec-websocket-key:")][0]
                        accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
                        conn.sendall(
                            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                        )
                        # Handle 3 CDP frames: Page.enable, Page.navigate, Runtime.evaluate
                        for _ in range(3):
                            fh = conn.recv(2)
                            if len(fh) < 2:
                                break
                            plen = fh[1] & 0x7F
                            if plen == 126:
                                plen = struct.unpack("!H", conn.recv(2))[0]
                            mask = conn.recv(4)
                            enc = b""
                            while len(enc) < plen:
                                enc += conn.recv(plen - len(enc))
                            msg = json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(enc)).decode("utf-8"))
                            cdp_calls.append(msg["method"])
                            reply = json.dumps({"id": msg["id"], "result": {"result": {"value": "CDP_EVAL_SECRET_OK"}}}).encode("utf-8")
                            conn.sendall(bytes([0x81, len(reply)]) + reply)

        th = threading.Thread(target=_serve_cdp, daemon=True)
        th.start()
        try:
            res = drive_cdp_session(cdp_port, {"url": "https://untrusted.example", "evalJs": "window.preloadSecret()"})
            self.assertTrue(res["cdpConnected"])
            self.assertTrue(res["navigated"])
            self.assertEqual(res["evalOutput"], "CDP_EVAL_SECRET_OK")
            self.assertEqual(cdp_calls, ["Page.enable", "Page.navigate", "Runtime.evaluate"])
        finally:
            srv_sock.close()

    # ------------------------------------------------------------------
    # P1-2 & Cleanliness Purge: kcov Guest Wrapper, Stale Docs, Zero _CONSTRUCT_PATTERNS / Filename Regexes
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_cc(), "C compiler required for kcov guest wrapper compile check")
    def test_p1_2_kcov_wrapper_docs_and_heuristic_purge(self) -> None:
        # 1. Auto-wrapped C kcov guest collector compiles cleanly and emits [KRINEON_KCOV] wrapper
        repro_c = self.root / "repro.c"
        repro_c.write_text("#include <stdio.h>\nint main(void) { return 0; }\n", encoding="utf-8")
        combined_c, out_bin = build_kcov_wrapped_reproducer(repro_c, self.root / "kcov_out" if (self.root / "kcov_out").mkdir(exist_ok=True) or True else self.root)
        self.assertIn("KR_KCOV_INIT_TRACE", combined_c.read_text(encoding="utf-8"))
        self.assertIn("[KRINEON_KCOV]", combined_c.read_text(encoding="utf-8"))
        self.assertTrue(out_bin.is_file())

        # 2. Stale reference docs cleaned of retired scanner verbs
        fw_doc = (REPO_ROOT / "references" / "framework-analysis.md").read_text(encoding="utf-8")
        for retired in ("compose --source", "variants --source", "mine-invariants", "explore-flow"):
            self.assertNotIn(retired, fw_doc)
        wk_doc = (REPO_ROOT / "references" / "workerd-native.md").read_text(encoding="utf-8")
        self.assertNotIn("variants --like", wk_doc)

        # 3. Heuristic purge: `_CONSTRUCT_PATTERNS` removed from microscopes.py; `_PARSER_HINT_RE` / `_INGRESS_PATH_RE` removed
        mic_src = (REPO_ROOT / "krineon" / "discovery" / "microscopes.py").read_text(encoding="utf-8")
        self.assertNotIn("_CONSTRUCT_PATTERNS", mic_src)
        surf_src = (REPO_ROOT / "krineon" / "discovery" / "surfaces.py").read_text(encoding="utf-8")
        self.assertNotIn("_PARSER_HINT_RE", surf_src)
        rl_src = (REPO_ROOT / "krineon" / "discovery" / "research_loop.py").read_text(encoding="utf-8")
        self.assertNotIn("_INGRESS_PATH_RE", rl_src)
        self.assertNotIn("_PARSER_PATH_RE", rl_src)
        self.assertNotIn("_STATE_PATH_RE", rl_src)

        # cpg_index returns pure graph structure with NO `constructs` sink counts
        tiny = self.root / "pure-cpg"
        tiny.mkdir()
        (tiny / "a.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
        idx = cpg_index(self.store, source_root=tiny)
        self.assertNotIn("constructs", idx)


if __name__ == "__main__":
    unittest.main()
