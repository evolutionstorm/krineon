"""End-to-end tests for Krineon v2.6 (Pillars 1-5: Scoped Campaigns, Polyglot Probe, Untruncated CPG, New Oracles & TCP/Compose)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from krineon.cli import main as cli_main
from krineon.discovery.hypotheses import run_experiment
from krineon.discovery.microscopes import cpg_index, cpg_query
from krineon.discovery.probe import run_probe
from krineon.discovery.probe_polyglot import parse_go_coverprofile, parse_kcov_serial_and_symbolize
from krineon.discovery.research_loop import (
    add_notebook_entry,
    advance_epoch,
    epoch_status,
    push_tension,
    record_territory_map,
    set_campaign_scope,
    submit_subsystem_challenge,
    submit_tension,
    territory_status,
)
from krineon.discovery.surfaces import finish_campaign, seed_ledger
from krineon.kernel import IngressSpec, OracleId, ProofKernel, TargetKind, TargetSpec, VerdictStatus
from krineon.kernel.drivers.electron import ElectronDriver
from krineon.kernel.drivers.microvm import MicroVMDriver
from krineon.kernel.oracles import RawTelemetry, evaluate_oracle
from krineon.store import CampaignStore
from krineon.store.coverage import audit_ledger, mark_cells


def _has_clang_cov() -> bool:
    return bool(shutil.which("clang") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"))


def _has_node() -> bool:
    return bool(shutil.which("node"))


def _has_go() -> bool:
    return bool(shutil.which("go"))


class KrineonV26Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="krineon-v26-")
        self.root = Path(self._tmp.name)
        self.campaign = self.root / "campaign"
        self.store = CampaignStore(self.campaign)
        self.kernel = ProofKernel(self.campaign)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _cli(self, *argv: str) -> tuple[int, dict, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(["--compact", "--campaign", str(self.campaign), *argv])
        parsed = json.loads(out.getvalue()) if out.getvalue().strip().startswith("{") else {}
        return code, parsed, err.getvalue()

    # ------------------------------------------------------------------
    # Pillar 1: Scoped Campaigns (`--scope-dir` / `--scope-subsystem`)
    # ------------------------------------------------------------------
    def test_pillar1_scoped_campaign_unlocks_monorepo_epoch_and_finish(self) -> None:
        src = self.root / "huge-v8-like"
        (src / "src" / "maglev").mkdir(parents=True)
        (src / "src" / "unrelated_a").mkdir(parents=True)
        (src / "src" / "unrelated_b").mkdir(parents=True)
        (src / "src" / "maglev" / "builder.cc").write_text(
            "int build_node(int x) {\n    if (x < 0) return -1;\n    return x * 2;\n}\n",
            encoding="utf-8",
        )
        # Massive unrelated directories that must NOT deadlock a scoped campaign
        (src / "src" / "unrelated_a" / "huge.cc").write_text("\n".join(f"int u_{i}(void){{return {i};}}" for i in range(500)) + "\n", encoding="utf-8")
        (src / "src" / "unrelated_b" / "giant.cc").write_text("\n".join(f"int v_{i}(void){{return {i};}}" for i in range(500)) + "\n", encoding="utf-8")

        rc, init_out, _ = self._cli("init", "--target", "v8-maglev", "--source", str(src), "--confirm-local-lab", "--scope-dir", "src/maglev")
        self.assertEqual(rc, 0)
        self.assertEqual(init_out["scope"]["scopeDirs"], ["src/maglev"])
        self.assertTrue(init_out["scope"]["scoped"])

        # territory_status only counts `src/maglev/builder.cc` (4 lines, NOT 1004 lines!)
        st = territory_status(self.store, src)
        self.assertEqual(st["totalProductionFiles"], 1)
        self.assertEqual(st["totalProductionLines"], 4)
        self.assertEqual(st["unmappedFiles"], ["src/maglev/builder.cc"])

        # Complete full 3-epoch lifecycle on ONLY `src/maglev` -> finish exits 0!
        seed_ledger(self.store, src)
        record_territory_map(
            self.store,
            source_root=src,
            file_path="src/maglev/builder.cc",
            start_line=1,
            end_line=4,
            actor="worker-a",
            invariants="rejects negative node indices before doubling value",
            state_flow="caller node index -> doubled integer node value",
        )
        add_notebook_entry(self.store, module="src", category="invariant", subject="builder", note="x < 0 returns -1", site="src/maglev/builder.cc:2", source_root=src, actor="worker-a")
        t = push_tension(self.store, title="Maglev builder overflow", site="src/maglev/builder.cc:3", question="Can x*2 wrap?", source_root=src, actor="worker-a")
        self.assertTrue(advance_epoch(self.store, src)["advanced"])

        self.store.upsert_node("EXP-mag-1", "experiment", fingerprint="mag-1", payload={"stage": "experiment", "origin": "ai-bespoke", "actor": "worker-a", "targetReached": True, "executedLinesByFile": {"src/maglev/builder.cc": [1, 2, 3]}})
        submit_tension(self.store, tension_id=t["tensionId"], worker="worker-a", resolution="falsified-safe", evidence="EXP-mag-1", guards=("src/maglev/builder.cc:2-3",), notes="checked", source_root=src)
        self.assertTrue(advance_epoch(self.store, src)["advanced"])

        self.store.upsert_node("PRB-chal-mag", "probe", fingerprint="chal-mag", payload={"stage": "probe", "origin": "ai-bespoke", "actor": "challenger-1", "executedLines": {"src/maglev/builder.cc": [1, 2, 3]}})
        submit_subsystem_challenge(self.store, subsystem="src", challenger="challenger-1", verdict="ATTEST_DEEP", counter_experiment="PRB-chal-mag", notes="verified maglev scope", source_root=src)

        for c in audit_ledger(self.store, src)["items"]:
            if c["surfaceKind"] == "codebase":
                mark_cells(self.store, surfaces=[c["surfaceId"]], bug_classes=[c["bugClass"]], status="waived", actor="worker-a", notes="scoped", source_root=src)
            else:
                mark_cells(self.store, surfaces=[c["surfaceId"]], bug_classes=[c["bugClass"]], status="clean", actor="worker-a", notes="verified", evidence=["EXP-mag-1"], guards=["src/maglev/builder.cc:2-3"], source_root=src)

        fin = finish_campaign(self.store, src)
        self.assertTrue(fin["finished"], f"scoped finish unexpectedly blocked: {fin['blockers']}")
        self.assertEqual(fin["scope"]["scopeDirs"], ["src/maglev"])

    # ------------------------------------------------------------------
    # Pillar 2: Polyglot `probe` Execution-Reach Odometer (JS V8, Prebuilt llvm-cov, Go, kcov)
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_node(), "node required for JS NODE_V8_COVERAGE probe test")
    def test_pillar2_js_v8_coverage_probe_and_run_experiment_reach(self) -> None:
        src = self.root / "js-app"
        (src / "lib").mkdir(parents=True)
        (src / "lib" / "flight.js").write_text(
            textwrap.dedent(
                """\
                function decodeFlight(raw) {
                  if (!raw || !raw.startsWith('FL:')) {
                    return null;
                  }
                  const val = raw.slice(3);
                  const normalized = val.trim();
                  const upper = normalized.toUpperCase();
                  if (upper === 'ADMIN') {
                    const role = 'admin';
                    const ok = true;
                    return { role, ok };
                  }
                  return { role: 'guest', ok: true };
                }
                module.exports = { decodeFlight };
                """
            ),
            encoding="utf-8",
        )
        drv = self.root / "drv_flight.js"
        drv.write_text(
            textwrap.dedent(
                """\
                const fs = require('fs');
                const path = require('path');
                const { decodeFlight } = require(path.join(process.cwd(), 'lib', 'flight.js'));
                const data = fs.readFileSync(0, 'utf8').trim();
                decodeFlight(data);
                """
            ),
            encoding="utf-8",
        )
        record_territory_map(
            self.store,
            source_root=src,
            file_path="lib/flight.js",
            start_line=1,
            end_line=15,
            actor="worker-a",
            invariants="validates FL prefix before checking ADMIN role branch",
            state_flow="raw flight string -> decoded role object",
        )
        ten = push_tension(
            self.store,
            title="Reach ADMIN branch in Flight decoder",
            site="lib/flight.js:11",
            question="Can crafted Flight token reach admin role line 11?",
            source_root=src,
            actor="worker-a",
        )

        # Input 1 misses line 11 -> reached == False!
        exp1 = run_experiment(self.store, tension_id=ten["tensionId"], harness_file=drv, source_root=src, input_bytes=b"BAD")
        self.assertFalse(exp1["reached"], f"expected line 11 unreached on BAD, got {exp1['executedLinesByFile']}")
        self.assertEqual(exp1["status"], "INCONCLUSIVE_UNREACHED")

        # Input 2 hits line 11 -> reached == True via real NODE_V8_COVERAGE!
        exp2 = run_experiment(self.store, tension_id=ten["tensionId"], harness_file=drv, source_root=src, input_bytes=b"FL:ADMIN")
        self.assertTrue(exp2["reached"], f"expected JS line 11 reached, got {exp2['executedLinesByFile']}")
        self.assertIn(11, exp2["executedLinesByFile"].get("lib/flight.js", []))

    @unittest.skipUnless(_has_clang_cov(), "clang + llvm-cov required for --exec-bin prebuilt binary probe")
    def test_pillar2_prebuilt_exec_bin_llvm_cov_and_go_and_kcov_parsers(self) -> None:
        # 1. Prebuilt instrumented binary (`--exec-bin`) simulating d8 / workerd / mongod
        src = self.root / "prebuilt-engine"
        src.mkdir()
        (src / "engine.c").write_text(
            textwrap.dedent(
                """\
                #include <stdio.h>
                int run_vm(const char *path) {
                    FILE *f = fopen(path, "rb");
                    if (!f) return -1;
                    int c = fgetc(f);
                    fclose(f);
                    if (c == 'Z') return 42;
                    return 0;
                }
                int main(int argc, char **argv) {
                    if (argc < 2) return 1;
                    return run_vm(argv[1]) == 42 ? 0 : 0;
                }
                """
            ),
            encoding="utf-8",
        )
        prebuilt = self.root / "d8_cov"
        subprocess.run(
            ["clang", "-g", "-O0", "-fprofile-instr-generate", "-fcoverage-mapping", str(src / "engine.c"), "-o", str(prebuilt)],
            check=True,
        )
        pr = run_probe(
            self.store,
            source_root=src,
            exec_bin=prebuilt,
            exec_args=("{input}",),
            input_bytes=b"Z",
            watch_lines=("engine.c:7",),
        )
        self.assertEqual(pr["mode"], "prebuilt-llvm-cov")
        self.assertTrue(pr["watchedLines"][0]["reached"], f"expected engine.c:7 reached: {pr}")

        # 2. Go coverprofile parser + optional live `go test -race -coverprofile`
        parsed_go = parse_go_coverprofile(
            "mode: atomic\ngithub.com/acme/runc/libcontainer/ns.go:10.1,14.2 3 5\ngithub.com/acme/runc/libcontainer/ns.go:15.1,18.2 2 0\n"
        )
        self.assertEqual(parsed_go["executedLines"]["github.com/acme/runc/libcontainer/ns.go"], [10, 11, 12, 13, 14])
        self.assertTrue(any(b["line"] == 15 and b["unreachedBody"] for b in parsed_go["branchHits"]))

        if _has_go():
            gsrc = self.root / "go-mod"
            gsrc.mkdir()
            (gsrc / "go.mod").write_text("module example.com/gprobe\n\ngo 1.21\n", encoding="utf-8")
            (gsrc / "calc.go").write_text(
                "package gprobe\nfunc Check(x int) int {\n\tif x == 7 {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
                encoding="utf-8",
            )
            gdrv = self.root / "calc_probe_test.go"
            gdrv.write_text("package gprobe\nimport \"testing\"\nfunc TestProbe(t *testing.T) { Check(7) }\n", encoding="utf-8")
            gpr = run_probe(self.store, driver_file=gdrv, source_root=gsrc, watch_lines=("calc.go:4",), timeout=30.0)
            self.assertEqual(gpr["mode"], "go-cov-probe")
            self.assertIn(4, gpr["executedLines"].get("calc.go", []))

        # 3. Kernel kcov serial extraction + addr2line symbolization
        fake_vmlinux = self.root / "vmlinux"
        fake_vmlinux.write_bytes(b"\x7fELF")
        kcov = parse_kcov_serial_and_symbolize(
            "[KRINEON_KCOV] 0xffffffff81001234\n[KRINEON_KCOV] 0xffffffff81001238\nBUG: KASAN: slab-use-after-free in io_read\n",
            vmlinux=fake_vmlinux,
            addr2line_fn=lambda _vm, pcs: [("io_read", "io_uring/rw.c", 812), ("io_read", "io_uring/rw.c", 815)],
        )
        self.assertEqual(kcov["kcovPcCount"], 2)
        self.assertEqual(kcov["executedLines"], {"io_uring/rw.c": [812, 815]})
        self.assertTrue(kcov["sanitizerDetected"])

    # ------------------------------------------------------------------
    # Pillar 3: Untruncated >600-File CPG Index, Sound `zeroCallers`, & Live Warm Joern Query
    # ------------------------------------------------------------------
    def test_pillar3_cpg_over_600_files_sound_zero_callers_and_live_joern_query(self) -> None:
        src = self.root / "big-cpg-repo"
        src.mkdir()
        (src / "f000.c").write_text("int target_fn(int x) { return x + 1; }\n", encoding="utf-8")
        # Create 620 intermediate files + file #621 calling `target_fn` (past the old 600-file cap!)
        for i in range(1, 621):
            (src / f"f{i:03d}.c").write_text(f"int mid_{i}(void) {{ return {i}; }}\n", encoding="utf-8")
        (src / "f621.c").write_text("extern int target_fn(int x);\nint late_caller(void) { return target_fn(5); }\n", encoding="utf-8")

        idx = cpg_index(self.store, source_root=src, actor="worker-a")
        self.assertFalse(idx["truncated"])
        self.assertEqual(idx["indexedFileCount"], 622)

        m0 = record_territory_map(
            self.store,
            source_root=src,
            file_path="f000.c",
            start_line=1,
            end_line=1,
            actor="worker-a",
            invariants="pure increment function called across translation units",
            state_flow="caller integer input -> incremented integer output",
        )
        q_callers = cpg_query(self.store, from_map=m0["mapId"], kind="callers", target="target_fn", source_root=src, actor="worker-a")
        self.assertTrue(any(r["name"] == "late_caller" for r in q_callers["results"]), f"file #621 caller missed: {q_callers}")
        self.assertFalse(q_callers["zeroCallers"])

        # Soundness check: on a truncated index (`max_files=5`), `zeroCallers` MUST stay False!
        idx_trunc = cpg_index(self.store, source_root=src, max_files=5, actor="worker-a")
        self.assertTrue(idx_trunc["truncated"])
        self.assertEqual(idx_trunc["skippedFileCount"], 617)
        q_trunc = cpg_query(self.store, from_map=m0["mapId"], kind="callers", target="target_fn", source_root=src, actor="worker-a")
        self.assertFalse(q_trunc["zeroCallers"], "truncated index must NEVER emit zeroCallers=True!")

        # Live warm Joern HTTP endpoint query dispatch
        resolved_src = str(src.resolve())

        class _MockJoern(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                body = json.dumps({"root": resolved_src, "results": [{"name": "joern_caller_fn", "filePath": "f621.c", "startLine": 2}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _MockJoern)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            q_live = cpg_query(
                self.store,
                from_map=m0["mapId"],
                kind="callers",
                target="target_fn",
                source_root=src,
                joern_endpoint=f"http://127.0.0.1:{srv.server_port}",
                actor="worker-a",
            )
            self.assertEqual(q_live["provider"], "joern-server")
            self.assertEqual(q_live["results"][0]["name"], "joern_caller_fn")
        finally:
            srv.shutdown()
            srv.server_close()

    # ------------------------------------------------------------------
    # Pillar 4: Electron, V8 Sandbox Violation, Container Escape, & Kernel LPE Oracles/Drivers
    # ------------------------------------------------------------------
    def test_pillar4_electron_v8_container_and_kernel_lpe_oracles(self) -> None:
        # 1. ElectronDriver (`electron-ipc-rce` & `electron-preload-escape`)
        mock_electron = self.root / "mock-electron.sh"
        mock_electron.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env sh
                set -eu
                WITNESS="$KRINEON_ELECTRON_WITNESS"
                if grep -q "trigger_rce" "$WITNESS"; then
                    "$KRINEON_CANARY_BIN"
                fi
                if grep -q "leak_preload" "$WITNESS"; then
                    SECRET=$(cat "$KRINEON_PRELOAD_SECRET_FILE")
                    rm -f "$KRINEON_PRELOAD_SECRET_FILE"
                    printf "RENDERER_LEAK:%s\\n" "$SECRET"
                fi
                exit 0
                """
            ),
            encoding="utf-8",
        )
        mock_electron.chmod(0o755)
        app_dir = self.root / "electron-src"
        app_dir.mkdir()
        (app_dir / "main.js").write_text("// app\n", encoding="utf-8")

        espec = TargetSpec(
            spec_id="electron-demo",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(app_dir),
            revision="HEAD",
            build_command=("sh", "-c", f"cp {mock_electron} {{out}}/target && chmod +x {{out}}/target"),
            ingress=IngressSpec(kind="electron-app"),
            benign_baseline=b'{"url":"about:blank"}',
            metadata={"skipXvfb": True},
        )
        self.kernel.registry.register(espec)

        rec_rce = self.kernel.verify("electron-demo", OracleId.ELECTRON_IPC_RCE, b'{"url":"https://evil","trigger_rce":true}')
        self.assertEqual(rec_rce.status, VerdictStatus.CONFIRMED, rec_rce.reason)

        rec_leak = self.kernel.verify("electron-demo", OracleId.ELECTRON_PRELOAD_ESCAPE, b'{"url":"https://evil","leak_preload":true}')
        self.assertEqual(rec_leak.status, VerdictStatus.CONFIRMED, rec_leak.reason)
        # Ensure preload secret was scrubbed from retained stdout!
        stdout_blob = self.kernel.blobs.get(rec_leak.telemetry_blobs["witnessRuns"][0]["stdoutSha256"]).decode("utf-8", "replace")
        self.assertIn("[REDACTED-PRELOAD-SECRET]", stdout_blob)

        rec_benign = self.kernel.verify("electron-demo", OracleId.ELECTRON_IPC_RCE, b'{"url":"about:blank"}')
        self.assertEqual(rec_benign.status, VerdictStatus.REFUTED)

        # 2. `v8-sandbox-violation` distinguishes real sandbox escapes from harmless in-sandbox crashes
        tel_escape = RawTelemetry(
            exit_code=-11,
            signal_name="SIGSEGV",
            target_pid=100,
            timed_out=False,
            stderr=b"Sandbox testing mode is enabled.\n## V8 sandbox violation detected!\n",
        )
        ev_esc = evaluate_oracle(OracleId.V8_SANDBOX_VIOLATION, tel_escape)
        self.assertTrue(ev_esc.violated)

        tel_in_sbx = RawTelemetry(
            exit_code=-11,
            signal_name="SIGSEGV",
            target_pid=100,
            timed_out=False,
            stderr=b"Sandbox testing mode is enabled.\nHarmless crash inside the V8 sandbox.\n",
        )
        ev_in = evaluate_oracle(OracleId.V8_SANDBOX_VIOLATION, tel_in_sbx)
        self.assertFalse(ev_in.violated, "in-sandbox crash must NOT pass v8-sandbox-violation")

        # 3. `container-escape` & `kernel-lpe` via MicroVMDriver + ProofKernel.verify()
        bz = self.root / "bzImage"
        bz.write_bytes(b"FAKE_KERNEL")
        rfs = self.root / "rootfs.img"
        rfs.write_bytes(b"FAKE_ROOTFS")

        def _mock_qemu(cmd: list[str], *, timeout: float):
            append = cmd[cmd.index("-append") + 1]
            # Verify no secret or nonce is ever leaked on /proc/cmdline (-append)
            assert "krineon.nonce" not in append
            hc_arg = [tok for tok in cmd if "host-canary.raw" in tok][0]
            hc_path = Path(hc_arg.split("file=", 1)[1].split(",", 1)[0])
            hc_secret = hc_path.read_text(encoding="utf-8", errors="replace").rstrip("\x00").strip().split(":", 1)[1]
            w_arg = [tok for tok in cmd if "witness.raw" in tok][0]
            w_path = Path(w_arg.split("file=", 1)[1].split(",", 1)[0])
            w_bytes = w_path.read_bytes().rstrip(b"\x00")
            if b"ESCAPE_CONTAINER" in w_bytes:
                return 0, f"KRINEON_HOST_CANARY_ESCAPED:{hc_secret}\n".encode(), b"", False
            if b"DO_KERNEL_LPE" in w_bytes:
                return 0, f"KRINEON_UID_BEFORE:1000\nKRINEON_LPE_ROOT:{hc_secret}:uid=0\n".encode(), b"", False
            return 0, b"KRINEON_UID_BEFORE:1000\nBENIGN_OK\n", b"", False

        vm_drv = MicroVMDriver(
            require_kvm=False,
            which_fn=lambda name: f"/usr/bin/{name}",
            kvm_check_fn=lambda: True,
            runner_fn=_mock_qemu,
            overlay_fn=lambda _qi, _base, ov, _fmt: ov.write_bytes(b"QFI"),
        )
        vm_kernel = ProofKernel(self.root / "vm-state", drivers={TargetKind.KERNEL_IMAGE: vm_drv})
        vm_spec = TargetSpec(
            spec_id="runc-and-kernel-vm",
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
                "containerLab": True,
            },
        )
        vm_kernel.registry.register(vm_spec)

        rec_ce = vm_kernel.verify("runc-and-kernel-vm", OracleId.CONTAINER_ESCAPE, b"ESCAPE_CONTAINER")
        self.assertEqual(rec_ce.status, VerdictStatus.CONFIRMED, rec_ce.reason)
        rec_lpe = vm_kernel.verify("runc-and-kernel-vm", OracleId.KERNEL_LPE, b"DO_KERNEL_LPE")
        self.assertEqual(rec_lpe.status, VerdictStatus.CONFIRMED, rec_lpe.reason)
        rec_no_lpe = vm_kernel.verify("runc-and-kernel-vm", OracleId.KERNEL_LPE, b"BENIGN")
        self.assertEqual(rec_no_lpe.status, VerdictStatus.REFUTED)

    # ------------------------------------------------------------------
    # Pillar 5: Interactive Binary-Protocol TCP Server Probe with Server-Side Coverage
    # ------------------------------------------------------------------
    @unittest.skipUnless(_has_node(), "node required for TCP binary-protocol server coverage probe")
    def test_pillar5_tcp_binary_protocol_probe_harvests_server_coverage(self) -> None:
        src = self.root / "tcp-proto"
        src.mkdir()
        srv_js = src / "bson_srv.js"
        srv_js.write_text(
            textwrap.dedent(
                """\
                const net = require('net');
                const port = parseInt(process.argv[2] || process.env.PORT, 10);
                function handleFrame(buf) {
                  if (buf.length >= 2 && buf[0] === 0xde && buf[1] === 0xad) {
                    return Buffer.from('OP_MSG_OK');
                  }
                  return Buffer.from('OP_ERR');
                }
                const server = net.createServer((sock) => {
                  sock.on('data', (chunk) => {
                    sock.write(handleFrame(chunk));
                  });
                });
                server.listen(port, '127.0.0.1');
                process.on('SIGTERM', () => { server.close(() => process.exit(0)); });
                """
            ),
            encoding="utf-8",
        )
        turns = json.dumps([{"sendHex": "dead0001", "recvBytes": 64}]).encode("utf-8")
        pr = run_probe(
            self.store,
            source_root=src,
            server_cmd=("node", str(srv_js), "{port}"),
            input_bytes=turns,
            watch_lines=("bson_srv.js:5",),
        )
        self.assertEqual(pr["mode"], "tcp-probe")
        self.assertIn("OP_MSG_OK", pr["stdoutTail"])
        self.assertTrue(pr["watchedLines"][0]["reached"], f"expected server-side line 5 reached: {pr}")


if __name__ == "__main__":
    unittest.main()
