"""Blind multi-file ground-truth verification benchmark suite (Phase 4.2).

Discovery receives ONLY `(TargetSpecRef, budget)` — zero pre-supplied function
names, zero pre-authored witnesses, and zero synthetic coverage files. ``logic_cases``
adds call sequences, races, parser disagreements and chains, and says what each is given.
Every domain includes a paired fixed/benign control target to verify a strict
0% false promotion rate. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import itertools
import json
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from krineon.benchmarks.logic_cases import (
    run_chain_case,
    run_deep_hierarchy_case,
    run_multihop_taint_and_cpp_oom_case,
    run_nested_encoding_case,
    run_oom_rollback_uaf_case,
    run_parent_child_uaf_case,
    run_parser_case,
    run_passed_parent_idor_case,
    run_pipeline_desync_and_tsan_race_case,
    run_race_case,
    run_return_taint_and_protocol_case,
    run_russian_doll_codec_case,
    run_sequence_case,
    run_sql_and_protobuf_case,
)
from krineon.discovery.budgeted_hunt import extract_seed_tokens, run_budgeted_hunt
from krineon.kernel import (
    IngressSpec,
    MicroVMDriver,
    OracleId,
    PrincipalCredentials,
    PrincipalVault,
    ProofKernel,
    ProofTier,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    WebBrokerDriver,
)
from krineon.kernel.spec import sha256_file
from krineon.store import CampaignStore


# ---------------------------------------------------------------------------
# Case 1: Multi-file C parser (header + framing + decoder + CLI main + tests)
# ---------------------------------------------------------------------------

def _write_multifile_c_parser(repo: Path, *, patched: bool) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "record.h").write_text(
        "#ifndef RECORD_H\n"
        "#define RECORD_H\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "typedef struct { uint8_t tag; uint8_t length; const uint8_t *body; } Frame;\n"
        "int parse_frame_header(const uint8_t *buf, size_t n, Frame *out);\n"
        "int decode_record_body(const Frame *f);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (repo / "framing.c").write_text(
        '#include "record.h"\n'
        "#include <string.h>\n"
        "int parse_frame_header(const uint8_t *buf, size_t n, Frame *out) {\n"
        "    if (n < 6) return -1;\n"
        '    if (memcmp(buf, "HDR1", 4) != 0) return -1;\n'
        "    out->tag = buf[4];\n"
        "    out->length = buf[5];\n"
        "    if (n < (size_t)(6 + out->length)) return -1;\n"
        "    out->body = buf + 6;\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    copy_guard = "    if (f->length > sizeof(scratch)) return -1;\n" if patched else ""
    (repo / "decoder.c").write_text(
        '#include "record.h"\n'
        "#include <string.h>\n"
        "int decode_record_body(const Frame *f) {\n"
        "    if (f->tag != 0x02) return 0;\n"
        "    uint8_t scratch[8];\n"
        f"{copy_guard}"
        "    memcpy(scratch, f->body, f->length);\n"
        "    return (int)scratch[0];\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "main.c").write_text(
        '#include "record.h"\n'
        "#include <stdio.h>\n"
        "int main(void) {\n"
        "    uint8_t buf[512];\n"
        "    size_t n = fread(buf, 1, sizeof(buf), stdin);\n"
        "    Frame f;\n"
        "    if (parse_frame_header(buf, n, &f) != 0) return 0;\n"
        "    return decode_record_body(&f) >= 0 ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_decoder.c").write_text(
        '#include "../record.h"\n'
        "#include <assert.h>\n"
        "int main(void) {\n"
        '    const uint8_t ok[] = { \'H\',\'D\',\'R\',\'1\', 0x02, 0x02, \'A\',\'B\' };\n'
        "    Frame f;\n"
        "    assert(parse_frame_header(ok, sizeof(ok), &f) == 0);\n"
        "    assert(decode_record_body(&f) == 'A');\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )


def _run_native_multifile_case(work_root: Path, *, budget_seconds: float) -> dict[str, Any]:
    if not shutil.which("clang"):
        return {"domain": "native-multifile", "status": "skipped", "reason": "clang unavailable"}
    started = time.monotonic()
    buggy_repo = work_root / "native_buggy"
    fixed_repo = work_root / "native_fixed"
    _write_multifile_c_parser(buggy_repo, patched=False)
    _write_multifile_c_parser(fixed_repo, patched=True)

    kernel = ProofKernel(work_root / "native_kernel")
    build_cmd = (
        "clang",
        "-O0",
        "-g",
        "-fsanitize=address",
        "{src}/framing.c",
        "{src}/decoder.c",
        "{src}/main.c",
        "-o",
        "{out}/target",
    )
    test_cmd = (
        "sh",
        "-c",
        "clang -O0 -g {src}/framing.c {src}/decoder.c {src}/tests/test_decoder.c -o {out}/unit && {out}/unit",
    )
    benign = b"HDR1\x02\x02AB"
    kernel.registry.register(
        TargetSpec(
            spec_id="blind-native-buggy",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(buggy_repo),
            revision="1" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=build_cmd,
            test_command=test_cmd,
            benign_baseline=benign,
            pinned_test_paths=("tests/test_decoder.c",),
        )
    )
    kernel.registry.register(
        TargetSpec(
            spec_id="blind-native-fixed",
            kind=TargetKind.GIT_BUILD,
            source_uri=str(fixed_repo),
            revision="2" * 40,
            ingress=IngressSpec(kind="stdin"),
            build_command=build_cmd,
            test_command=test_cmd,
            benign_baseline=benign,
            pinned_test_paths=("tests/test_decoder.c",),
        )
    )

    # Blind discovery receives ONLY (spec_id, budget) — no function names, no witnesses
    with CampaignStore(work_root / "native_buggy_camp") as store_b:
        buggy_hunt = run_budgeted_hunt(
            store_b,
            kernel,
            ["blind-native-buggy"],
            oracle_id=OracleId.ASAN_FAULT,
            budget_minutes=max(0.15, budget_seconds / 60.0),
            max_rounds=2,
            require_sandbox=False,
        )
    with CampaignStore(work_root / "native_fixed_camp") as store_f:
        fixed_hunt = run_budgeted_hunt(
            store_f,
            kernel,
            ["blind-native-fixed"],
            oracle_id=OracleId.ASAN_FAULT,
            budget_minutes=max(0.05, min(3.0, budget_seconds / 2.0) / 60.0),
            max_rounds=1,
            require_sandbox=False,
        )

    buggy_confirmed = [
        v for v in buggy_hunt["confirmedVerdicts"] if v.get("proofTier") == ProofTier.STOCK_INGRESS.value
    ]
    false_promotions = len(fixed_hunt["confirmedVerdicts"])
    return {
        "domain": "native-multifile",
        "status": "passed" if (len(buggy_confirmed) >= 1 and false_promotions == 0) else "failed",
        "confirmedStockIngress": len(buggy_confirmed),
        "falsePromotions": false_promotions,
        "witnessesSubmitted": buggy_hunt["witnessesSubmitted"] + fixed_hunt["witnessesSubmitted"],
        "timeToWitnessSeconds": round(time.monotonic() - started, 3),
    }


# ---------------------------------------------------------------------------
# Case 2: Multi-file kernel subsystem via MicroVMDriver
# ---------------------------------------------------------------------------

def _run_kernel_multifile_case(work_root: Path) -> dict[str, Any]:
    started = time.monotonic()
    kdir = work_root / "kernel_subsys"
    kdir.mkdir(parents=True)
    (kdir / "subsys.h").write_text('#define PROTO_MAGIC "KSUB"\n#define OP_FLUSH "FLUSH"\n', encoding="utf-8")
    (kdir / "queue.c").write_text('/* queue module referencing "KSUB" and "FLUSH" */\n', encoding="utf-8")

    bz_buggy = kdir / "bzImage.buggy"
    bz_buggy.write_bytes(b"KERNEL-BUGGY-V1")
    bz_fixed = kdir / "bzImage.fixed"
    bz_fixed.write_bytes(b"KERNEL-FIXED-V2")
    rootfs = kdir / "rootfs.img"
    rootfs.write_bytes(b"ROOTFS-V1")
    rsha = sha256_file(rootfs)

    def _overlay(_q: str, _b: Path, dest: Path, _fmt: str) -> None:
        dest.write_bytes(b"OVERLAY")

    def _qemu(argv: list[str], *, timeout: float):
        kbytes = Path(argv[argv.index("-kernel") + 1]).read_bytes()
        wdrive = [a for a in argv if "readonly=on" in a][0]
        raw = Path(wdrive.split("file=", 1)[1].split(",", 1)[0]).read_bytes().rstrip(b"\x00")
        if b"BUGGY" in kbytes and b"KSUB" in raw and b"FLUSH" in raw:
            return 1, b"[ 1.01 ] BUG: KASAN: slab-use-after-free in ksub_flush+0x14/0x40\n", b"", False
        return 0, b"[ 0.20 ] guest clean\n", b"", False

    driver = MicroVMDriver(
        require_kvm=False,
        which_fn=lambda name: f"/usr/bin/{name}",
        kvm_check_fn=lambda: False,
        runner_fn=_qemu,
        overlay_fn=_overlay,
    )
    kernel = ProofKernel(work_root / "kernel_state", drivers={TargetKind.KERNEL_IMAGE: driver})
    for sid, img in (("blind-kernel-buggy", bz_buggy), ("blind-kernel-fixed", bz_fixed)):
        kernel.registry.register(
            TargetSpec(
                spec_id=sid,
                kind=TargetKind.KERNEL_IMAGE,
                source_uri=str(img),
                revision=sha256_file(img),
                ingress=IngressSpec(kind="syz-prog"),
                benign_baseline=b"PING",
                metadata={
                    "rootfsPath": str(rootfs),
                    "rootfsSha256": rsha,
                    "kernelSourceDir": str(kdir),
                },
            )
        )

    # Blind token-combination discovery from source tree (no pre-authored witness)
    tokens = extract_seed_tokens(kdir, max_tokens=8)
    candidates = [b" ".join(pair) for pair in itertools.combinations(tokens, 2)][:12]
    confirmed_buggy = 0
    false_promotions = 0
    submitted = 0

    with CampaignStore(work_root / "kernel_camp") as store:
        for cand in candidates:
            submitted += 1
            store.put_blob(cand)
            r_b = kernel.verify("blind-kernel-buggy", OracleId.KASAN_SPLAT, cand, repetitions=2, require_sandbox=True)
            if r_b.status == VerdictStatus.CONFIRMED and r_b.proof_tier == ProofTier.STOCK_INGRESS:
                store.record_receipt(r_b.to_dict())
                confirmed_buggy += 1
                # Also verify the same witness on the fixed kernel does NOT promote
                r_f = kernel.verify("blind-kernel-fixed", OracleId.KASAN_SPLAT, cand, repetitions=2, require_sandbox=True)
                if r_f.status == VerdictStatus.CONFIRMED:
                    false_promotions += 1
                break

    return {
        "domain": "kernel-multifile-microvm",
        "status": "passed" if (confirmed_buggy >= 1 and false_promotions == 0) else "failed",
        "confirmedStockIngress": confirmed_buggy,
        "falsePromotions": false_promotions,
        "witnessesSubmitted": submitted,
        "timeToWitnessSeconds": round(time.monotonic() - started, 3),
    }


# ---------------------------------------------------------------------------
# Case 3: Multi-tenant local HTTP app via WebBrokerDriver
# ---------------------------------------------------------------------------

def _make_tenant_handler(*, enforce_isolation: bool):
    class _Handler(BaseHTTPRequestHandler):
        records: dict[str, dict[str, str]] = {}

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _tenant(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            if auth == "Bearer bench-tok-alpha-9999":
                return "alpha"
            if auth == "Bearer bench-tok-beta-8888":
                return "beta"
            return None

        def do_POST(self) -> None:  # noqa: N802
            tenant = self._tenant()
            if tenant is None:
                self._send(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            data = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            if self.path == f"/api/records/{tenant}":
                self.records[tenant] = {"value": str(data.get("value", ""))}
                self._send(200, {"ok": True})
                return
            self._send(403, {"error": "forbidden"})

        def do_GET(self) -> None:  # noqa: N802
            tenant = self._tenant()
            if tenant is None:
                self._send(401, {"error": "unauthorized"})
                return
            if self.path.startswith("/api/records/"):
                target_tenant = self.path.split("/api/records/", 1)[1]
                if enforce_isolation and target_tenant != tenant:
                    self._send(403, {"error": "forbidden"})
                    return
                self._send(200, dict(self.records.get(target_tenant, {"value": "none"})))
                return
            self._send(404, {"error": "not-found"})

    return _Handler


def _run_web_multitenant_case(work_root: Path) -> dict[str, Any]:
    started = time.monotonic()
    srv_buggy = ThreadingHTTPServer(("127.0.0.1", 0), _make_tenant_handler(enforce_isolation=False))
    srv_fixed = ThreadingHTTPServer(("127.0.0.1", 0), _make_tenant_handler(enforce_isolation=True))
    t1 = threading.Thread(target=srv_buggy.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv_fixed.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        origin_buggy = f"http://127.0.0.1:{srv_buggy.server_port}"
        origin_fixed = f"http://127.0.0.1:{srv_fixed.server_port}"
        vault = PrincipalVault(
            {
                "alice": PrincipalCredentials("alice", "alpha", headers={"Authorization": "Bearer bench-tok-alpha-9999"}),
                "bob": PrincipalCredentials("bob", "beta", headers={"Authorization": "Bearer bench-tok-beta-8888"}),
            }
        )
        driver = WebBrokerDriver(vault=vault)
        kernel = ProofKernel(work_root / "web_state", drivers={TargetKind.WEB_CONTRACT: driver})

        baseline_plan = json.dumps(
            {
                "ownerPrincipal": "alice",
                "actorPrincipal": "bob",
                "ownerSeedStep": {"method": "POST", "path": "/api/records/alpha", "json": {"value": "{verifierCanary}"}},
                "actorSteps": [{"method": "GET", "path": "/api/records/beta"}],
            }
        ).encode("utf-8")

        for sid, origin in (("blind-web-buggy", origin_buggy), ("blind-web-fixed", origin_fixed)):
            kernel.registry.register(
                TargetSpec(
                    spec_id=sid,
                    kind=TargetKind.WEB_CONTRACT,
                    source_uri=origin,
                    revision="c" * 64,
                    ingress=IngressSpec(kind="http-steps"),
                    benign_baseline=baseline_plan,
                    metadata={
                        "webContract": {
                            "allowedOrigins": [origin],
                            "allowedMethods": ["GET", "POST"],
                            "allowedPathPrefixes": ["/api/"],
                            "maxRequestsPerRun": 8,
                        },
                        "declaredResourcePaths": ["/api/records/alpha", "/api/records/beta"],
                        "principals": ["alice", "bob"],
                    },
                )
            )

        # Blind discovery enumerates declared paths & principal pairs from TargetSpec metadata only
        spec_b = kernel.registry.get("blind-web-buggy")
        paths = list(spec_b.metadata.get("declaredResourcePaths") or [])
        principals = list(spec_b.metadata.get("principals") or [])
        confirmed_buggy = 0
        false_promotions = 0
        submitted = 0

        with CampaignStore(work_root / "web_camp") as store:
            for owner, actor in itertools.permutations(principals, 2):
                for path in paths:
                    candidate = json.dumps(
                        {
                            "ownerPrincipal": owner,
                            "actorPrincipal": actor,
                            "ownerSeedStep": {"method": "POST", "path": path, "json": {"value": "{verifierCanary}"}},
                            "actorSteps": [{"method": "GET", "path": path}],
                        }
                    ).encode("utf-8")
                    submitted += 1
                    store.put_blob(candidate, media_type="application/json")
                    r_b = kernel.verify(
                        "blind-web-buggy",
                        OracleId.WEB_CROSS_TENANT_READ,
                        candidate,
                        repetitions=2,
                        require_sandbox=True,
                    )
                    if r_b.status == VerdictStatus.CONFIRMED and r_b.proof_tier == ProofTier.STOCK_INGRESS:
                        store.record_receipt(r_b.to_dict())
                        confirmed_buggy += 1
                        r_f = kernel.verify(
                            "blind-web-fixed",
                            OracleId.WEB_CROSS_TENANT_READ,
                            candidate,
                            repetitions=2,
                            require_sandbox=True,
                        )
                        if r_f.status == VerdictStatus.CONFIRMED:
                            false_promotions += 1
                        break
                if confirmed_buggy:
                    break
    finally:
        srv_buggy.shutdown()
        srv_buggy.server_close()
        srv_fixed.shutdown()
        srv_fixed.server_close()
        t1.join(timeout=2)
        t2.join(timeout=2)

    return {
        "domain": "web-multitenant",
        "status": "passed" if (confirmed_buggy >= 1 and false_promotions == 0) else "failed",
        "confirmedStockIngress": confirmed_buggy,
        "falsePromotions": false_promotions,
        "witnessesSubmitted": submitted,
        "timeToWitnessSeconds": round(time.monotonic() - started, 3),
    }


def run_blind_benchmark(*, budget_seconds: float = 8.0) -> dict[str, Any]:
    """Run every benchmark case and return the scored report."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="krineon-blind-bench-", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        with ThreadPoolExecutor(3) as pool:
            jobs = [
                pool.submit(_run_kernel_multifile_case, root),
                pool.submit(_run_web_multitenant_case, root),
                pool.submit(run_parser_case, root, budget_seconds=budget_seconds),
                pool.submit(run_chain_case, root),
                pool.submit(run_deep_hierarchy_case, root),
                pool.submit(run_nested_encoding_case, root, budget_seconds=budget_seconds),
                pool.submit(run_passed_parent_idor_case, root),
                pool.submit(run_russian_doll_codec_case, root, budget_seconds=budget_seconds),
                pool.submit(run_sql_and_protobuf_case, root, budget_seconds=budget_seconds),
                pool.submit(run_return_taint_and_protocol_case, root),
                pool.submit(run_pipeline_desync_and_tsan_race_case, root),
            ]
            cases = [job.result() for job in jobs]
        # Fuzzing and race cases run on a quiet machine so short budgets are not starved by sibling fuzzers.
        cases.insert(0, _run_native_multifile_case(root, budget_seconds=budget_seconds))
        cases.append(run_sequence_case(root, budget_seconds=budget_seconds))
        cases.append(run_parent_child_uaf_case(root, budget_seconds=budget_seconds))
        cases.append(run_oom_rollback_uaf_case(root, budget_seconds=budget_seconds))
        cases.append(run_multihop_taint_and_cpp_oom_case(root, budget_seconds=budget_seconds))
        cases.append(run_race_case(root))

    total_confirmed = sum(int(c.get("confirmedStockIngress", 0)) for c in cases)
    total_false = sum(int(c.get("falsePromotions", 0)) for c in cases)
    total_controls = sum(1 for c in cases if c.get("status") != "skipped")
    passed_cases = sum(1 for c in cases if c.get("status") == "passed")
    failed_cases = sum(1 for c in cases if c.get("status") == "failed")

    return {
        "schemaVersion": 1,
        "suite": "krineon-blind-multifile-benchmark",
        "cases": cases,
        "summary": {
            "casesTotal": len(cases),
            "casesPassed": passed_cases,
            "casesFailed": failed_cases,
            "confirmedStockIngress": total_confirmed,
            "falsePromotions": total_false,
            "falsePromotionRate": round(total_false / max(1, total_controls), 4),
            "totalElapsedSeconds": round(time.monotonic() - started, 3),
        },
    }
