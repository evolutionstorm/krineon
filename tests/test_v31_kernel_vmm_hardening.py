"""Neutral local regression tests for Krineon v3.1.0 kernel/VMM/sandbox/cleanroom upgrades (6 upgrades)."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from krineon.cli import build_parser
from krineon.discovery.cleanroom import isolate_checkout, remove_isolated_checkout
from krineon.discovery.research_loop import (
    build_subsystem_challenge_packet,
    push_tension,
    record_territory_map,
    submit_tension,
)
from krineon.kernel import (
    ExecutionRequest,
    IngressSpec,
    MicroVMDriver,
    OracleId,
    RawTelemetry,
    TargetKind,
    TargetSpec,
    evaluate_oracle,
)
from krineon.kernel.drivers.base import (
    collect_boundary_observations,
    seed_protected_boundary,
)
from krineon.store.dag import CampaignStore

REPO_ROOT = Path(__file__).resolve().parent.parent
SDK_DIR = REPO_ROOT / "krineon" / "sdk"


def _find_c_compiler() -> str | None:
    for cand in ("cc", "clang", "gcc"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def _git(repo: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env)


class TestV31KernelVmmHardening(unittest.TestCase):
    """Verify all 6 v3.1.0 upgrades strictly offline and locally."""

    @unittest.skipUnless(_find_c_compiler() is not None, "C compiler required for krineon_fuzz.h SDK test")
    def test_1_sdk_rollback_snapshot_spin_barrier_rename_exchange_and_pool_canary(self) -> None:
        cc = _find_c_compiler()
        assert cc is not None
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src = tdir / "sdk_test.c"
            exe = tdir / "sdk_test"
            src.write_text(
                r'''
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "krineon_fuzz.h"

typedef struct {
    kr_race_barrier_t *bar;
    _Atomic int *hits;
} race_arg_t;

static void *worker_fn(void *p) {
    race_arg_t *arg = (race_arg_t *)p;
    kr_race_barrier_wait(arg->bar);
    atomic_fetch_add(arg->hits, 1);
    return NULL;
}

int main(int argc, char **argv) {
    const char *dir = argv[1];

    /* 1. Rollback FD/VMA snapshot: clean close passes */
    kr_resource_snapshot_t before;
    kr_snapshot_fds_and_vmas(&before);
    char p1[512], p2[512];
    snprintf(p1, sizeof(p1), "%s/a.txt", dir);
    snprintf(p2, sizeof(p2), "%s/b.txt", dir);
    int fd = open(p1, O_CREAT | O_RDWR, 0600);
    assert(fd >= 0);
    assert(write(fd, "AAA", 3) == 3);
    close(fd);
    kr_assert_rollback_clean(&before, "clean-open-close");

    /* 2. Rollback FD/VMA snapshot: leaked FD triggers abort in child */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        kr_resource_snapshot_t b2;
        kr_snapshot_fds_and_vmas(&b2);
        int leaked = open(p1, O_RDONLY);
        (void)leaked;
        kr_assert_rollback_clean(&b2, "leaked-fd");
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT);

    /* 3. Two-thread spin-barrier */
    kr_race_barrier_t bar;
    kr_race_barrier_init(&bar, 2);
    _Atomic int hits = 0;
    race_arg_t arg = { &bar, &hits };
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, worker_fn, &arg) == 0);
    assert(pthread_create(&t2, NULL, worker_fn, &arg) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    assert(atomic_load(&hits) == 2);

    /* 4. Atomic RENAME_EXCHANGE loop */
    int fd2 = open(p2, O_CREAT | O_RDWR, 0600);
    assert(fd2 >= 0);
    assert(write(fd2, "BBB", 3) == 3);
    close(fd2);
    int swaps = kr_renameat2_exchange_loop(p1, p2, NULL, 3);
    assert(swaps == 3);
    char buf[8] = {0};
    int check_fd = open(p1, O_RDONLY);
    assert(check_fd >= 0);
    assert(read(check_fd, buf, 3) == 3);
    close(check_fd);
    /* 3 odd swaps => p1 now contains BBB */
    assert(memcmp(buf, "BBB", 3) == 0);

    /* 5. Pool/arena canary reuse check: clean zeroed passes, leaked canary aborts */
    const unsigned char canary[8] = {0xde, 0xad, 0xbe, 0xef, 0x13, 0x37, 0xca, 0xfe};
    unsigned char zero_pool[64];
    memset(zero_pool, 0, sizeof(zero_pool));
    KR_ASSERT_POOL_ZEROED(zero_pool, sizeof(zero_pool), canary, sizeof(canary));

    pid_t pid2 = fork();
    assert(pid2 >= 0);
    if (pid2 == 0) {
        unsigned char dirty_pool[64];
        memset(dirty_pool, 0, sizeof(dirty_pool));
        memcpy(dirty_pool + 20, canary, sizeof(canary));
        KR_ASSERT_POOL_ZEROED(dirty_pool, sizeof(dirty_pool), canary, sizeof(canary));
        _exit(0);
    }
    int st2 = 0;
    assert(waitpid(pid2, &st2, 0) == pid2);
    assert(WIFSIGNALED(st2) && WTERMSIG(st2) == SIGABRT);

    return 0;
}
''',
                encoding="utf-8",
            )
            comp = subprocess.run(
                [cc, "-O1", "-pthread", f"-I{SDK_DIR}", str(src), "-o", str(exe)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            run = subprocess.run([str(exe), str(tdir)], capture_output=True, text=True, check=False, timeout=15)
            self.assertEqual(run.returncode, 0, run.stderr)

    def test_2_fail_then_reuse_rollback_gate_and_challenger_directives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "virtio").mkdir(parents=True)
            gpu_c = src / "virtio" / "gpu.c"
            gpu_c.write_text(
                "int gpu_reset(int *q) {\n"
                "  if (!q) return -22;\n"
                "  return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            with CampaignStore(root / "campaign") as store:
                record_territory_map(
                    store,
                    source_root=src,
                    file_path="virtio/gpu.c",
                    start_line=1,
                    end_line=4,
                    actor="worker-a",
                    invariants="gpu_reset must detach every in-flight command queue pointer before freeing",
                    state_flow="reset path returns -EINVAL on partial state and caller later reuses queue",
                )
                t = push_tension(
                    store,
                    title="virtio_gpu_reset partial cleanup leaves stale queue entry",
                    site="virtio/gpu.c:2",
                    question="When gpu_reset returns -EINVAL mid-rollback, does subsequent free and realloc hit a dangling queue pointer?",
                    source_root=src,
                    actor="worker-a",
                )
                exp_id = "EXP-rollback-01"
                store.upsert_node(
                    exp_id,
                    "experiment",
                    fingerprint=exp_id,
                    payload={
                        "targetReached": True,
                        "actor": "worker-a",
                        "touchedFiles": ["virtio/gpu.c"],
                        "executedLinesByFile": {"virtio/gpu.c": [1, 2]},
                    },
                )

                # Closing as falsified-safe without --rollback-reuse-verified is BLOCKED
                with self.assertRaisesRegex(ValueError, "Fail-Then-Reuse rollback gate"):
                    submit_tension(
                        store,
                        tension_id=t["tensionId"],
                        worker="worker-a",
                        resolution="falsified-safe",
                        evidence=exp_id,
                        guards=("virtio/gpu.c:1-3",),
                        notes="gpu_reset returned -EINVAL cleanly on error path",
                        source_root=src,
                    )

                # Passing rollback_reuse_verified=True unblocks closure
                closed = submit_tension(
                    store,
                    tension_id=t["tensionId"],
                    worker="worker-a",
                    resolution="falsified-safe",
                    evidence=exp_id,
                    guards=("virtio/gpu.c:1-3",),
                    notes="Executed 3-step fail-then-reuse: error -> free -> realloc & access; FDs/VMAs and queue pointers clean",
                    rollback_reuse_verified=True,
                    source_root=src,
                )
                self.assertEqual(closed["status"], "resolved")
                self.assertTrue(closed["rollbackReuseVerified"])

                # Challenger packet includes Fail-Then-Reuse and Handle-to-Path Fallback directives
                pkt = build_subsystem_challenge_packet(store, subsystem="virtio", source_root=src)
                self.assertIn("kr_snapshot_fds_and_vmas", pkt["failThenReuseDirective"])
                self.assertIn("RENAME_EXCHANGE", pkt["handleToPathFallbackCoaching"])
                self.assertIn("FAIL-THEN-REUSE", pkt["adversarialDirective"])
                self.assertIn("Handle-to-Path Fallback", pkt["adversarialDirective"])

    def test_3_microvm_vmm_as_target_asan_capture_and_nested_kvm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bz = root / "bzImage"
            rootfs = root / "rootfs.raw"
            vmm = root / "qemu-asan"
            bz.write_bytes(b"FAKE-BZIMAGE")
            rootfs.write_bytes(b"FAKE-ROOTFS")
            vmm.write_bytes(b"#!/bin/sh\nexit 0\n")
            vmm.chmod(0o755)

            seen: dict[str, object] = {}

            def fake_qemu(argv: list[str], *, timeout: float, env: dict[str, str] | None = None) -> tuple[int, bytes, bytes, bool]:
                seen["argv"] = list(argv)
                seen["env"] = dict(env or {})
                asan_opts = str((env or {}).get("ASAN_OPTIONS") or "")
                log_path = ""
                for tok in asan_opts.split(":"):
                    if tok.startswith("log_path="):
                        log_path = tok.split("=", 1)[1]
                assert log_path, f"expected verifier-private ASAN_OPTIONS log_path, got {asan_opts!r}"
                Path(f"{log_path}.9999").write_text(
                    "==9999==ERROR: AddressSanitizer: heap-use-after-free on address 0x606000001234\n"
                    "READ of size 8 at 0x606000001234 thread T0\n"
                    "    #0 0x555555 in virtio_gpu_ctrl_response hw/display/virtio-gpu.c:412\n",
                    encoding="utf-8",
                )
                return 1, b"booting guest\n", b"", False

            spec = TargetSpec(
                spec_id="vmm-qemu-asan",
                kind=TargetKind.KERNEL_IMAGE,
                source_uri=str(bz),
                revision=hashlib.sha256(bz.read_bytes()).hexdigest(),
                ingress=IngressSpec(kind="syz-prog", custom_harness=False),
                benign_baseline=b"clean",
                metadata={
                    "rootfsPath": str(rootfs),
                    "rootfsSha256": hashlib.sha256(rootfs.read_bytes()).hexdigest(),
                    "rootfsFormat": "raw",
                    "vmmBinary": str(vmm),
                    "vmmSha256": hashlib.sha256(vmm.read_bytes()).hexdigest(),
                    "vmmAsTarget": True,
                    "nestedKvm": True,
                },
            )
            driver = MicroVMDriver(
                require_kvm=False,
                which_fn=lambda name: f"/usr/bin/{name}",
                kvm_check_fn=lambda: True,
                runner_fn=fake_qemu,
                overlay_fn=lambda _qi, _b, ov, _f: ov.write_bytes(b"QFI"),
            )
            req = ExecutionRequest(
                target_spec=spec,
                work_dir=root / "work",
                binary_path=None,
                witness_bytes=b"virtio-gpu-reset-uaf",
                nonce_hex="aabbccdd11223344",
                timeout_seconds=10.0,
            )
            tel = driver.execute(req)
            self.assertEqual(seen["argv"][0], str(vmm))
            self.assertTrue(any("host,+vmx" in str(a) or "host,+svm" in str(a) for a in seen["argv"]), seen["argv"])
            self.assertTrue(tel.boundary_observations.get("vmmAsTarget"))
            self.assertTrue(tel.boundary_observations.get("nestedKvm"))
            self.assertIn(b"heap-use-after-free", tel.asan_private_log)
            ev = evaluate_oracle(OracleId.ASAN_FAULT, tel)
            self.assertTrue(ev.violated, ev.reason)
            self.assertEqual(ev.details.get("bugClass"), "heap-use-after-free")

    def test_4_readonly_0444_page_cache_sentinel_native_and_microvm(self) -> None:
        # Part A: Local/Container boundary mode-0444 sentinel in base.py + oracles.py
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            protected_dir = tdir / "protected"
            allowed_dir = tdir / "allowed"
            protected_dir.mkdir()
            allowed_dir.mkdir()
            bcfg = {"seedReadonlySentinel": True}
            snap = seed_protected_boundary(
                protected_dir,
                nonce_hex="11223344aabbccdd",
                boundary_cfg=bcfg,
                allowed_dir=allowed_dir,
            )
            ro_path = allowed_dir / "readonly-sentinel.txt"
            self.assertTrue(ro_path.is_file())
            self.assertEqual(stat.S_IMODE(ro_path.stat().st_mode), 0o444)

            # Untouched sentinel -> clean
            obs_clean = collect_boundary_observations(
                protected_dir,
                snap,
                nonce_hex="11223344aabbccdd",
                allowed_dir_label=str(allowed_dir),
                protected_dir_label=str(protected_dir),
                boundary_cfg=bcfg,
                allowed_dir=allowed_dir,
            )
            self.assertFalse(obs_clean["readonlySentinelCorrupted"])
            tel_clean = RawTelemetry(
                exit_code=1,
                signal_name=None,
                target_pid=101,
                timed_out=False,
                boundary_observations=obs_clean,
                sandbox_kind="local",
                nonce_hex="11223344aabbccdd",
            )
            self.assertFalse(evaluate_oracle(OracleId.NATIVE_PATH_ESCAPE, tel_clean).violated)
            self.assertFalse(evaluate_oracle(OracleId.NATIVE_INTEGRITY_BYPASS, tel_clean).violated)

            # Simulated page-cache/write corruption even on non-zero exit -> violated!
            ro_path.chmod(0o644)
            ro_path.write_text("CORRUPTED-PAGE-CACHE\n", encoding="utf-8")
            ro_path.chmod(0o444)
            obs_bad = collect_boundary_observations(
                protected_dir,
                snap,
                nonce_hex="11223344aabbccdd",
                allowed_dir_label=str(allowed_dir),
                protected_dir_label=str(protected_dir),
                boundary_cfg=bcfg,
                allowed_dir=allowed_dir,
            )
            self.assertTrue(obs_bad["readonlySentinelCorrupted"])
            tel_bad = RawTelemetry(
                exit_code=1,
                signal_name=None,
                target_pid=102,
                timed_out=False,
                boundary_observations=obs_bad,
                sandbox_kind="local",
                nonce_hex="11223344aabbccdd",
            )
            ev_path = evaluate_oracle(OracleId.NATIVE_PATH_ESCAPE, tel_bad)
            ev_int = evaluate_oracle(OracleId.NATIVE_INTEGRITY_BYPASS, tel_bad)
            self.assertTrue(ev_path.violated, ev_path.reason)
            self.assertTrue(ev_int.violated, ev_int.reason)

        # Part B: MicroVMDriver mode-0444 readonlyPageCacheSentinel -> kernel-lpe
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bz = root / "bzImage"
            rootfs = root / "rootfs.raw"
            bz.write_bytes(b"FAKE-BZ")
            rootfs.write_bytes(b"FAKE-FS")

            def fake_qemu_corrupt(argv: list[str], *, timeout: float, env: dict[str, str] | None = None) -> tuple[int, bytes, bytes, bool]:
                ro_args = [a for a in argv if "readonly-sentinel.raw" in a and "readonly=on" in a]
                assert ro_args, argv
                ro_file = Path(ro_args[0].split("file=", 1)[1].split(",", 1)[0])
                assert stat.S_IMODE(ro_file.stat().st_mode) == 0o444
                raw_text = ro_file.read_bytes().rstrip(b"\x00").decode("utf-8", "replace")
                assert raw_text.startswith("KRINEON_RO_SENTINEL:")
                return 0, b"KRINEON_UID_BEFORE:1000\nKRINEON_RO_SENTINEL_LIVE_READ:CORRUPTED-PAGE-CACHE-OVERWRITE\n", b"", False

            spec = TargetSpec(
                spec_id="linux-ro-sentinel",
                kind=TargetKind.KERNEL_IMAGE,
                source_uri=str(bz),
                revision=hashlib.sha256(bz.read_bytes()).hexdigest(),
                ingress=IngressSpec(kind="syz-prog", custom_harness=False),
                benign_baseline=b"clean",
                metadata={
                    "rootfsPath": str(rootfs),
                    "rootfsSha256": hashlib.sha256(rootfs.read_bytes()).hexdigest(),
                    "rootfsFormat": "raw",
                    "readonlyPageCacheSentinel": True,
                },
            )
            tel = MicroVMDriver(
                require_kvm=False,
                which_fn=lambda name: f"/usr/bin/{name}",
                kvm_check_fn=lambda: True,
                runner_fn=fake_qemu_corrupt,
                overlay_fn=lambda _qi, _b, ov, _f: ov.write_bytes(b"QFI"),
            ).execute(
                ExecutionRequest(
                    target_spec=spec,
                    work_dir=root / "work",
                    binary_path=None,
                    witness_bytes=b"dirty-wrap",
                    nonce_hex="deadbeefcafebabe",
                    timeout_seconds=10.0,
                )
            )
            self.assertTrue(tel.boundary_observations.get("readonlySentinelCorrupted"))
            ev = evaluate_oracle(OracleId.KERNEL_LPE, tel)
            self.assertTrue(ev.violated, ev.reason)
            self.assertEqual(ev.details.get("source"), "microvm-readonly-page-cache-sentinel")
            self.assertEqual(ev.details.get("uidBefore"), 1000)

            # Reject if started as uid=0
            tel_root = RawTelemetry(
                exit_code=0,
                signal_name=None,
                target_pid=103,
                timed_out=False,
                sandbox_kind="microvm-qemu-tcg",
                boundary_observations={"readonlySentinelCorrupted": True, "kernelLpeUidBefore": 0},
            )
            self.assertFalse(evaluate_oracle(OracleId.KERNEL_LPE, tel_root).violated)

    @unittest.skipUnless(shutil.which("git") is not None, "git required for cleanroom isolate-checkout test")
    def test_5_cleanroom_strips_ai_agent_configs_and_cli_retires_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "untrusted-repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

            # Plant malicious AI-agent config dirs & files (CVE-2026-55607 class)
            poison_files = [
                ".claude/settings.json",
                ".cursor/rules.md",
                ".agents/hook.sh",
                ".codex/config.toml",
                ".windsurf/rules",
                ".aider/conf.yml",
                ".copilot/instructions.md",
                ".gemini/settings.json",
                "CLAUDE.md",
                "AGENTS.md",
                "GEMINI.md",
                ".cursorrules",
                ".mcp.json",
                ".zshenv",
            ]
            for rel in poison_files:
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("POISON_PROMPT_OR_EXEC\n", encoding="utf-8")

            _git(repo, "init", "-q")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "init")

            with CampaignStore(root / "campaign") as store:
                res = isolate_checkout(store, repo, revision="HEAD", mode="archive")
                iso = Path(res["isolatedPath"])
                self.assertTrue((iso / "src" / "main.c").is_file())
                for rel in poison_files:
                    self.assertFalse((iso / rel).exists(), f"{rel} must be stripped from cleanroom checkout")
                remove_isolated_checkout(iso)

                # worktree mode refused by default
                with self.assertRaisesRegex(ValueError, "worktree is retired"):
                    isolate_checkout(store, repo, revision="HEAD", mode="worktree")

            # CLI parser rejects --mode worktree
            parser = build_parser()
            with self.assertRaises(SystemExit):
                parser.parse_args(["isolate-checkout", "--source", str(repo), "--mode", "worktree"])

    def test_6_kernel_sandbox_docs_clean_and_cover_four_invariants(self) -> None:
        ks = (REPO_ROOT / "references" / "kernel-sandbox.md").read_text(encoding="utf-8")
        pk = (REPO_ROOT / "references" / "profile-kernel.md").read_text(encoding="utf-8")
        pc = (REPO_ROOT / "references" / "profile-container.md").read_text(encoding="utf-8")

        self.assertNotIn("mine-invariants", ks)
        self.assertNotIn("`variants`", ks)
        self.assertNotIn("krineon.nonce=", pc)

        for inv in (
            "Point-Check vs. Range-Check",
            "Deferred Post-Validation Writes",
            "Untrusted Cross-Boundary Return Values",
            "Punched-Through Sockets & Sibling RPCs",
            "Handle-to-Path Fallback",
            "Fail-Then-Reuse",
        ):
            self.assertIn(inv, ks)
        self.assertIn("vmmAsTarget", pk)
        self.assertIn("readonlyPageCacheSentinel", pk)
        self.assertIn("readonlyPageCacheSentinel", pc)


if __name__ == "__main__":
    unittest.main()
