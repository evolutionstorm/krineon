"""Phase 2 (5A) unit tests for offline QEMU/KVM MicroVMDriver."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.kernel import (
    ExecutionRequest,
    IngressSpec,
    KernelError,
    MicroVMDriver,
    OracleId,
    ProofKernel,
    SandboxUnavailableError,
    TargetKind,
    TargetSpec,
    VerdictStatus,
)
from krineon.kernel.spec import sha256_file


class MicroVMDriverTests(unittest.TestCase):
    def _create_pinned_images(self, root: Path) -> tuple[Path, str, Path, str]:
        bzimage = root / "bzImage"
        bzimage.write_bytes(b"MOCK-KERNEL-IMAGE-V1")
        rootfs = root / "rootfs.img"
        rootfs.write_bytes(b"MOCK-ROOTFS-BASE-IMAGE")
        return bzimage, sha256_file(bzimage), rootfs, sha256_file(rootfs)

    def test_enforces_offline_flags_overlay_isolation_and_kasan_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bzimage, ksha, rootfs, rsha = self._create_pinned_images(root)
            captured_cmds: list[list[str]] = []
            created_overlays: list[tuple[Path, Path]] = []

            def fake_overlay(_qimg: str, base_img: Path, overlay_path: Path, fmt: str) -> None:
                self.assertEqual(fmt, "raw")
                created_overlays.append((base_img, overlay_path))
                overlay_path.write_bytes(b"QCOW2-OVERLAY")

            def fake_qemu(argv: list[str], *, timeout: float):
                captured_cmds.append(list(argv))
                self.assertGreater(timeout, 0)
                witness_drive = [a for a in argv if "readonly=on" in a][0]
                witness_path = Path(witness_drive.split("file=", 1)[1].split(",", 1)[0])
                raw = witness_path.read_bytes().rstrip(b"\x00")
                if raw == b"case-fault":
                    serial = (
                        b"[   1.234567] BUG: KASAN: slab-use-after-free in demo_subsys_rx+0x24/0x80\n"
                        b"[   1.234800] Write of size 8 at addr ffff888001234000 by task worker/42\n"
                    )
                    return 1, serial, b"", False
                return 0, b"[   0.500000] guest boot healthy\n", b"", False

            driver = MicroVMDriver(
                require_kvm=True,
                which_fn=lambda name: f"/usr/bin/{name}",
                kvm_check_fn=lambda: True,
                runner_fn=fake_qemu,
                overlay_fn=fake_overlay,
            )
            kernel = ProofKernel(
                root / "state",
                drivers={TargetKind.KERNEL_IMAGE: driver},
            )
            spec = TargetSpec(
                spec_id="linux-demo-vm",
                kind=TargetKind.KERNEL_IMAGE,
                source_uri=str(bzimage),
                revision=ksha,
                ingress=IngressSpec(kind="syz-prog"),
                benign_baseline=b"case-benign",
                metadata={
                    "arch": "x86_64",
                    "rootfsPath": str(rootfs),
                    "rootfsSha256": rsha,
                    "rootfsFormat": "raw",
                },
            )
            kernel.registry.register(spec)
            receipt = kernel.verify(
                "linux-demo-vm",
                OracleId.KASAN_SPLAT,
                b"case-fault",
                repetitions=2,
                require_sandbox=True,
            )
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.to_dict())
            self.assertEqual(len(captured_cmds), 3)  # 1 baseline + 2 witness runs
            self.assertEqual(len(created_overlays), 3)
            for argv in captured_cmds:
                self.assertIn("-net", argv)
                self.assertEqual(argv[argv.index("-net") + 1], "none")
                self.assertIn("-no-reboot", argv)
                self.assertIn("-enable-kvm", argv)
            # Ephemeral overlays are removed after each run; base rootfs is untouched
            for _, overlay_path in created_overlays:
                self.assertFalse(overlay_path.exists())
            self.assertEqual(sha256_file(rootfs), rsha)

    def test_kernel_patch_rebuild_counterfactual_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bzimage, ksha, rootfs, rsha = self._create_pinned_images(root)
            ksrc = root / "kernel-src"
            ksrc.mkdir()
            (ksrc / "subsys.c").write_text("int subsys_mode(void) { return 0; }\n", encoding="utf-8")

            def fake_overlay(_qimg: str, _base: Path, overlay_path: Path, _fmt: str) -> None:
                overlay_path.write_bytes(b"QCOW2")

            def fake_qemu(argv: list[str], *, timeout: float):
                kpath = Path(argv[argv.index("-kernel") + 1])
                kbytes = kpath.read_bytes()
                witness_drive = [a for a in argv if "readonly=on" in a][0]
                raw = Path(witness_drive.split("file=", 1)[1].split(",", 1)[0]).read_bytes().rstrip(b"\x00")
                if raw == b"case-fault" and b"FIXED" not in kbytes:
                    return 1, b"[ 1.0 ] BUG: KASAN: slab-out-of-bounds in subsys_mode+0x8/0x20\n", b"", False
                return 0, b"[ 0.3 ] clean run\n", b"", False

            driver = MicroVMDriver(
                require_kvm=False,
                which_fn=lambda name: f"/usr/bin/{name}",
                kvm_check_fn=lambda: False,
                runner_fn=fake_qemu,
                overlay_fn=fake_overlay,
            )
            kernel = ProofKernel(root / "state", drivers={TargetKind.KERNEL_IMAGE: driver})
            spec = TargetSpec(
                spec_id="linux-patch-vm",
                kind=TargetKind.KERNEL_IMAGE,
                source_uri=str(bzimage),
                revision=ksha,
                ingress=IngressSpec(kind="syz-prog"),
                build_command=(
                    "sh",
                    "-c",
                    "grep -q 'return 1;' {src}/subsys.c && printf 'FIXED-KERNEL' > {out}/bzImage || printf 'UNFIXED' > {out}/bzImage",
                ),
                test_command=("sh", "-c", "grep -q 'subsys_mode' {src}/subsys.c"),
                benign_baseline=b"case-benign",
                metadata={
                    "rootfsPath": str(rootfs),
                    "rootfsSha256": rsha,
                    "kernelSourceDir": str(ksrc),
                },
            )
            kernel.registry.register(spec)
            fix_patch = (
                b"--- a/subsys.c\n+++ b/subsys.c\n"
                b"@@ -1 +1 @@\n"
                b"-int subsys_mode(void) { return 0; }\n"
                b"+int subsys_mode(void) { return 1; }\n"
            )
            receipt = kernel.verify(
                "linux-patch-vm",
                OracleId.KASAN_SPLAT,
                b"case-fault",
                patch_diff=fix_patch,
                repetitions=2,
                require_sandbox=True,
            )
            self.assertEqual(receipt.status, VerdictStatus.CONFIRMED, receipt.to_dict())
            self.assertTrue(receipt.differential_matrix["patch"]["pinnedTestsPassed"])
            self.assertFalse(receipt.differential_matrix["patch"]["witnessViolatedAfterPatch"])

    def test_fails_closed_on_missing_qemu_missing_kvm_or_digest_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bzimage, ksha, rootfs, rsha = self._create_pinned_images(root)
            spec = TargetSpec(
                spec_id="linux-fail-closed",
                kind=TargetKind.KERNEL_IMAGE,
                source_uri=str(bzimage),
                revision=ksha,
                ingress=IngressSpec(kind="syz-prog"),
                benign_baseline=b"ok",
                metadata={"rootfsPath": str(rootfs), "rootfsSha256": rsha},
            )
            req = ExecutionRequest(
                target_spec=spec,
                work_dir=root,
                binary_path=None,
                witness_bytes=b"ok",
                nonce_hex="aabbccdd",
            )
            no_qemu = MicroVMDriver(which_fn=lambda _n: None, kvm_check_fn=lambda: True)
            with self.assertRaises(SandboxUnavailableError):
                no_qemu.execute(req)

            no_kvm = MicroVMDriver(require_kvm=True, which_fn=lambda n: f"/usr/bin/{n}", kvm_check_fn=lambda: False)
            with self.assertRaises(SandboxUnavailableError):
                no_kvm.execute(req)

            # Mutated rootfs triggers digest mismatch
            rootfs.write_bytes(b"TAMPERED-ROOTFS")
            checked = MicroVMDriver(
                require_kvm=False,
                which_fn=lambda n: f"/usr/bin/{n}",
                kvm_check_fn=lambda: False,
            )
            with self.assertRaises(KernelError):
                checked.execute(req)


if __name__ == "__main__":
    unittest.main()
