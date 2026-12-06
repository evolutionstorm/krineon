# Profile Card: Linux Kernel MicroVM

## TargetSpec Registration

Pin exact SHA-256 digests of the kernel image (`bzImage` / `Image`) and base rootfs/initrd. Optionally set `metadata.kernelSourceDir`, `buildCommand`, and `testCommand` to verify kernel patches:

```json
{
  "specId": "linux-net-vm",
  "kind": "kernel-image",
  "sourceUri": "/images/bzImage",
  "revision": "<64-char-bzImage-sha256>",
  "ingress": { "kind": "syz-prog", "customHarness": false },
  "benignBaselineBase64": "c3l6LWJlbmlnbg==",
  "metadata": {
    "arch": "x86_64",
    "rootfsPath": "/images/rootfs.img",
    "rootfsSha256": "<64-char-rootfs-sha256>",
    "rootfsFormat": "raw"
  }
}
```

## Hermetic Guarantees (`MicroVMDriver`)

- **Offline only:** Hardcoded `-net none`, `-nographic`, `-no-reboot`, `-monitor none`.
- **Ephemeral overlay:** Each run boots a fresh CoW `qcow2` overlay; base rootfs is never modified.
- **Read-only witness disk:** Pure-data witness bytes attach via read-only virtio block device.
- **Fail-closed:** Missing QEMU, `qemu-img`, or `/dev/kvm` raises `SandboxUnavailableError` (`not-verified`).
- **Oracles:** `kasan-splat` and `kcsan-race` parsed strictly from serial console telemetry.

## Workflow

1. Register pinned kernel `TargetSpec`.
2. Verify witness via `krineon verify --spec-id linux-net-vm --oracle kasan-splat --witness repro.bin [--patch fix.patch]`.
3. Export verified receipts with `krineon export`.
