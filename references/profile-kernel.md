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
- **Oracles:** `kasan-splat`, `kcsan-race`, `kernel-lpe` (unprivileged `uid!=0` -> verifier-private root-only virtio canary OR `metadata.readonlyPageCacheSentinel: true` mode-`0444` page-cache corruption sentinel), `container-escape` (unprivileged container -> host-VM virtio canary), and `asan-fault` / `ubsan-fault` in **VMM-as-Target** mode.
- **VMM-as-Target Sanitizer Capture:** Set `metadata.vmmBinary` (optional `vmmSha256`) and `metadata.vmmAsTarget: true` to test ASan/UBSan builds of QEMU, Firecracker, Cloud-Hypervisor, or Dragonball: `MicroVMDriver` attaches verifier-private `ASAN_OPTIONS=log_path=...` and `UBSAN_OPTIONS=log_path=...` to the VMM process itself. Optional `metadata.nestedKvm: true` adds `-cpu host,+vmx` / `+svm` inside an outer disposable KVM host for nested shadow-MMU paths.
- **Scoped mapping & `kcov` probes:** Pin subsystems via `scripts/krineon init --scope-dir io_uring` and measure guest kernel line reach via `scripts/krineon probe --microvm-spec linux-net-vm --vmlinux /images/vmlinux --driver repro.bin --source "$RO_SRC"`.
- **Sandbox/Hypervisor Invariants & Rollback/Race Primitives:** See [kernel-sandbox.md](kernel-sandbox.md) for the 4 High-Yield Invariants (Point-Check vs. Range-Check, Deferred Post-Validation Writes, Untrusted Cross-Boundary Return Values, Punched-Through Sockets & Sibling RPCs), Fail-Then-Reuse Rollback Auditing (`kr_snapshot_fds_and_vmas` / `kr_assert_rollback_clean`), and `kr_race_barrier_t` / `kr_renameat2_exchange_loop` / `KR_ASSERT_POOL_ZEROED` in `krineon_fuzz.h`.

## Workflow

1. Register pinned kernel or VMM `TargetSpec`.
2. Verify witness via `scripts/krineon verify --spec-id linux-net-vm --oracle kasan-splat --witness repro.bin` (add `--patch fix.patch` when testing a fix).
3. Export verified receipts with `scripts/krineon export`.
