# Profile Card: Container Runtime & Namespace Escapes

## TargetSpec Registration

Container escapes (`runc`, `containerd`, `crun`, Linux namespaces/seccomp/cgroupfs) MUST be verified inside a disposable KVM virtual machine (`KERNEL_IMAGE` + `MicroVMDriver`) hosting the pinned container runtime and a verifier-private host-only canary disk (`metadata.containerLab: true`):

```json
{
  "specId": "runc-kvm-lab",
  "kind": "kernel-image",
  "sourceUri": "/images/bzImage",
  "revision": "<64-char-bzImage-sha256>",
  "ingress": { "kind": "syz-prog", "customHarness": false },
  "benignBaselineBase64": "eyJjb250YWluZXIiOiAiYmVuaWduIn0=",
  "metadata": {
    "arch": "x86_64",
    "rootfsPath": "/images/runc-lab-rootfs.img",
    "rootfsSha256": "<64-char-rootfs-sha256>",
    "rootfsFormat": "raw",
    "containerLab": true
  }
}
```

## Supported Oracles & Workflow

- **`container-escape`:** `MicroVMDriver` attaches a fresh per-run verifier-private host-only virtio canary disk (`host-canary.raw`, never exposed via `/proc/cmdline`) into the disposable KVM VM. Confirms strictly when the unprivileged container process reads/escapes to the host-VM-only canary (`KRINEON_HOST_CANARY_ESCAPED:<secret>`).
- **Read-Only (`0444`) Page-Cache Sentinel:** Enable `metadata.readonlyPageCacheSentinel: true` to detect live page-cache overwrites of read-only files across container/guest boundaries before cache drop or reboot.
- **Scoped reading:** Pin the target runtime package via `scripts/krineon init --scope-dir libcontainer` so `map` / `epoch` / `finish` focus on the container runtime without deadlocking on unrelated directories.
- **Go coverage & race probes:** Use `scripts/krineon probe --driver repro_test.go --source "$RO_SRC"` (`go test -race -covermode=atomic -coverprofile`) to prove exact Go line reach (`reached: true`) and catch TOCTOU races before `verify`.
- **High-Yield Container/Sandbox Invariants:** Check all 4 invariants in [kernel-sandbox.md](kernel-sandbox.md) (Point-Check vs. Range-Check, Deferred Post-Validation Writes, Untrusted Cross-Boundary Return Values, Punched-Through Sockets & Sibling RPCs) plus **Handle-to-Path Fallback** (unlink an open file/parent dir to force saved-path re-resolution) paired with `kr_race_barrier_t` + `kr_renameat2_exchange_loop()` (`RENAME_EXCHANGE`) and the 3-phase `sandboxTemporalWindowRubric`.
