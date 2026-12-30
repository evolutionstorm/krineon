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

- **`container-escape`:** `MicroVMDriver` injects a fresh per-run nonce (`krineon.nonce=<nonce>`) and read-only host canary drive into the disposable KVM VM. Confirms strictly when the unprivileged container process reads/escapes to the host-VM-only canary (`KRINEON_HOST_CANARY_ESCAPED:<nonce>`).
- **Scoped reading:** Pin the target runtime package via `scripts/krineon init --scope-dir libcontainer` so `map` / `epoch` / `finish` focus on the container runtime without deadlocking on unrelated directories.
- **Go coverage & race probes:** Use `scripts/krineon probe --driver repro_test.go --source "$RO_SRC"` (`go test -race -covermode=atomic -coverprofile`) to prove exact Go line reach (`reached: true`) and catch TOCTOU races before `verify`.
