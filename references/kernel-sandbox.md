# Kernel and sandbox campaigns

Registration and commands are in [profile-kernel.md](profile-kernel.md) and [profile-container.md](profile-container.md).
The MicroVM driver boots a pinned image in QEMU with a throwaway CoW overlay and no network, attaches the witness as a
read-only virtio disk, and reads verifier-private canary/sanitizer channels alongside the serial console.

## Before the first run

- Pin the kernel image, root filesystem, and config (or hypervisor VMM binary via `metadata.vmmBinary` + `vmmAsTarget: true`) by SHA-256 hash. Use KASAN/KCSAN for guest kernels or ASan/UBSan builds for VMM targets (QEMU, Firecracker, Cloud-Hypervisor, Dragonball).
- `scripts/krineon --compact doctor` checks for QEMU, `qemu-img`, and `/dev/kvm`. Without them the result is `not-verified`.
- Never put verifier secrets on `-append` (`/proc/cmdline`); `MicroVMDriver` delivers secrets strictly via read-only virtio disks (`metadata.containerLab` / `metadata.lpeLab` / `metadata.readonlyPageCacheSentinel`).

## Research methodology & `krineon_fuzz.h` primitives

- Map the pinned subsystem via `scripts/krineon map status --source "$RO_SRC"` and `scripts/krineon cpg query`, then measure exact guest line reach via `scripts/krineon probe --microvm-spec <SPEC> --vmlinux <VMLINUX> --driver <REPRO> --source "$RO_SRC"`.
- **Fail-Then-Reuse Rollback Auditing:** A clean `-EINVAL` or error return on setup, map, reset, or OOM/IO-fault paths NEVER proves safety. Execute `[1. trigger late error/reset -> 2. free/close -> 3. reallocate & access surviving handle/VMA/rmap/queue]` and check `/proc/self/fd` + `/proc/self/maps` via `kr_snapshot_fds_and_vmas()` / `kr_assert_rollback_clean()` in `krineon_fuzz.h` before closing with `--rollback-reuse-verified`.
- **Spin-Barrier & Atomic Symlink-Swap Races:** For external daemon or kernel-thread races (`virtio-fs`, `runc`, `gVisor`, `unix_gc`), use `kr_race_barrier_t` (lock-free 2–8 thread spin-barrier) and `kr_renameat2_exchange_loop()` (Linux `RENAME_EXCHANGE` atomic path/symlink swap).
- **Handle-to-Path Fallback:** Delete an open file or its parent directory to force a filesystem server/proxy off safe inode/FD lookup onto re-resolving a saved path string while racing a symlink swap.
- **Unzeroed-Pool Canary Check:** Use `KR_ASSERT_POOL_ZEROED(ptr, len, canary)` in `krineon_fuzz.h` after reallocating slab/arena/pool objects to catch stale kernel/VMM memory leaks.
- **Read-Only (`0444`) Page-Cache Corruption Sentinel:** Enable `metadata.readonlyPageCacheSentinel: true` (or `metadata.boundary.seedReadonlySentinel: true` on native drivers) to detect live page-cache overwrites of read-only files before cache drop/reboot.

## Four High-Yield Sandbox & Hypervisor Invariants

Audit every kernel, container runtime, sandbox, and VMM subsystem against these four recurring bug classes:

1. **Point-Check vs. Range-Check:** Boundary validation checks only the start address or first byte (e.g., `get_host_address(gpa)` verifying 1 byte) while the subsequent DMA/memcpy/scatter-gather operation spans `len` bytes across a page or memory-region boundary.
2. **Deferred Post-Validation Writes:** A descriptor, `iovec`, ring entry, or path is validated once, then written or re-read asynchronously after the lock drops or from guest-shared memory (double-fetch / TOCTOU).
3. **Untrusted Cross-Boundary Return Values:** A host/hypervisor or privileged helper trusts lengths, offsets, status codes, or handle IDs returned by an untrusted guest, plugin, or peer without re-clamping against host buffer bounds.
4. **Punched-Through Sockets & Sibling RPCs:** Isolation blocks primary syscalls or files, but leaves a shared Unix socket, vsock, netlink family, debug/stats ioctl, or sibling RPC endpoint reachable that mutates host state or drops UID/namespace separation.

## Judging a result

- `scripts/krineon verify --spec-id <SPEC> --oracle kasan-splat --witness <FILE>` or `--oracle kcsan-race` confirms a guest fault; `--oracle asan-fault` on a `vmmAsTarget: true` spec captures the hypervisor process's own verifier-private ASan log; `--oracle kernel-lpe` / `--oracle container-escape` confirms privilege escalation or host-canary escape.
- State who can reach it: which capabilities, namespaces, and devices an ordinary container or user has.
- Races need a rate: `--repetitions 20 --min-violations 3`.
- Give the patch with `--patch` when `metadata.kernelSourceDir` and `buildCommand` are set.
