# Kernel and sandbox campaigns

Registration and commands are in [profile-kernel.md](profile-kernel.md). The Kernel driver boots a pinned image in QEMU with a
throwaway disk and no network, attaches the witness as a read-only disk and reads only the serial console.

## Before the first run

- Pin the kernel image, root filesystem and config by hash. Use a build with KASAN, and KCSAN for data races.
- `scripts/krineon --compact doctor` checks for QEMU, `qemu-img` and `/dev/kvm`. Without them the result is `not-verified`.
- The guest must read the witness disk, run it and print faults to the serial console.

## Finding candidates

No command runs syzkaller for you. If you run it yourself, use a disposable machine, no network, a fixed time and process count, and
no hub, dashboard or email settings. Bring the smallest program back as a witness.
`variants` and `mine-invariants` work on kernel source and point at missing checks and ignored results.

## Judging a result

- `verify --oracle kasan-splat` or `kcsan-race` confirms a fault in the guest. A fault is not an escape.
- State who can reach it: which capabilities, namespaces and devices an ordinary container or user has.
- Races need a rate: `--repetitions 20 --min-violations 3`.
- `scripts/krineon tool binary_layout_analysis --help` reads offsets from one hashed build. They are not runtime addresses.
- Give the patch with `--patch` when `metadata.kernelSourceDir` and `buildCommand` are set.
