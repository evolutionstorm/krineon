# Kernel sandbox campaigns

Use `scripts/runtime_plane.py kernel-prepare` and `kernel-run` for kernel work.
The plane requires a coordinator-signed recipe, an exact base-image hash, exact
QEMU tool hashes, KVM, a serial readiness marker, bounded resources, and
`network.mode=none`. It always creates and disposes a qcow2 overlay; never point
it at a mutable or valuable base image.

Host observers are limited to hash-bound `bpftrace` or `trace-cmd` programs.
Syzkaller runs must have a fixed duration and process count, and configs with
hub, dashboard, or email integration are rejected. A sanitizer report, panic,
or host-side policy effect is evidence, not automatically an escape.

Use `scripts/binary_layout_analysis.py` only after a primitive is verified.
Its offsets are relative to one hashed build and must not be treated as runtime
addresses without an independently observed coordinate.
