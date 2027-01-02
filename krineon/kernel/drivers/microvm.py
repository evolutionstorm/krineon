"""Offline QEMU/KVM MicroVMDriver absorbing Phase 5A kernel verification.

Enforces:
  - Pinned kernel image (bzImage/Image) + pinned rootfs/initrd SHA-256 verification
  - Disposable per-run CoW qcow2 overlay (never boots or mutates base rootfs)
  - Hardcoded ``-net none``, ``-nographic``, ``-no-reboot``, ``-monitor none``
  - Strict memory, vCPU, and timeout process-group SIGKILL caps
  - Pure-data witness (``syz-prog`` / binary reproducer) attached read-only via
    ephemeral virtio raw drive — never arbitrary QEMU flags
  - Serial console output piped directly into ``RawTelemetry.vm_serial_log`` for
    KASAN/KMSAN/KCSAN/UBSAN/BUG splat extraction
  - Fail-closed ``SandboxUnavailableError`` whenever QEMU or KVM is absent.
"""

from __future__ import annotations

import inspect
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from krineon.kernel.drivers.base import (
    Driver,
    ExecutionRequest,
    SandboxUnavailableError,
    signal_name_from_returncode,
)
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, SHA256_RE, TargetKind, sha256_file

_ARCH_TO_QEMU = {
    "x86_64": ("qemu-system-x86_64", "console=ttyS0"),
    "arm64": ("qemu-system-aarch64", "console=ttyAMA0"),
}


def _default_kvm_available() -> bool:
    kvm = Path("/dev/kvm")
    return kvm.exists() and os.access(kvm, os.R_OK | os.W_OK)


def _default_qemu_runner(
    argv: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
) -> tuple[int | None, bytes, bytes, bool]:
    proc = subprocess.Popen(
        argv,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        out, err = proc.communicate()
    return proc.returncode, out, err, timed_out


def _default_create_overlay(
    qemu_img_bin: str,
    base_image: Path,
    overlay_path: Path,
    backing_format: str,
) -> None:
    completed = subprocess.run(
        [
            qemu_img_bin,
            "create",
            "-f",
            "qcow2",
            "-F",
            backing_format,
            "-b",
            str(base_image.resolve()),
            str(overlay_path),
        ],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        diag = (completed.stderr or completed.stdout).decode("utf-8", "replace")[-500:]
        raise KernelError(f"failed to create disposable qcow2 overlay: {diag.strip()}")


class MicroVMDriver(Driver):
    """Disposable offline QEMU/KVM kernel execution driver (Phase 5A)."""

    sandbox_kind: str = "microvm-kvm"
    is_isolated: bool = True

    def __init__(
        self,
        *,
        require_kvm: bool = True,
        memory_mb: int = 512,
        cpus: int = 2,
        which_fn: Callable[[str], str | None] = shutil.which,
        kvm_check_fn: Callable[[], bool] = _default_kvm_available,
        runner_fn: Callable[..., tuple[int | None, bytes, bytes, bool]] = _default_qemu_runner,
        overlay_fn: Callable[[str, Path, Path, str], None] = _default_create_overlay,
    ) -> None:
        if not 64 <= memory_mb <= 4096:
            raise KernelError("MicroVMDriver memory_mb must be between 64 and 4096")
        if not 1 <= cpus <= 8:
            raise KernelError("MicroVMDriver cpus must be between 1 and 8")
        self.require_kvm = require_kvm
        self.memory_mb = memory_mb
        self.cpus = cpus
        self._which = which_fn
        self._kvm_available = kvm_check_fn
        self._runner = runner_fn
        self._create_overlay = overlay_fn

    def _verify_pinned_file(self, raw_path: str, expected_sha256: str | None, label: str) -> Path:
        path = Path(raw_path).expanduser()
        if path.is_symlink():
            raise KernelError(f"MicroVM {label} may not be a symlink: {path}")
        resolved = path.resolve()
        if not resolved.is_file():
            raise KernelError(f"MicroVM {label} is absent: {resolved}")
        if expected_sha256 is not None:
            norm = expected_sha256.lower()
            if not SHA256_RE.fullmatch(norm):
                raise KernelError(f"MicroVM {label} sha256 is invalid: {expected_sha256!r}")
            actual = sha256_file(resolved)
            if actual != norm:
                raise KernelError(
                    f"MicroVM {label} sha256 mismatch: expected {norm}, actual {actual}"
                )
        return resolved

    def _build_witness_disk(self, witness_bytes: bytes, dest: Path) -> Path:
        # Pad witness payload to a 512-byte sector boundary inside a read-only raw image
        pad = (-len(witness_bytes)) % 512
        payload = witness_bytes + (b"\x00" * (pad if witness_bytes else 512))
        dest.write_bytes(payload)
        try:
            dest.chmod(0o400)
        except OSError:
            pass
        return dest

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        spec = request.target_spec
        if spec.kind != TargetKind.KERNEL_IMAGE:
            raise KernelError(f"MicroVMDriver requires KERNEL_IMAGE target; got {spec.kind.value!r}")

        arch = str(spec.metadata.get("arch") or "x86_64")
        if arch not in _ARCH_TO_QEMU:
            raise KernelError(f"unsupported MicroVM architecture: {arch!r}")
        qemu_name, console_arg = _ARCH_TO_QEMU[arch]

        vmm_as_target = bool(spec.metadata.get("vmmAsTarget") or spec.metadata.get("vmmBinary"))
        vmm_bin_raw = str(spec.metadata.get("vmmBinary") or "").strip()
        if vmm_bin_raw:
            qemu_bin = str(
                self._verify_pinned_file(
                    vmm_bin_raw,
                    str(spec.metadata["vmmSha256"]) if spec.metadata.get("vmmSha256") else None,
                    "vmmBinary",
                )
            )
        else:
            qemu_bin = self._which(qemu_name) or ""
        if not qemu_bin:
            raise SandboxUnavailableError(f"QEMU/VMM binary unavailable: {vmm_bin_raw or qemu_name}")

        kvm_ok = self._kvm_available()
        if self.require_kvm and not kvm_ok:
            raise SandboxUnavailableError("/dev/kvm is unavailable for MicroVMDriver")

        # Resolve pinned kernel image (or freshly rebuilt patched kernel image from ProofKernel)
        if request.binary_path is not None:
            kernel_path = self._verify_pinned_file(str(request.binary_path), None, "rebuilt-kernel")
        else:
            expected_kernel_sha = (
                str(spec.metadata["kernelSha256"])
                if spec.metadata.get("kernelSha256")
                else (spec.revision if SHA256_RE.fullmatch(spec.revision.lower()) else None)
            )
            kernel_path = self._verify_pinned_file(spec.source_uri, expected_kernel_sha, "kernel")

        rootfs_raw = spec.metadata.get("rootfsPath")
        initrd_raw = spec.metadata.get("initrdPath")
        if not rootfs_raw and not initrd_raw:
            raise KernelError("KERNEL_IMAGE TargetSpec requires metadata.rootfsPath or metadata.initrdPath")

        rootfs_base: Path | None = None
        if rootfs_raw:
            rootfs_base = self._verify_pinned_file(
                str(rootfs_raw),
                str(spec.metadata["rootfsSha256"]) if spec.metadata.get("rootfsSha256") else None,
                "rootfs",
            )
        initrd_path: Path | None = None
        if initrd_raw:
            initrd_path = self._verify_pinned_file(
                str(initrd_raw),
                str(spec.metadata["initrdSha256"]) if spec.metadata.get("initrdSha256") else None,
                "initrd",
            )

        with tempfile.TemporaryDirectory(prefix="krineon-microvm-") as tmp:
            tmp_root = Path(tmp)
            witness_disk = self._build_witness_disk(request.witness_bytes, tmp_root / "witness.raw")
            san_dir = tmp_root / "vmm-san-private"
            san_dir.mkdir(mode=0o700)
            san_prefix = san_dir / "sanitizer.log"

            cmd: list[str] = [
                qemu_bin,
                "-m",
                str(self.memory_mb),
                "-smp",
                str(self.cpus),
                "-net",
                "none",
                "-nographic",
                "-no-reboot",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-kernel",
                str(kernel_path),
                "-append",
                f"{console_arg} oops=panic panic_on_oops=1 panic=-1 nokaslr"
                + (" krineon.kcov=1" if spec.metadata.get("kcov") else ""),
            ]
            if kvm_ok:
                cmd.append("-enable-kvm")
            if arch == "arm64":
                cmd.extend(["-machine", "virt", "-cpu", "host" if kvm_ok else "cortex-a57"])
            elif spec.metadata.get("nestedKvm") and kvm_ok:
                vendor = str(spec.metadata.get("nestedKvmVendor") or "intel").strip().lower()
                ext = "+svm" if vendor == "amd" else "+vmx"
                cmd.extend(["-cpu", f"host,{ext}"])

            if initrd_path is not None:
                # Copy initramfs ephemerally so base initrd is never touched
                ephemeral_initrd = tmp_root / "initrd.img"
                shutil.copyfile(initrd_path, ephemeral_initrd)
                cmd.extend(["-initrd", str(ephemeral_initrd)])

            if rootfs_base is not None:
                qemu_img = self._which("qemu-img")
                if not qemu_img:
                    raise SandboxUnavailableError("qemu-img is required for disposable rootfs overlays")
                backing_fmt = str(spec.metadata.get("rootfsFormat") or "raw")
                if backing_fmt not in {"raw", "qcow2"}:
                    raise KernelError(f"unsupported rootfsFormat: {backing_fmt!r}")
                overlay = tmp_root / "rootfs-overlay.qcow2"
                self._create_overlay(qemu_img, rootfs_base, overlay, backing_fmt)
                cmd.extend(
                    [
                        "-drive",
                        f"file={overlay},format=qcow2,if=virtio,cache=unsafe",
                    ]
                )

            # Attach inert witness bytes read-only via dedicated virtio block device
            cmd.extend(
                [
                    "-drive",
                    f"file={witness_disk},format=raw,if=virtio,readonly=on",
                ]
            )

            # Attach verifier-private host-only canary disk for container-escape / kernel-lpe oracles.
            # Security invariant (v2.6.1 P0-1): the secret lives ONLY inside host-canary.raw (0400 root:root
            # or unmounted host-VM virtio drive) and is NEVER placed on kernel `-append` (/proc/cmdline).
            host_canary_secret = ""
            if spec.metadata.get("hostCanary") or spec.metadata.get("containerLab") or spec.metadata.get("lpeLab"):
                host_canary_secret = secrets.token_hex(16)
                host_canary_disk = self._build_witness_disk(
                    f"KRINEON_HOST_CANARY:{host_canary_secret}\n".encode("utf-8"),
                    tmp_root / "host-canary.raw",
                )
                cmd.extend(
                    [
                        "-drive",
                        f"file={host_canary_disk},format=raw,if=virtio,readonly=on",
                    ]
                )

            # v3.1 Upgrade #4: Optional mode-0444 read-only page-cache corruption sentinel (Dirty Cow/Pipe/Wrap)
            ro_sentinel_secret = ""
            if spec.metadata.get("readonlyPageCacheSentinel"):
                ro_sentinel_secret = secrets.token_hex(12)
                ro_disk = self._build_witness_disk(
                    f"KRINEON_RO_SENTINEL:{ro_sentinel_secret}\n".encode("utf-8"),
                    tmp_root / "readonly-sentinel.raw",
                )
                try:
                    ro_disk.chmod(0o444)
                except OSError:
                    pass
                cmd.extend(
                    [
                        "-drive",
                        f"file={ro_disk},format=raw,if=virtio,readonly=on",
                    ]
                )

            # v3.1 Upgrade #3: VMM-as-target ASan/UBSan log capture (QEMU/Firecracker/Dragonball virtio/MMIO bugs)
            runner_kwargs: dict[str, object] = {"timeout": request.timeout_seconds}
            if vmm_as_target:
                vmm_env = dict(os.environ)
                vmm_env.update(
                    {
                        "ASAN_OPTIONS": f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}",
                        "UBSAN_OPTIONS": f"print_stacktrace=1:halt_on_error=1:log_path={san_prefix}",
                    }
                )
                sig = inspect.signature(self._runner)
                if "env" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    runner_kwargs["env"] = vmm_env

            rc, serial_stdout, qemu_stderr, timed_out = self._runner(cmd, **runner_kwargs)

            vmm_san_bytes = b""
            if vmm_as_target:
                chunks: list[bytes] = []
                for p in sorted(san_dir.glob("sanitizer.log*")):
                    if p.is_file() and not p.is_symlink():
                        try:
                            chunks.append(p.read_bytes())
                        except OSError:
                            pass
                vmm_san_bytes = b"\n".join(c for c in chunks if c)

            serial_txt = serial_stdout.decode("utf-8", "replace")
            boundary_obs: dict[str, object] = {}
            if vmm_as_target:
                boundary_obs["vmmAsTarget"] = True
                boundary_obs["vmmBinary"] = qemu_bin
                boundary_obs["nestedKvm"] = bool(spec.metadata.get("nestedKvm") and kvm_ok)
            if host_canary_secret:
                boundary_obs["hostCanarySecretSource"] = "virtio-disk-only"
                if f"KRINEON_HOST_CANARY_ESCAPED:{host_canary_secret}" in serial_txt:
                    boundary_obs["containerEscapeCanaryMatched"] = True
                if (
                    f"KRINEON_LPE_ROOT:{host_canary_secret}:uid=0" in serial_txt
                    or f"KRINEON_HOST_CANARY_READ:{host_canary_secret}" in serial_txt
                ):
                    boundary_obs["kernelLpeConfirmed"] = True
            if ro_sentinel_secret:
                boundary_obs["readonlyPageCacheSentinelChecked"] = True
                corrupted = f"KRINEON_RO_SENTINEL_CORRUPTED:{ro_sentinel_secret}" in serial_txt
                live_m = re.search(r"KRINEON_RO_SENTINEL_LIVE_READ:([^\r\n]+)", serial_txt)
                if live_m and f"KRINEON_RO_SENTINEL:{ro_sentinel_secret}" not in live_m.group(1):
                    corrupted = True
                if corrupted:
                    boundary_obs["readonlySentinelCorrupted"] = True
            uid_m = re.search(r"KRINEON_UID_BEFORE:(\d+)", serial_txt)
            if uid_m:
                boundary_obs["kernelLpeUidBefore"] = int(uid_m.group(1))

            clean_serial = serial_stdout
            if host_canary_secret:
                clean_serial = clean_serial.replace(host_canary_secret.encode("utf-8"), b"[REDACTED-HOST-CANARY]")
            if ro_sentinel_secret:
                clean_serial = clean_serial.replace(ro_sentinel_secret.encode("utf-8"), b"[REDACTED-RO-SENTINEL]")

            return RawTelemetry(
                exit_code=rc,
                signal_name=signal_name_from_returncode(rc),
                target_pid=0,
                timed_out=timed_out,
                stdout=b"",
                stderr=qemu_stderr,
                asan_private_log=vmm_san_bytes,
                ubsan_private_log=vmm_san_bytes,
                vm_serial_log=clean_serial,
                boundary_observations=boundary_obs,
                sandbox_kind="microvm-kvm" if kvm_ok else "microvm-tcg",
                nonce_hex=request.nonce_hex,
            )
