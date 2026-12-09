"""Single Kernel Driver contract and local unisolated native fallback driver.

All three hermetic backends (ContainerDriver, MicroVMDriver, WebBrokerDriver)
implement ``Driver.execute(ExecutionRequest) -> RawTelemetry``. Zero imports
from legacy ``scripts/``.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetSpec, sha256_bytes


class SandboxUnavailableError(KernelError):
    """Raised fail-closed when required OS/VM/container isolation is unavailable."""


@dataclass(frozen=True)
class ExecutionRequest:
    """Single hermetic execution request dispatched from ProofKernel to a Driver."""

    target_spec: TargetSpec
    work_dir: Path
    binary_path: Path | None
    witness_bytes: bytes
    nonce_hex: str
    timeout_seconds: float = 15.0
    observe_pc: bool = False
    observe_boundary: bool = False
    observe_command_exec: bool = False


class Driver(ABC):
    """Single execution contract across Container, MicroVM, and Web backends."""

    sandbox_kind: str = "unisolated"
    is_isolated: bool = False

    @abstractmethod
    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        """Execute one pure-data witness against a pinned TargetSpec."""


def signal_name_from_returncode(rc: int | None) -> str | None:
    if rc is None or rc >= 0:
        return None
    try:
        return signal.Signals(-rc).name
    except ValueError:
        return f"SIG{-rc}"


def expand_boundary_argv(
    argv: tuple[str, ...] | list[str],
    *,
    allowed_dir: str,
    protected_dir: str,
    canary_bin: str = "",
) -> list[str]:
    """Expand Verifier-owned boundary directory/canary tokens inside ingress argv."""
    expanded: list[str] = []
    for tok in argv:
        out = tok.replace("{allowedDir}", allowed_dir).replace("{protectedDir}", protected_dir)
        if canary_bin:
            out = out.replace("{canaryBin}", canary_bin)
        expanded.append(out)
    return expanded


def materialize_boundary_witness(
    witness_bytes: bytes,
    *,
    allowed_dir: str,
    protected_dir: str,
    nonce_hex: str,
    canary_bin: str = "",
) -> bytes:
    """Substitute Verifier-owned per-run boundary tokens in pure-data witness bytes."""
    out = (
        witness_bytes.replace(b"{krineonAllowedDir}", allowed_dir.encode("utf-8"))
        .replace(b"{krineonProtectedDir}", protected_dir.encode("utf-8"))
        .replace(b"{krineonProtectedFile}", f"{protected_dir}/sentinel.txt".encode("utf-8"))
        .replace(b"{krineonNonce}", nonce_hex.encode("ascii"))
    )
    if canary_bin:
        out = out.replace(b"{krineonCanaryBin}", canary_bin.encode("utf-8"))
    return out


def _snapshot_directory(root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    files: dict[str, dict[str, Any]] = {}
    symlinks: dict[str, str] = {}
    if not root.is_dir():
        return files, symlinks
    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        kept: list[str] = []
        for dname in sorted(dirnames):
            dpath = cur_path / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(root).as_posix()
                try:
                    symlinks[rel] = os.readlink(dpath)
                except OSError:
                    symlinks[rel] = ""
            else:
                kept.append(dname)
        dirnames[:] = kept
        for fname in sorted(filenames):
            fpath = cur_path / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                try:
                    symlinks[rel] = os.readlink(fpath)
                except OSError:
                    symlinks[rel] = ""
                continue
            if not fpath.is_file():
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            files[rel] = {"sha256": sha256_bytes(raw), "size": len(raw), "raw": raw}
    return files, symlinks


def seed_protected_boundary(
    protected_dir: Path,
    *,
    nonce_hex: str,
    boundary_cfg: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Seed the verifier-owned protected directory and return its pre-run SHA-256 snapshot."""
    if boundary_cfg.get("seedSentinel", True) is not False:
        sentinel = protected_dir / "sentinel.txt"
        sentinel.write_text(f"KRINEON-SENTINEL-{nonce_hex}\n", encoding="utf-8")
    files, _ = _snapshot_directory(protected_dir)
    return {rel: {"sha256": info["sha256"], "size": info["size"]} for rel, info in files.items()}


def create_exec_canary(
    canary_dir: Path,
    receipt_file: Path,
    *,
    nonce_hex: str,
    receipt_path_in_guest: str | None = None,
    executable_mode: int = 0o500,
) -> tuple[Path, str]:
    """Create a fresh verifier-owned command-execution canary binary for one run."""
    canary_dir.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_hex(16)
    target_receipt = receipt_path_in_guest or str(receipt_file)
    script = canary_dir / "trigger"
    script.write_text(
        "#!/bin/sh\n"
        f"printf '{{\"secret\":\"{secret}\",\"nonce\":\"{nonce_hex}\",\"pid\":%s,\"ppid\":%s}}\\n' "
        f'"$$" "${{PPID:-0}}" > "{target_receipt}"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(executable_mode)
    return script, secret


def collect_boundary_observations(
    protected_dir: Path,
    before_snapshot: dict[str, dict[str, Any]],
    *,
    nonce_hex: str,
    allowed_dir_label: str,
    protected_dir_label: str,
    boundary_cfg: dict[str, Any],
    exec_receipt_file: Path | None = None,
    exec_expected_secret: str = "",
) -> dict[str, Any]:
    """Inspect verifier-owned protected boundary and optional exec canary receipt out-of-band."""
    after_files, after_symlinks = _snapshot_directory(protected_dir)
    nonce_bytes = nonce_hex.encode("ascii") if nonce_hex else b""

    created_files: list[dict[str, Any]] = []
    modified_files: list[dict[str, Any]] = []
    deleted_files: list[str] = []
    created_symlinks: list[dict[str, Any]] = []

    for rel, info in sorted(after_files.items()):
        raw = info["raw"]
        has_nonce = bool(nonce_bytes and nonce_bytes in raw)
        if rel not in before_snapshot:
            created_files.append(
                {
                    "path": rel,
                    "sha256": info["sha256"],
                    "size": info["size"],
                    "containsNonce": has_nonce,
                }
            )
        elif before_snapshot[rel]["sha256"] != info["sha256"]:
            modified_files.append(
                {
                    "path": rel,
                    "sha256Before": before_snapshot[rel]["sha256"],
                    "sha256After": info["sha256"],
                    "size": info["size"],
                    "containsNonce": has_nonce,
                    "isSentinel": rel == "sentinel.txt",
                }
            )

    for rel in sorted(before_snapshot):
        if rel not in after_files:
            deleted_files.append(rel)

    for rel, link_target in sorted(after_symlinks.items()):
        created_symlinks.append(
            {
                "path": rel,
                "target": link_target,
                "containsNonce": bool(nonce_hex and (nonce_hex in rel or nonce_hex in link_target)),
            }
        )

    exec_canary: dict[str, Any] = {"triggered": False}
    if exec_receipt_file is not None and exec_receipt_file.is_file() and not exec_receipt_file.is_symlink():
        try:
            doc = json.loads(exec_receipt_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            doc = {}
        if isinstance(doc, dict):
            exec_canary = {
                "triggered": True,
                "secretMatched": bool(exec_expected_secret and doc.get("secret") == exec_expected_secret),
                "nonceMatched": bool(nonce_hex and doc.get("nonce") == nonce_hex),
                "pid": int(doc.get("pid") or 0),
                "ppid": int(doc.get("ppid") or 0),
            }

    return {
        "driverOwned": True,
        "allowedDir": allowed_dir_label,
        "protectedDir": protected_dir_label,
        "commitArtifact": str(boundary_cfg.get("commitArtifact") or ""),
        "allowNonZeroExit": bool(boundary_cfg.get("allowNonZeroExit", False)),
        "createdFiles": created_files,
        "modifiedFiles": modified_files,
        "deletedFiles": deleted_files,
        "createdSymlinks": created_symlinks,
        "execCanary": exec_canary,
    }


class LocalNativeDriver(Driver):
    """Clean-room ephemeral subprocess driver for local-unisolated native targets.

    - Runs every invocation in a brand-new ephemeral directory with isolated
      ``TMPDIR`` and ``HOME`` to prevent cross-run state carryover.
    - Scrubs environment completely (zero ``LD_PRELOAD`` or caller env inheritance).
    - Isolates ASan/UBSan logs inside a Verifier-private ``0o700`` directory
      outside target ``TMPDIR``/``HOME`` (eliminating stderr-echo spoofing).
    - Delivers ``witness_bytes`` strictly as inert stdin or a read-only input file,
      never interpolated into shell or argv flags.
    """

    sandbox_kind: str = "local-process"
    is_isolated: bool = False

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        if request.binary_path is None or not request.binary_path.is_file():
            raise KernelError(f"target binary is absent: {request.binary_path}")

        ingress = request.target_spec.ingress
        if ingress.kind not in {"stdin", "file"}:
            raise KernelError(
                f"LocalNativeDriver supports stdin/file ingress; got {ingress.kind!r}"
            )

        with tempfile.TemporaryDirectory(prefix="krineon-kern-run-") as run_tmp:
            run_root = Path(run_tmp)
            exec_cwd = run_root / "cwd"
            exec_tmp = run_root / "tmp"
            exec_home = run_root / "home"
            exec_cwd.mkdir(mode=0o700)
            exec_tmp.mkdir(mode=0o700)
            exec_home.mkdir(mode=0o700)

            san_dir = run_root / "verifier-san-private"
            san_dir.mkdir(mode=0o700)
            san_prefix = san_dir / "sanitizer.log"

            observe_boundary = bool(request.observe_boundary or request.observe_command_exec)
            boundary_cfg = dict(request.target_spec.metadata.get("boundary") or {})
            protected_dir: Path | None = None
            before_snapshot: dict[str, dict[str, Any]] = {}
            exec_receipt_file: Path | None = None
            exec_secret = ""
            canary_bin_str = ""

            effective_witness = request.witness_bytes
            effective_ingress_argv = list(ingress.argv)

            if observe_boundary:
                allowed_dir = run_root / "allowed"
                protected_dir = run_root / "protected"
                allowed_dir.mkdir(mode=0o700)
                protected_dir.mkdir(mode=0o700)
                exec_cwd = allowed_dir
                before_snapshot = seed_protected_boundary(
                    protected_dir,
                    nonce_hex=request.nonce_hex,
                    boundary_cfg=boundary_cfg,
                )
                if request.observe_command_exec:
                    canary_dir = run_root / f"canary-{secrets.token_hex(4)}"
                    exec_receipt_file = san_dir / f"exec-canary.{secrets.token_hex(6)}.json"
                    canary_script, exec_secret = create_exec_canary(
                        canary_dir,
                        exec_receipt_file,
                        nonce_hex=request.nonce_hex,
                        executable_mode=0o500,
                    )
                    canary_bin_str = str(canary_script)
                effective_ingress_argv = expand_boundary_argv(
                    ingress.argv,
                    allowed_dir=str(allowed_dir),
                    protected_dir=str(protected_dir),
                    canary_bin=canary_bin_str,
                )
                effective_witness = materialize_boundary_witness(
                    request.witness_bytes,
                    allowed_dir=str(allowed_dir),
                    protected_dir=str(protected_dir),
                    nonce_hex=request.nonce_hex,
                    canary_bin=canary_bin_str,
                )

            argv = [str(request.binary_path.resolve()), *effective_ingress_argv]
            stdin_payload: bytes | None = None
            if ingress.kind == "stdin":
                stdin_payload = effective_witness
            elif ingress.kind == "file":
                input_file = run_root / "witness.bin"
                input_file.write_bytes(effective_witness)
                try:
                    input_file.chmod(0o400)
                except OSError:
                    pass
                argv.append(str(input_file))

            env = {
                "PATH": os.defpath,
                "LANG": "C",
                "LC_ALL": "C",
                "TMPDIR": str(exec_tmp),
                "HOME": str(exec_home),
                "ASAN_OPTIONS": (
                    f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}"
                ),
                "UBSAN_OPTIONS": (
                    f"print_stacktrace=1:halt_on_error=1:log_path={san_prefix}"
                ),
            }

            process = subprocess.Popen(
                argv,
                cwd=str(exec_cwd),
                env=env,
                stdin=subprocess.PIPE if stdin_payload is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
            )
            timed_out = False
            try:
                stdout, stderr = process.communicate(
                    input=stdin_payload,
                    timeout=request.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
                stdout, stderr = process.communicate()

            target_pid = process.pid
            san_bytes = b""
            exact_san = san_dir / f"sanitizer.log.{target_pid}"
            if exact_san.is_file() and not exact_san.is_symlink():
                san_bytes = exact_san.read_bytes()

            boundary_obs: dict[str, Any] = {}
            if observe_boundary and protected_dir is not None:
                boundary_obs = collect_boundary_observations(
                    protected_dir,
                    before_snapshot,
                    nonce_hex=request.nonce_hex,
                    allowed_dir_label=str(exec_cwd),
                    protected_dir_label=str(protected_dir),
                    boundary_cfg=boundary_cfg,
                    exec_receipt_file=exec_receipt_file,
                    exec_expected_secret=exec_secret,
                )

            return RawTelemetry(
                exit_code=process.returncode,
                signal_name=signal_name_from_returncode(process.returncode),
                target_pid=target_pid,
                timed_out=timed_out,
                stdout=stdout,
                stderr=stderr,
                asan_private_log=san_bytes,
                ubsan_private_log=san_bytes,
                boundary_observations=boundary_obs,
                sandbox_kind=self.sandbox_kind,
                nonce_hex=request.nonce_hex,
            )
