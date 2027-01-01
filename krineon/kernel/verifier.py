"""Clean-room Proof Kernel: Check(TargetSpec, OracleId, WitnessBlob, PatchBlob?).

Zero imports from legacy ``scripts/``. Implements the Proof-Carrying Hermetic
Derivation contract:
  - Resolves TargetSpecs exclusively from the Verifier-owned TargetSpecRegistry
  - Enforces fail-closed sandbox policy (KRINEON_SANDBOX=require)
  - Runs identical stock ingress across benign baseline and N fresh-nonce witness runs
  - Verifies optional path-confined PatchDiff against pinned immutable upstream tests
  - Persists raw telemetry in a single CAS blob store
  - Signs verdicts ONLY inside an isolated trust boundary; honestly leaves
    local-unisolated receipts unsigned with explicit trustBoundary labeling.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import os
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from krineon.kernel.crypto import KeyVault
from krineon.kernel.drivers import (
    ContainerDriver,
    Driver,
    ElectronDriver,
    ExecutionRequest,
    LocalNativeDriver,
    MicroVMDriver,
    SandboxUnavailableError,
    PrincipalVault,
    WebBrokerDriver,
)
from krineon.kernel.exclusions import check_finding_exclusions, format_rejection_summary
from krineon.kernel.oracles import OracleEvaluation, RawTelemetry, evaluate_oracle
from krineon.kernel.patch import PatchError, apply_confined_diff
from krineon.kernel.spec import (
    ALLOWED_BUILD_ENV_KEYS,
    MAX_INTERMITTENT_RUNS,
    ChainDerivation,
    Derivation,
    KernelError,
    OracleId,
    ProofTier,
    TargetKind,
    TargetSpec,
    TargetSpecRegistry,
    sha256_bytes,
    sha256_file,
    validate_build_env,
    validate_control_env,
)


class VerdictStatus(str, Enum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    NOT_VERIFIED = "not-verified"


class TrustBoundary(str, Enum):
    ISOLATED_VERIFIER = "isolated-verifier"
    LOCAL_UNISOLATED = "local-unisolated"


def runs_to_exclude(rate: float, *, residual: float = 0.01) -> int:
    """Clean runs needed before a bug firing at ``rate`` is absent with probability 1 - residual."""
    return 1 if rate >= 1.0 else math.ceil(math.log(residual) / math.log(1.0 - rate))


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


class KernelBlobStore:
    """Single content-addressed raw telemetry store inside Verifier state."""

    def __init__(self, blobs_root: Path) -> None:
        self.blobs_root = blobs_root.expanduser().resolve()
        self.blobs_root.mkdir(parents=True, exist_ok=True)
        try:
            self.blobs_root.chmod(0o700)
        except OSError:
            pass

    def put(self, data: bytes) -> str:
        digest = sha256_bytes(data)
        dest = self.blobs_root / "sha256" / digest[:2] / digest
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f".{digest}.{os.getpid()}.tmp")
            tmp.write_bytes(data)
            try:
                tmp.chmod(0o600)
            except OSError:
                pass
            os.replace(tmp, dest)
        return digest

    def get(self, digest: str) -> bytes:
        path = self.blobs_root / "sha256" / digest[:2] / digest
        return path.read_bytes()


@dataclass(frozen=True)
class VerdictReceipt:
    """Immutable receipt emitted by ProofKernel.verify()."""

    status: VerdictStatus
    reason: str
    derivation_sha256: str
    target_spec_id: str
    target_spec_sha256: str
    oracle_id: OracleId
    proof_tier: ProofTier
    trust_boundary: TrustBoundary
    differential_matrix: dict[str, Any]
    telemetry_blobs: dict[str, Any]
    created_at: str
    signature: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schemaVersion": 1,
            "producer": "krineon-proof-kernel",
            "status": self.status.value,
            "reason": self.reason,
            "derivationSha256": self.derivation_sha256,
            "targetSpecId": self.target_spec_id,
            "targetSpecSha256": self.target_spec_sha256,
            "oracleId": self.oracle_id.value,
            "proofTier": self.proof_tier.value,
            "trustBoundary": self.trust_boundary.value,
            "differentialMatrix": self.differential_matrix,
            "telemetryBlobs": self.telemetry_blobs,
            "createdAt": self.created_at,
            "signature": self.signature,
        }
        return payload


class ProofKernel:
    """Minimal Trusted Computing Base for hermetic security proof checking."""

    def __init__(
        self,
        state_dir: Path,
        *,
        drivers: dict[TargetKind, Driver] | None = None,
        trust_boundary: TrustBoundary = TrustBoundary.LOCAL_UNISOLATED,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.state_dir = state_dir.expanduser().resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.state_dir.chmod(0o700)
        except OSError:
            pass
        self.registry = TargetSpecRegistry(self.state_dir / "targets")
        self.vault = KeyVault(self.state_dir / "vault")
        self.blobs = KernelBlobStore(self.state_dir / "blobs")
        self.trust_boundary = trust_boundary
        self.timeout_seconds = timeout_seconds
        self.drivers: dict[TargetKind, Driver] = {
            TargetKind.GIT_BUILD: LocalNativeDriver(),
            TargetKind.OCI_IMAGE: ContainerDriver(backend="docker"),
            TargetKind.KERNEL_IMAGE: MicroVMDriver(),
            TargetKind.WEB_CONTRACT: WebBrokerDriver(PrincipalVault.from_file(self.state_dir / "principals.json")),
        }
        self._custom_driver_kinds: set[TargetKind] = set(drivers.keys()) if drivers else set()
        if drivers:
            self.drivers.update(drivers)

    def _select_driver(self, spec: TargetSpec, *, sandbox_required: bool) -> Driver | None:
        if spec.ingress.kind == "electron-app":
            if TargetKind.GIT_BUILD in self._custom_driver_kinds and spec.kind == TargetKind.GIT_BUILD:
                return self.drivers.get(spec.kind)
            return ElectronDriver()
        if (
            spec.kind == TargetKind.GIT_BUILD
            and TargetKind.GIT_BUILD not in self._custom_driver_kinds
            and sandbox_required
            and (spec.metadata.get("containerImage") or shutil.which("nsjail"))
        ):
            return ContainerDriver(backend="auto")
        return self.drivers.get(spec.kind)

    def _retain_telemetry(self, telemetry: RawTelemetry) -> dict[str, Any]:
        record: dict[str, Any] = {
            "exitCode": telemetry.exit_code,
            "signal": telemetry.signal_name,
            "targetPid": telemetry.target_pid,
            "timedOut": telemetry.timed_out,
            "sandboxKind": telemetry.sandbox_kind,
            "stdoutSha256": self.blobs.put(telemetry.stdout),
            "stderrSha256": self.blobs.put(telemetry.stderr),
        }
        if telemetry.asan_private_log:
            record["asanPrivateLogSha256"] = self.blobs.put(telemetry.asan_private_log)
        if telemetry.ubsan_private_log:
            record["ubsanPrivateLogSha256"] = self.blobs.put(telemetry.ubsan_private_log)
        if telemetry.debugger_transcript:
            record["debuggerTranscriptSha256"] = self.blobs.put(telemetry.debugger_transcript)
        if telemetry.vm_serial_log:
            record["vmSerialLogSha256"] = self.blobs.put(telemetry.vm_serial_log)
        if telemetry.web_observations:
            record["webObservationsSha256"] = self.blobs.put(
                json.dumps(telemetry.web_observations, sort_keys=True).encode("utf-8")
            )
        if telemetry.boundary_observations:
            record["boundaryObservationsSha256"] = self.blobs.put(
                json.dumps(telemetry.boundary_observations, sort_keys=True).encode("utf-8")
            )
        return record

    def _materialize_source(self, spec: TargetSpec, dest_src: Path) -> None:
        source_path = Path(spec.source_uri).expanduser().resolve()
        if not source_path.is_dir():
            raise KernelError(f"pinned GIT_BUILD source directory is absent: {spec.source_uri}")

        if (source_path / ".git").exists() and shutil.which("git"):
            # Materialize the exact pinned commit SHA cleanly via git archive
            archive = subprocess.run(
                ["git", "-C", str(source_path), "archive", "--format=tar", spec.revision],
                capture_output=True,
                check=False,
                timeout=60,
            )
            if archive.returncode != 0:
                diag = archive.stderr.decode("utf-8", "replace")[-500:]
                raise KernelError(f"failed to materialize pinned git revision {spec.revision}: {diag}")
            dest_src.mkdir(parents=True, exist_ok=True)
            untar = subprocess.run(
                ["tar", "-xf", "-", "-C", str(dest_src)],
                input=archive.stdout,
                capture_output=True,
                check=False,
                timeout=60,
            )
            if untar.returncode != 0:
                raise KernelError("failed to extract pinned git archive")
        else:
            shutil.copytree(
                source_path,
                dest_src,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules"),
            )

        # Verify all pinned artifact digests inside the materialized tree
        for rel, expected_digest in spec.artifact_digests:
            candidate = (dest_src / rel).resolve()
            candidate.relative_to(dest_src.resolve())
            if not candidate.is_file() or candidate.is_symlink():
                raise KernelError(f"pinned target artifact missing: {rel}")
            actual = sha256_file(candidate)
            if actual != expected_digest:
                raise KernelError(
                    f"pinned target artifact digest mismatch for {rel}: expected {expected_digest}, got {actual}"
                )

    def _build_env(self, spec: TargetSpec, src_dir: Path, out_dir: Path) -> dict[str, str]:
        env = dict(os.environ)
        raw_build_env = spec.metadata.get("buildEnv")
        if raw_build_env is None:
            return env
        validated = validate_build_env(raw_build_env)
        expanded = {
            key: val.replace("{src}", str(src_dir)).replace("{out}", str(out_dir))
            for key, val in validated.items()
        }
        # Enforce offline mode by default whenever an explicit hydrated cache is pinned
        if "CARGO_HOME" in expanded and "CARGO_NET_OFFLINE" not in expanded:
            expanded["CARGO_NET_OFFLINE"] = "true"
        if "GOMODCACHE" in expanded and "GOPROXY" not in expanded:
            expanded["GOPROXY"] = "off"
        if "NPM_CONFIG_CACHE" in expanded and "NPM_CONFIG_OFFLINE" not in expanded:
            expanded["NPM_CONFIG_OFFLINE"] = "true"
        if "PIP_FIND_LINKS" in expanded and "PIP_NO_INDEX" not in expanded:
            expanded["PIP_NO_INDEX"] = "1"
        env.update(expanded)
        return env

    def _build_timeout(self, spec: TargetSpec) -> float:
        raw = spec.metadata.get("buildTimeoutSeconds")
        if raw is None:
            return 120.0
        return float(raw)

    def _run_build(
        self,
        spec: TargetSpec,
        src_dir: Path,
        out_dir: Path,
        *,
        expected_output_name: str = "target",
    ) -> Path:
        out_dir.mkdir(parents=True, exist_ok=True)
        if not spec.build_command:
            raise KernelError(f"TargetSpec {spec.spec_id!r} requires build_command")
        cmd = [
            tok.replace("{src}", str(src_dir)).replace("{out}", str(out_dir))
            for tok in spec.build_command
        ]
        completed = subprocess.run(
            cmd,
            cwd=str(src_dir),
            env=self._build_env(spec, src_dir, out_dir),
            capture_output=True,
            check=False,
            shell=False,
            timeout=self._build_timeout(spec),
        )
        if completed.returncode != 0:
            diag = (completed.stderr or completed.stdout).decode("utf-8", "replace")[-1000:]
            raise KernelError(f"target build failed: {diag.strip()}")
        target_bin = out_dir / expected_output_name
        if not target_bin.is_file():
            fallback = out_dir / "target"
            if fallback.is_file():
                return fallback
            raise KernelError(f"build_command did not produce expected executable: {target_bin}")
        return target_bin

    def _run_pinned_tests(self, spec: TargetSpec, src_dir: Path, out_dir: Path) -> tuple[bool, str]:
        if not spec.test_command:
            return False, "pinned test_command is required for patch verification"
        cmd = [
            tok.replace("{src}", str(src_dir)).replace("{out}", str(out_dir))
            for tok in spec.test_command
        ]
        completed = subprocess.run(
            cmd,
            cwd=str(src_dir),
            env=self._build_env(spec, src_dir, out_dir),
            capture_output=True,
            check=False,
            shell=False,
            timeout=self._build_timeout(spec),
        )
        if completed.returncode != 0:
            diag = (completed.stderr or completed.stdout).decode("utf-8", "replace")[-500:]
            return False, f"pinned upstream tests failed (rc={completed.returncode}): {diag.strip()}"
        return True, "passed"

    def _generate_nonce(self, oracle_id: OracleId) -> str:
        if oracle_id == OracleId.CONTROLLED_PC:
            return "0000" + secrets.token_hex(6)
        return secrets.token_hex(16)

    def _emit_receipt(
        self,
        *,
        derivation: Derivation | ChainDerivation,
        status: VerdictStatus,
        reason: str,
        differential_matrix: dict[str, Any],
        telemetry_blobs: dict[str, Any],
        trust_boundary_override: TrustBoundary | None = None,
    ) -> VerdictReceipt:
        effective_boundary = trust_boundary_override or self.trust_boundary
        base = VerdictReceipt(
            status=status,
            reason=reason,
            derivation_sha256=derivation.derivation_sha256(),
            target_spec_id=derivation.target_spec.spec_id,
            target_spec_sha256=derivation.target_spec.canonical_sha256(),
            oracle_id=derivation.oracle_id,
            proof_tier=derivation.proof_tier(),
            trust_boundary=effective_boundary,
            differential_matrix=differential_matrix,
            telemetry_blobs=telemetry_blobs,
            created_at=_utc_now(),
            signature=None,
        )
        signature: dict[str, str] | None = None
        if effective_boundary == TrustBoundary.ISOLATED_VERIFIER:
            signature = self.vault.sign_receipt_payload(base.to_dict())
        return VerdictReceipt(
            status=base.status,
            reason=base.reason,
            derivation_sha256=base.derivation_sha256,
            target_spec_id=base.target_spec_id,
            target_spec_sha256=base.target_spec_sha256,
            oracle_id=base.oracle_id,
            proof_tier=base.proof_tier,
            trust_boundary=base.trust_boundary,
            differential_matrix=base.differential_matrix,
            telemetry_blobs=base.telemetry_blobs,
            created_at=base.created_at,
            signature=signature,
        )

    def verify_target_baseline(
        self,
        spec_id: str,
        *,
        run_tests: bool = False,
        expected_spec_sha256: str | None = None,
        require_sandbox: bool | None = None,
    ) -> dict[str, Any]:
        """Pre-flight check: materialize, build, run benign baseline, and optionally run pinned tests."""
        spec = self.registry.get(spec_id, expected_sha256=expected_spec_sha256)
        sandbox_required = (
            require_sandbox
            if require_sandbox is not None
            else os.environ.get("KRINEON_SANDBOX", "").strip().lower() == "require"
        )
        driver = self._select_driver(spec, sandbox_required=sandbox_required)
        if driver is None:
            return {
                "ok": False,
                "specId": spec.spec_id,
                "specSha256": spec.canonical_sha256(),
                "stage": "driver",
                "error": f"no driver registered for {spec.kind.value}",
            }
        if sandbox_required and not driver.is_isolated:
            return {
                "ok": False,
                "specId": spec.spec_id,
                "specSha256": spec.canonical_sha256(),
                "stage": "sandbox",
                "error": f"sandbox-unavailable: driver {driver.sandbox_kind!r} is not sandbox-isolated",
            }

        with tempfile.TemporaryDirectory(prefix="krineon-preflight-") as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            out_dir = root / "out"
            binary_path: Path | None = None
            build_ok = True
            tests_ok: bool | None = None
            tests_reason = ""

            if spec.kind == TargetKind.GIT_BUILD:
                try:
                    self._materialize_source(spec, src_dir)
                    binary_path = self._run_build(spec, src_dir, out_dir)
                except KernelError as exc:
                    err = str(exc)
                    offline_miss = any(
                        tok in err
                        for tok in (
                            "--offline was specified",
                            "failed to download",
                            "no matching package named",
                            "GOPROXY=off",
                            "ENOTCACHED",
                        )
                    )
                    return {
                        "ok": False,
                        "specId": spec.spec_id,
                        "specSha256": spec.canonical_sha256(),
                        "stage": "build",
                        "buildOk": False,
                        "missingOfflineDependency": offline_miss,
                        "remediation": (
                            "Run 'scripts/krineon --campaign <C> hydrate-deps --source <SRC> --apply' "
                            "and register with '--use-hydrated-env'."
                            if offline_miss
                            else ""
                        ),
                        "error": err,
                    }
                if run_tests and spec.test_command:
                    tests_ok, tests_reason = self._run_pinned_tests(spec, src_dir, out_dir)
                    if not tests_ok:
                        return {
                            "ok": False,
                            "specId": spec.spec_id,
                            "specSha256": spec.canonical_sha256(),
                            "stage": "tests",
                            "buildOk": True,
                            "testsOk": False,
                            "error": tests_reason,
                        }
            else:
                src_dir.mkdir(parents=True, exist_ok=True)

            needs_boundary = (
                spec.ingress.kind == "protocol"
                or bool(spec.metadata.get("boundary"))
                or any(
                    tok in arg
                    for arg in spec.ingress.argv
                    for tok in ("{allowedDir}", "{protectedDir}", "{canaryBin}", "{peerUrl}")
                )
                or any(
                    tok in spec.benign_baseline
                    for tok in (
                        b"{krineonAllowedDir}",
                        b"{krineonProtectedDir}",
                        b"{krineonProtectedFile}",
                        b"{krineonNonce}",
                        b"{krineonCanaryBin}",
                    )
                )
            )
            needs_cmd = (
                any("{canaryBin}" in arg for arg in spec.ingress.argv)
                or b"{krineonCanaryBin}" in spec.benign_baseline
            )
            nonce = self._generate_nonce(OracleId.ASAN_FAULT)
            try:
                tel = driver.execute(
                    ExecutionRequest(
                        target_spec=spec,
                        work_dir=src_dir,
                        binary_path=binary_path,
                        witness_bytes=spec.benign_baseline,
                        nonce_hex=nonce,
                        timeout_seconds=self.timeout_seconds,
                        observe_boundary=needs_boundary,
                        observe_command_exec=needs_cmd,
                    )
                )
            except (KernelError, SandboxUnavailableError) as exc:
                return {
                    "ok": False,
                    "specId": spec.spec_id,
                    "specSha256": spec.canonical_sha256(),
                    "stage": "baseline",
                    "buildOk": build_ok,
                    "error": str(exc),
                }

            asan_eval = evaluate_oracle(OracleId.ASAN_FAULT, tel)
            ubsan_eval = evaluate_oracle(OracleId.UBSAN_FAULT, tel)
            escape_eval = (
                evaluate_oracle(OracleId.NATIVE_PATH_ESCAPE, tel) if needs_boundary else None
            )
            is_daemon_session = bool(
                tel.web_observations.get("serverSession")
                or tel.boundary_observations.get("electronSession")
            )
            raw_allowed = spec.metadata.get("allowedBaselineExitCodes")
            allowed_exits = (
                tuple(int(x) for x in raw_allowed)
                if isinstance(raw_allowed, (list, tuple)) and len(raw_allowed) > 0
                else (0,)
            )
            exit_ok = (
                (tel.exit_code is None or tel.exit_code in allowed_exits)
                if is_daemon_session
                else (tel.exit_code in allowed_exits)
            )
            web_errors = [
                *[str(e) for e in (tel.web_observations.get("errors") or ()) if e],
                *[str(e) for e in (tel.web_observations.get("stepErrors") or ()) if e],
            ]
            baseline_clean = (
                exit_ok
                and not web_errors
                and not tel.timed_out
                and tel.signal_name is None
                and not asan_eval.violated
                and not ubsan_eval.violated
                and not (escape_eval is not None and escape_eval.violated)
            )
            result: dict[str, Any] = {
                "ok": baseline_clean,
                "specId": spec.spec_id,
                "specSha256": spec.canonical_sha256(),
                "stage": "complete" if baseline_clean else "baseline",
                "buildOk": build_ok,
                "testsOk": tests_ok,
                "baselineExitCode": tel.exit_code,
                "baselineSignal": tel.signal_name,
                "timedOut": tel.timed_out,
                "error": (
                    ""
                    if baseline_clean
                    else (
                        f"benign baseline failed (exitCode={tel.exit_code}, "
                        f"allowedExits={list(allowed_exits)}, webErrors={len(web_errors)}, "
                        f"timedOut={tel.timed_out}, signal={tel.signal_name}, "
                        f"asan={asan_eval.violated}, ubsan={ubsan_eval.violated}, "
                        f"pathEscape={bool(escape_eval and escape_eval.violated)})"
                    )
                ),
            }
            if not baseline_clean:
                result["stderrTail"] = tel.stderr.decode("utf-8", "replace")[-500:]
                if web_errors:
                    result["webErrors"] = web_errors[:5]
            return result

    def verify_chain(self, document: dict[str, Any], **options: Any) -> VerdictReceipt:
        """Verify that several links together, and only together, violate one oracle."""
        from krineon.kernel.chain import verify_chain  # imports the drivers and this module

        return verify_chain(self, document, **options)

    def verify(
        self,
        spec_id: str,
        oracle_id: OracleId,
        witness_bytes: bytes,
        *,
        patch_diff: bytes | None = None,
        repetitions: int = 2,
        min_violations: int | None = None,
        expected_spec_sha256: str | None = None,
        require_sandbox: bool | None = None,
        trust_boundary_override: TrustBoundary | None = None,
        requires_untrusted_code: bool = False,
        dev_server_only: bool = False,
        control_env: dict[str, str] | None = None,
        notes: str = "",
    ) -> VerdictReceipt:
        """Execute a pure-data Derivation and return an authoritative VerdictReceipt.

        With ``min_violations=N`` an intermittent bug is confirmed when at least N of
        ``repetitions`` runs violate the oracle. The benign baseline is then run equally
        often and must never violate it, and a patch must survive enough runs to exclude
        the observed rate.
        """
        spec = self.registry.get(spec_id, expected_sha256=expected_spec_sha256)
        derivation = Derivation(
            target_spec=spec,
            oracle_id=oracle_id,
            witness_bytes=witness_bytes,
            patch_diff=patch_diff,
            repetitions=repetitions,
            min_violations=min_violations,
        )

        exclusions = check_finding_exclusions(
            target_spec=spec,
            witness_bytes=witness_bytes,
            requires_untrusted_code=requires_untrusted_code,
            dev_server_only=dev_server_only,
            notes=notes,
        )
        if exclusions:
            rejected_blobs: dict[str, Any] = {"witnessSha256": self.blobs.put(witness_bytes)}
            if patch_diff is not None:
                rejected_blobs["patchDiffSha256"] = self.blobs.put(patch_diff)
            return self._emit_receipt(
                derivation=derivation,
                status=VerdictStatus.REFUTED,
                reason=format_rejection_summary(exclusions),
                differential_matrix={
                    "rejected": True,
                    "rejectionReasons": exclusions,
                    "baseline": None,
                    "witnessRuns": [],
                    "patch": None,
                },
                telemetry_blobs=rejected_blobs,
                trust_boundary_override=trust_boundary_override,
            )

        # P0-4: Single-variable matched control gate for framework/library reference-consumer fixtures
        merged_control_env: dict[str, str] = {}
        if spec.metadata.get("controlEnv") is not None:
            merged_control_env.update(validate_control_env(spec.metadata.get("controlEnv")))
        if control_env:
            merged_control_env.update(validate_control_env(control_env))
        requires_control_env = bool(
            spec.metadata.get("referenceConsumer")
            or (
                str(spec.metadata.get("targetRole") or "").strip().lower() in {"framework", "library"}
                and spec.ingress.custom_harness
            )
        )
        if requires_control_env and not merged_control_env:
            return self._emit_receipt(
                derivation=derivation,
                status=VerdictStatus.REFUTED,
                reason=(
                    "reference-consumer framework/library proof requires a single-variable matched control "
                    "(--control-env KEY=VAL or metadata.controlEnv) proving that changing only the defective "
                    "framework trigger eliminates the violation while keeping all application auth logic identical"
                ),
                differential_matrix={
                    "referenceConsumer": True,
                    "singleVariableControl": {"required": True, "provided": False, "passed": False},
                    "baseline": None,
                    "witnessRuns": [],
                    "patch": None,
                },
                telemetry_blobs={"witnessSha256": self.blobs.put(witness_bytes)},
                trust_boundary_override=trust_boundary_override,
            )

        sandbox_required = (
            require_sandbox
            if require_sandbox is not None
            else os.environ.get("KRINEON_SANDBOX", "").strip().lower() == "require"
        )
        driver = self._select_driver(spec, sandbox_required=sandbox_required)
        if driver is None:
            return self._emit_receipt(
                derivation=derivation,
                status=VerdictStatus.NOT_VERIFIED,
                reason=f"sandbox-unavailable: no driver registered for {spec.kind.value}",
                differential_matrix={"sandboxRequired": sandbox_required},
                telemetry_blobs={},
                trust_boundary_override=trust_boundary_override,
            )
        if sandbox_required and not driver.is_isolated:
            return self._emit_receipt(
                derivation=derivation,
                status=VerdictStatus.NOT_VERIFIED,
                reason=f"sandbox-unavailable: driver {driver.sandbox_kind!r} is not sandbox-isolated",
                differential_matrix={
                    "sandboxRequired": True,
                    "driverSandboxKind": driver.sandbox_kind,
                },
                telemetry_blobs={},
                trust_boundary_override=trust_boundary_override,
            )

        matrix: dict[str, Any] = {
            "baseline": None,
            "witnessRuns": [],
            "patch": None,
        }
        blobs: dict[str, Any] = {
            "witnessSha256": self.blobs.put(witness_bytes),
            "baseline": None,
            "witnessRuns": [],
            "patch": None,
        }
        if patch_diff is not None:
            blobs["patchDiffSha256"] = self.blobs.put(patch_diff)

        with tempfile.TemporaryDirectory(prefix="krineon-kernel-eval-") as eval_tmp:
            eval_root = Path(eval_tmp)
            src_dir = eval_root / "src"
            out_dir = eval_root / "out"
            binary_path: Path | None = None

            if spec.kind == TargetKind.GIT_BUILD:
                try:
                    self._materialize_source(spec, src_dir)
                    binary_path = self._run_build(spec, src_dir, out_dir)
                except KernelError as exc:
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.NOT_VERIFIED,
                        reason=f"target-materialization-failed: {exc}",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )
            else:
                src_dir.mkdir(parents=True, exist_ok=True)

            observe_boundary = oracle_id in {
                OracleId.NATIVE_PATH_ESCAPE,
                OracleId.NATIVE_INTEGRITY_BYPASS,
                OracleId.NATIVE_COMMAND_EXEC,
                OracleId.WEB_SERVER_RCE,
            }
            observe_command_exec = oracle_id in {OracleId.NATIVE_COMMAND_EXEC, OracleId.WEB_SERVER_RCE}

            def _run(
                witness: bytes,
                work_dir: Path,
                binary: Path | None,
                *,
                env_overrides: dict[str, str] | None = None,
            ) -> tuple[RawTelemetry, OracleEvaluation]:
                telemetry = driver.execute(
                    ExecutionRequest(
                        target_spec=spec,
                        work_dir=work_dir,
                        binary_path=binary,
                        witness_bytes=witness,
                        nonce_hex=self._generate_nonce(oracle_id),
                        timeout_seconds=self.timeout_seconds,
                        observe_pc=(oracle_id == OracleId.CONTROLLED_PC),
                        observe_boundary=observe_boundary,
                        observe_command_exec=observe_command_exec,
                        env_overrides=dict(env_overrides or {}),
                    )
                )
                return telemetry, evaluate_oracle(oracle_id, telemetry)

            def _emit(status: VerdictStatus, reason: str) -> VerdictReceipt:
                return self._emit_receipt(
                    derivation=derivation,
                    status=status,
                    reason=reason,
                    differential_matrix=matrix,
                    telemetry_blobs=blobs,
                    trust_boundary_override=trust_boundary_override,
                )

            runs, required = derivation.repetitions, derivation.min_violations
            violations = 0
            try:
                # 1. Counterfactual Baseline: benign baseline MUST NOT violate oracle
                for idx in range(1 if required is None else runs):
                    base_tel, base_eval = _run(spec.benign_baseline, src_dir, binary_path)
                    if idx == 0 or base_eval.violated:
                        matrix["baseline"] = {
                            "violated": base_eval.violated,
                            "reason": base_eval.reason,
                            "details": base_eval.details,
                            "runs": idx + 1,
                        }
                        blobs["baseline"] = self._retain_telemetry(base_tel)
                    if base_eval.violated:
                        return _emit(
                            VerdictStatus.REFUTED, f"benign baseline already violated oracle: {base_eval.reason}"
                        )
                    matrix["baseline"]["runs"] = idx + 1

                # 2. Witness Runs × N with fresh independent nonces & fresh sandboxes
                for idx in range(runs):
                    run_tel, run_eval = _run(witness_bytes, src_dir, binary_path)
                    matrix["witnessRuns"].append(
                        {
                            "runIndex": idx,
                            "violated": run_eval.violated,
                            "reason": run_eval.reason,
                            "details": run_eval.details,
                        }
                    )
                    blobs["witnessRuns"].append(self._retain_telemetry(run_tel))
                    violations += run_eval.violated
                    if run_eval.violated:
                        continue
                    if required is None:
                        hint = f" after {violations} violating run(s): retry with min_violations" if violations else ""
                        return _emit(
                            VerdictStatus.REFUTED,
                            f"witness did not trigger oracle on run {idx}: {run_eval.reason}{hint}",
                        )
            except SandboxUnavailableError as exc:
                return _emit(VerdictStatus.NOT_VERIFIED, f"sandbox-unavailable: {exc}")

            if required is not None:
                matrix["reproduction"] = {
                    "violations": violations,
                    "runs": runs,
                    "required": required,
                    "rate": round(violations / runs, 4),
                    "intermittent": 0 < violations < runs,
                }
                if violations < required:
                    return _emit(
                        VerdictStatus.REFUTED,
                        f"witness triggered oracle in {violations} of {runs} runs, {required} required",
                    )

            # 2b. Single-Variable Matched Control (P0-4): disabling ONLY the framework/library trigger
            # via controlEnv MUST eliminate the oracle violation while keeping all app auth logic identical.
            if merged_control_env:
                try:
                    ctrl_tel, ctrl_eval = _run(
                        witness_bytes,
                        src_dir,
                        binary_path,
                        env_overrides=merged_control_env,
                    )
                except SandboxUnavailableError as exc:
                    return _emit(VerdictStatus.NOT_VERIFIED, f"sandbox-unavailable: {exc}")
                matrix["singleVariableControl"] = {
                    "controlEnv": dict(merged_control_env),
                    "violated": ctrl_eval.violated,
                    "passed": not ctrl_eval.violated,
                    "reason": ctrl_eval.reason,
                    "details": ctrl_eval.details,
                }
                blobs["singleVariableControl"] = self._retain_telemetry(ctrl_tel)
                if ctrl_eval.violated:
                    return _emit(
                        VerdictStatus.REFUTED,
                        f"single-variable matched control ({merged_control_env}) still violated oracle "
                        f"({ctrl_eval.reason}): violation persists without the framework trigger",
                    )

            # 3. Optional PatchDiff Counterfactual (confined diff + pinned immutable test suite)
            if patch_diff is not None:
                kernel_patch_src = (
                    str(spec.metadata.get("kernelSourceDir") or "")
                    if spec.kind == TargetKind.KERNEL_IMAGE
                    else ""
                )
                if spec.kind not in {TargetKind.GIT_BUILD, TargetKind.KERNEL_IMAGE} or (
                    spec.kind == TargetKind.KERNEL_IMAGE and not kernel_patch_src
                ):
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.REFUTED,
                        reason=f"patch verification is only supported for GIT_BUILD or source-pinned KERNEL_IMAGE targets, not {spec.kind.value}",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )
                if not spec.test_command:
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.REFUTED,
                        reason="patch verification requires a pinned upstream test_command",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )
                patched_src = eval_root / "patched_src"
                patched_out = eval_root / "patched_out"
                if spec.kind == TargetKind.KERNEL_IMAGE:
                    kernel_src_spec = TargetSpec(
                        spec_id=spec.spec_id,
                        kind=TargetKind.GIT_BUILD,
                        source_uri=kernel_patch_src,
                        revision=spec.revision,
                        ingress=spec.ingress,
                        build_command=spec.build_command,
                        test_command=spec.test_command,
                    )
                    self._materialize_source(kernel_src_spec, patched_src)
                else:
                    self._materialize_source(spec, patched_src)
                try:
                    touched = apply_confined_diff(
                        patched_src,
                        patch_diff,
                        pinned_test_paths=spec.pinned_test_paths,
                    )
                except PatchError as exc:
                    matrix["patch"] = {"applied": False, "error": str(exc)}
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.REFUTED,
                        reason=f"patch rejected: {exc}",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )
                try:
                    expected_out = "bzImage" if spec.kind == TargetKind.KERNEL_IMAGE else "target"
                    patched_bin = self._run_build(
                        spec, patched_src, patched_out, expected_output_name=expected_out
                    )
                except KernelError as exc:
                    matrix["patch"] = {"applied": True, "touchedFiles": touched, "built": False, "error": str(exc)}
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.REFUTED,
                        reason=f"patched build failed: {exc}",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )

                # One clean run says nothing about an intermittent bug: size the check by its observed rate.
                rate = violations / runs
                patch_runs = 1 if required is None else max(runs, runs_to_exclude(rate))
                if patch_runs > MAX_INTERMITTENT_RUNS:
                    return _emit(
                        VerdictStatus.NOT_VERIFIED,
                        f"patch check needs {patch_runs} runs at a {rate:.0%} trigger rate (limit {MAX_INTERMITTENT_RUNS})",
                    )
                for _ in range(patch_runs):
                    patched_tel, patched_eval = _run(witness_bytes, patched_src, patched_bin)
                    if patched_eval.violated:
                        break
                tests_ok, tests_reason = self._run_pinned_tests(spec, patched_src, patched_out)
                blobs["patch"] = self._retain_telemetry(patched_tel)
                matrix["patch"] = {
                    "applied": True,
                    "touchedFiles": touched,
                    "built": True,
                    "witnessViolatedAfterPatch": patched_eval.violated,
                    "witnessRunsAfterPatch": patch_runs,
                    "pinnedTestsPassed": tests_ok,
                    "pinnedTestsReason": tests_reason,
                }
                if patched_eval.violated:
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.REFUTED,
                        reason=f"patch did not eliminate vulnerability: {patched_eval.reason}",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )
                if not tests_ok:
                    return self._emit_receipt(
                        derivation=derivation,
                        status=VerdictStatus.REFUTED,
                        reason=f"patch broke pinned upstream regression tests: {tests_reason}",
                        differential_matrix=matrix,
                        telemetry_blobs=blobs,
                        trust_boundary_override=trust_boundary_override,
                    )

        return self._emit_receipt(
            derivation=derivation,
            status=VerdictStatus.CONFIRMED,
            reason=(
                "differential verification passed"
                if required is None
                else f"differential verification passed: triggered in {violations} of {runs} runs"
            ),
            differential_matrix=matrix,
            telemetry_blobs=blobs,
            trust_boundary_override=trust_boundary_override,
        )
