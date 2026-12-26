"""Immutable TargetSpec, Derivation, and ProofTier definitions for the Proof Kernel.

This module is part of the Trusted Computing Base (TCB) and MUST NEVER import
anything from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from krineon.kernel.exclusions import check_finding_exclusions, format_rejection_summary

MAX_WITNESS_BYTES = 16 * 1024 * 1024  # 16 MiB pure-data upper bound
MAX_PATCH_BYTES = 4 * 1024 * 1024  # 4 MiB unified diff upper bound
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OCI_DIGEST_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")


class KernelError(RuntimeError):
    """Raised when a TargetSpec, Derivation, or Kernel invariant is invalid."""


class ProofTier(str, Enum):
    """Objective proof tier derived mechanically from TargetSpec.ingress."""

    STOCK_INGRESS = "stock-ingress"
    LIBRARY_API = "library-api"
    HARNESS_ONLY = "harness-only"
    NON_DEFAULT_CONFIG = "non-default-config"


class TargetKind(str, Enum):
    """Immutable upstream target pinning kinds supported by the Kernel."""

    GIT_BUILD = "git-build"
    OCI_IMAGE = "oci-image"
    KERNEL_IMAGE = "kernel-image"
    WEB_CONTRACT = "web-contract"


class OracleId(str, Enum):
    """Fixed Verifier-owned out-of-band oracle predicates."""

    ASAN_FAULT = "asan-fault"
    UBSAN_FAULT = "ubsan-fault"
    CONTROLLED_PC = "controlled-pc"
    NATIVE_PATH_ESCAPE = "native-path-escape"
    NATIVE_INTEGRITY_BYPASS = "native-integrity-bypass"
    NATIVE_COMMAND_EXEC = "native-command-exec"
    KASAN_SPLAT = "kasan-splat"
    KCSAN_RACE = "kcsan-race"
    WEB_CROSS_TENANT_READ = "web-cross-tenant-read"
    WEB_AUTHZ_MUTATION = "web-authz-mutation"
    WEB_SSRF_OOB = "web-ssrf-oob"
    WEB_SERVER_RCE = "web-server-rce"
    WEB_DOS = "web-dos"
    WEB_CACHE_POISONING = "web-cache-poisoning"
    WEB_REQUEST_SMUGGLING = "web-request-smuggling"
    WEB_SQL_INJECTION = "web-sql-injection"
    WEB_XSS = "web-xss"


VALID_INGRESS_KINDS = frozenset({"stdin", "file", "protocol", "syz-prog", "http-steps", "http-server"})

# Strict allowlist for TargetSpec.metadata.buildEnv (offline caches & pinned toolchains).
# Blocks linker/runtime injection or sanitizer-override variables (LD_PRELOAD, ASAN_OPTIONS, etc.).
ALLOWED_BUILD_ENV_KEYS = frozenset(
    {
        "CARGO_HOME",
        "CARGO_NET_OFFLINE",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "RUSTC",
        "RUSTDOC",
        "RUSTFLAGS",
        "GOMODCACHE",
        "GOCACHE",
        "GOPROXY",
        "GOSUMDB",
        "NPM_CONFIG_CACHE",
        "NPM_CONFIG_OFFLINE",
        "YARN_CACHE_FOLDER",
        "PNPM_STORE_DIR",
        "PIP_FIND_LINKS",
        "PIP_NO_INDEX",
        "UV_CACHE_DIR",
        "UV_OFFLINE",
        "CC",
        "CXX",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
        "PKG_CONFIG_PATH",
        "CMAKE_PREFIX_PATH",
    }
)


def validate_build_env(raw: Any) -> dict[str, str]:
    """Validate TargetSpec.metadata.buildEnv against the strict TCB allowlist."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise KernelError("TargetSpec.metadata.buildEnv must be a JSON object")
    validated: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or key not in ALLOWED_BUILD_ENV_KEYS:
            raise KernelError(
                f"disallowed TargetSpec.metadata.buildEnv key {key!r}; "
                f"allowed keys: {sorted(ALLOWED_BUILD_ENV_KEYS)}"
            )
        if not isinstance(val, str) or "\x00" in val:
            raise KernelError(f"invalid TargetSpec.metadata.buildEnv value for {key!r}")
        validated[key] = val
    return validated


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON-compatible structure deterministically."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class IngressSpec:
    """Declared unmodified entrypoint for delivering pure-data witnesses."""

    kind: str
    argv: tuple[str, ...] = ()
    default_config: bool = True
    custom_harness: bool = False
    library_entrypoint: bool = False
    requires_untrusted_code: bool = False
    dev_server_only: bool = False

    def __post_init__(self) -> None:
        if self.kind not in VALID_INGRESS_KINDS:
            raise KernelError(f"unsupported ingress kind: {self.kind!r}")
        for token in self.argv:
            if not isinstance(token, str) or not token:
                raise KernelError("ingress argv tokens must be non-empty strings")
            if "{challengeHex}" in token or "{witness}" in token:
                raise KernelError("ingress argv may not interpolate untrusted witness/challenge tokens")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "argv": list(self.argv),
            "defaultConfig": self.default_config,
            "customHarness": self.custom_harness,
            "libraryEntrypoint": self.library_entrypoint,
            "requiresUntrustedCode": self.requires_untrusted_code,
            "devServerOnly": self.dev_server_only,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IngressSpec:
        if not isinstance(data, dict):
            raise KernelError("ingress must be a JSON object")
        argv_raw = data.get("argv", [])
        if not isinstance(argv_raw, list):
            raise KernelError("ingress.argv must be a list")
        has_default = "defaultConfig" in data
        has_non_default = "nonDefaultConfig" in data or "non_default_config" in data
        non_default_val = bool(data.get("nonDefaultConfig", data.get("non_default_config", False)))
        if has_default and has_non_default and bool(data["defaultConfig"]) == non_default_val:
            raise KernelError("contradictory ingress.defaultConfig and ingress.nonDefaultConfig")
        if has_non_default:
            default_cfg = not non_default_val
        else:
            default_cfg = bool(data.get("defaultConfig", True))
        return cls(
            kind=str(data.get("kind") or ""),
            argv=tuple(str(item) for item in argv_raw),
            default_config=default_cfg,
            custom_harness=bool(data.get("customHarness", False)),
            library_entrypoint=bool(data.get("libraryEntrypoint", False)),
            requires_untrusted_code=bool(
                data.get("requiresUntrustedCode", data.get("requires_untrusted_code", False))
            ),
            dev_server_only=bool(
                data.get("devServerOnly", data.get("dev_server_only", False))
            ),
        )


@dataclass(frozen=True)
class TargetSpec:
    """Operator/Verifier-pinned immutable specification of the system under test."""

    spec_id: str
    kind: TargetKind
    source_uri: str
    revision: str
    ingress: IngressSpec
    build_command: tuple[str, ...] = ()
    test_command: tuple[str, ...] = ()
    benign_baseline: bytes = b""
    artifact_digests: tuple[tuple[str, str], ...] = ()
    pinned_test_paths: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not SAFE_ID_RE.fullmatch(self.spec_id):
            raise KernelError(f"invalid TargetSpec.spec_id: {self.spec_id!r}")
        if not isinstance(self.kind, TargetKind):
            raise KernelError(f"invalid TargetSpec.kind: {self.kind!r}")
        if not self.source_uri or not self.source_uri.strip():
            raise KernelError("TargetSpec.source_uri is required")
        if not self.revision or not self.revision.strip():
            raise KernelError("TargetSpec.revision is required")
        if self.kind == TargetKind.OCI_IMAGE and not OCI_DIGEST_RE.fullmatch(self.revision):
            raise KernelError(f"OCI target revision must be pinned digest repo@sha256:...; got {self.revision!r}")
        if len(self.benign_baseline) > MAX_WITNESS_BYTES:
            raise KernelError("benign_baseline exceeds maximum witness size")
        for rel, digest in self.artifact_digests:
            if not rel or ".." in Path(rel).parts or Path(rel).is_absolute():
                raise KernelError(f"invalid pinned artifact path: {rel!r}")
            if not SHA256_RE.fullmatch(digest):
                raise KernelError(f"invalid pinned artifact sha256 for {rel!r}: {digest!r}")
        if "buildEnv" in self.metadata and self.metadata["buildEnv"] is not None:
            validate_build_env(self.metadata["buildEnv"])
        if "buildTimeoutSeconds" in self.metadata and self.metadata["buildTimeoutSeconds"] is not None:
            raw_timeout = self.metadata["buildTimeoutSeconds"]
            if not isinstance(raw_timeout, (int, float)) or isinstance(raw_timeout, bool) or not 10 <= float(raw_timeout) <= 1800:
                raise KernelError("TargetSpec.metadata.buildTimeoutSeconds must be between 10 and 1800")
        if "boundary" in self.metadata and self.metadata["boundary"] is not None:
            boundary = self.metadata["boundary"]
            if not isinstance(boundary, dict):
                raise KernelError("TargetSpec.metadata.boundary must be a JSON object")
            commit_art = boundary.get("commitArtifact")
            if commit_art is not None:
                if (
                    not isinstance(commit_art, str)
                    or not commit_art.strip()
                    or Path(commit_art).is_absolute()
                    or ".." in Path(commit_art).parts
                ):
                    raise KernelError(f"invalid boundary.commitArtifact relative path: {commit_art!r}")
            exp_uid = boundary.get("expectedUid")
            if exp_uid is not None and (
                not isinstance(exp_uid, int) or isinstance(exp_uid, bool) or exp_uid < 0
            ):
                raise KernelError(f"invalid boundary.expectedUid: {exp_uid!r}")
            if "requirePrivilegeGain" in boundary and not isinstance(boundary["requirePrivilegeGain"], bool):
                raise KernelError("boundary.requirePrivilegeGain must be a boolean")

    def compute_proof_tier(self) -> ProofTier:
        """Compute objective proof tier strictly from TargetSpec.ingress."""
        if self.ingress.custom_harness:
            return ProofTier.HARNESS_ONLY
        if not self.ingress.default_config:
            return ProofTier.NON_DEFAULT_CONFIG
        if self.ingress.library_entrypoint:
            return ProofTier.LIBRARY_API
        return ProofTier.STOCK_INGRESS

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": 1,
            "specId": self.spec_id,
            "kind": self.kind.value,
            "sourceUri": self.source_uri,
            "revision": self.revision,
            "ingress": self.ingress.to_dict(),
            "proofTier": self.compute_proof_tier().value,
            "buildCommand": list(self.build_command),
            "testCommand": list(self.test_command),
            "benignBaselineHex": self.benign_baseline.hex(),
            "artifactDigests": [
                {"path": rel, "sha256": digest} for rel, digest in sorted(self.artifact_digests)
            ],
            "pinnedTestPaths": list(self.pinned_test_paths),
            "metadata": dict(self.metadata),
        }

    def canonical_sha256(self) -> str:
        return sha256_bytes(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TargetSpec:
        if not isinstance(data, dict):
            raise KernelError("TargetSpec must be a JSON object")
        try:
            kind = TargetKind(str(data.get("kind") or ""))
        except ValueError as exc:
            raise KernelError(f"unsupported TargetSpec kind: {data.get('kind')!r}") from exc
        baseline_hex = str(data.get("benignBaselineHex") or "")
        baseline_b64 = str(data.get("benignBaselineBase64") or "")
        baseline_from_hex: bytes | None = None
        baseline_from_b64: bytes | None = None
        if baseline_hex:
            try:
                baseline_from_hex = bytes.fromhex(baseline_hex)
            except ValueError as exc:
                raise KernelError("invalid benignBaselineHex") from exc
        if baseline_b64:
            try:
                baseline_from_b64 = base64.b64decode(baseline_b64.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError) as exc:
                raise KernelError("invalid benignBaselineBase64") from exc
        if (
            baseline_from_hex is not None
            and baseline_from_b64 is not None
            and baseline_from_hex != baseline_from_b64
        ):
            raise KernelError("conflicting benignBaselineHex and benignBaselineBase64 values")
        baseline = (
            baseline_from_hex
            if baseline_from_hex is not None
            else (baseline_from_b64 if baseline_from_b64 is not None else b"")
        )
        digests_raw = data.get("artifactDigests", [])
        if not isinstance(digests_raw, list):
            raise KernelError("artifactDigests must be a list")
        digests = tuple(
            (str(item["path"]), str(item["sha256"]).lower())
            for item in digests_raw
            if isinstance(item, dict)
        )
        return cls(
            spec_id=str(data.get("specId") or ""),
            kind=kind,
            source_uri=str(data.get("sourceUri") or ""),
            revision=str(data.get("revision") or ""),
            ingress=IngressSpec.from_dict(data.get("ingress", {})),
            build_command=tuple(str(x) for x in data.get("buildCommand", [])),
            test_command=tuple(str(x) for x in data.get("testCommand", [])),
            benign_baseline=baseline,
            artifact_digests=digests,
            pinned_test_paths=tuple(str(x) for x in data.get("pinnedTestPaths", [])),
            metadata=dict(data.get("metadata") or {}),
        )


MAX_INTERMITTENT_RUNS = 100


@dataclass(frozen=True)
class Derivation:
    """Content-addressed pure-data proof derivation submitted to the Kernel."""

    target_spec: TargetSpec
    oracle_id: OracleId
    witness_bytes: bytes
    patch_diff: bytes | None = None
    repetitions: int = 2
    min_violations: int | None = None  # None: every run must violate the oracle

    def __post_init__(self) -> None:
        if not isinstance(self.oracle_id, OracleId):
            raise KernelError(f"invalid OracleId: {self.oracle_id!r}")
        if not isinstance(self.witness_bytes, bytes) or not self.witness_bytes:
            raise KernelError("witness_bytes must be non-empty raw bytes")
        if len(self.witness_bytes) > MAX_WITNESS_BYTES:
            raise KernelError(f"witness_bytes exceeds {MAX_WITNESS_BYTES} byte limit")
        if self.patch_diff is not None:
            if not isinstance(self.patch_diff, bytes) or not self.patch_diff.strip():
                raise KernelError("patch_diff must be non-empty UTF-8 unified diff bytes when supplied")
            if len(self.patch_diff) > MAX_PATCH_BYTES:
                raise KernelError(f"patch_diff exceeds {MAX_PATCH_BYTES} byte limit")
        limit = 20 if self.min_violations is None else MAX_INTERMITTENT_RUNS
        if not isinstance(self.repetitions, int) or not 1 <= self.repetitions <= limit:
            raise KernelError(f"repetitions must be an integer between 1 and {limit}")
        if self.min_violations is not None and (
            not isinstance(self.min_violations, int) or not 2 <= self.min_violations <= self.repetitions
        ):
            raise KernelError("min_violations must be an integer between 2 and repetitions")

    def witness_sha256(self) -> str:
        return sha256_bytes(self.witness_bytes)

    def patch_sha256(self) -> str | None:
        return sha256_bytes(self.patch_diff) if self.patch_diff is not None else None

    def derivation_sha256(self) -> str:
        payload = {
            "targetSpecSha256": self.target_spec.canonical_sha256(),
            "oracleId": self.oracle_id.value,
            "witnessSha256": self.witness_sha256(),
            "patchSha256": self.patch_sha256(),
        }
        if self.min_violations is not None:  # an N-of-M proof is a different claim than an every-run proof
            payload["reproduction"] = {"minViolations": self.min_violations, "runs": self.repetitions}
        return sha256_bytes(canonical_json_bytes(payload))


class TargetSpecRegistry:
    """Verifier-owned immutable TargetSpec store (unwritable by Discovery workers)."""

    def __init__(self, targets_dir: Path) -> None:
        self.targets_dir = targets_dir.expanduser().resolve()
        self.targets_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.targets_dir.chmod(0o700)
        except OSError:
            pass

    def _path_for(self, spec_id: str) -> Path:
        if not SAFE_ID_RE.fullmatch(spec_id):
            raise KernelError(f"invalid target spec id: {spec_id!r}")
        candidate = (self.targets_dir / f"{spec_id}.json").resolve()
        candidate.relative_to(self.targets_dir)
        return candidate

    def register(self, spec: TargetSpec, *, overwrite: bool = False) -> str:
        """Pin a TargetSpec inside the Verifier's private registry (operator-only)."""
        exclusions = check_finding_exclusions(target_spec=spec)
        if exclusions:
            raise KernelError(format_rejection_summary(exclusions))
        path = self._path_for(spec.spec_id)
        digest = spec.canonical_sha256()
        if path.exists():
            if not overwrite:
                existing = self.get(spec.spec_id)
                if existing.canonical_sha256() == digest:
                    return digest
                raise KernelError(
                    f"TargetSpec {spec.spec_id!r} is already pinned with a different digest"
                )
        record = {
            "specSha256": digest,
            "spec": spec.to_dict(),
        }
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, path)
        return digest

    def get(self, spec_id: str, *, expected_sha256: str | None = None) -> TargetSpec:
        """Load and integrity-verify a pinned TargetSpec."""
        path = self._path_for(spec_id)
        if not path.is_file() or path.is_symlink():
            raise KernelError(f"unknown pinned TargetSpec: {spec_id!r}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("spec"), dict):
            raise KernelError(f"corrupted TargetSpec record: {spec_id!r}")
        spec = TargetSpec.from_dict(raw["spec"])
        actual = spec.canonical_sha256()
        if actual != raw.get("specSha256"):
            raise KernelError(f"TargetSpec integrity mismatch for {spec_id!r}")
        if expected_sha256 is not None and actual != expected_sha256.lower():
            raise KernelError(
                f"TargetSpec digest mismatch for {spec_id!r}: expected {expected_sha256}, actual {actual}"
            )
        return spec

    def list_specs(self) -> list[dict[str, Any]]:
        """List read-only summaries of all pinned TargetSpecs."""
        entries: list[dict[str, Any]] = []
        for path in sorted(self.targets_dir.glob("*.json")):
            if path.is_symlink() or not path.is_file():
                continue
            spec = self.get(path.stem)
            entries.append(
                {
                    "specId": spec.spec_id,
                    "specSha256": spec.canonical_sha256(),
                    "kind": spec.kind.value,
                    "proofTier": spec.compute_proof_tier().value,
                    "revision": spec.revision,
                }
            )
        return entries
