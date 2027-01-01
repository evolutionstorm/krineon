"""Privilege-separated Verify-and-Attest Unix-socket RPC daemon.

Replaces the retired blind SigningBroker. Workers can NEVER request a raw
signature on caller-chosen files and can NEVER register or mutate pinned
TargetSpecs over the socket. The daemon ONLY accepts pure-data derivation
requests (`verify`, `verify_chain`), executes them inside the ProofKernel, and signs only the
receipt it itself just computed (when running across a real privilege boundary).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import socketserver
import struct
from pathlib import Path
from typing import Any

from krineon.kernel.spec import KernelError, OracleId
from krineon.kernel.verifier import ProofKernel, TrustBoundary

MAX_RPC_BYTES = 24 * 1024 * 1024  # 24 MiB bounded frame for base64 witness + patch


class VerifyAttestServer(socketserver.UnixStreamServer):
    allow_reuse_address = True

    def __init__(
        self,
        socket_path: Path,
        kernel: ProofKernel,
        *,
        allowed_uids: set[int] | None = None,
        isolated_boundary: bool = False,
    ) -> None:
        self.kernel = kernel
        self.allowed_uids = set(allowed_uids) if allowed_uids is not None else {os.getuid()}
        self.isolated_boundary = isolated_boundary
        self.daemon_uid = os.geteuid()
        super().__init__(str(socket_path), _VerifyAttestHandler)


class _VerifyAttestHandler(socketserver.StreamRequestHandler):
    def _peer_uid(self) -> int:
        raw = self.request.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid

    def _effective_trust_boundary(self, peer_uid: int) -> TrustBoundary:
        server: VerifyAttestServer = self.server  # type: ignore[assignment]
        if server.isolated_boundary or peer_uid != server.daemon_uid:
            return TrustBoundary.ISOLATED_VERIFIER
        return TrustBoundary.LOCAL_UNISOLATED

    def handle(self) -> None:
        server: VerifyAttestServer = self.server  # type: ignore[assignment]
        try:
            peer_uid = self._peer_uid()
            if peer_uid not in server.allowed_uids:
                raise PermissionError(f"peer uid {peer_uid} is not authorized")
            raw = self.rfile.readline(MAX_RPC_BYTES + 1)
            if not raw:
                return
            if len(raw) > MAX_RPC_BYTES:
                raise ValueError("RPC request exceeds maximum frame size")
            req = json.loads(raw.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("RPC request must be a JSON object")

            op = req.get("operation")
            if op == "public_key":
                response: dict[str, Any] = {
                    "ok": True,
                    "authority": server.kernel.vault.public_metadata(),
                }
            elif op == "list_targets":
                response = {
                    "ok": True,
                    "targets": server.kernel.registry.list_specs(),
                }
            elif op == "verify":
                spec_id = str(req.get("specId") or "")
                expected_sha = req.get("expectedSpecSha256")
                if expected_sha is not None:
                    expected_sha = str(expected_sha)
                try:
                    oracle_id = OracleId(str(req.get("oracleId") or ""))
                except ValueError as exc:
                    raise ValueError(f"unsupported oracleId: {req.get('oracleId')!r}") from exc
                witness_b64 = req.get("witnessBase64")
                if not isinstance(witness_b64, str) or not witness_b64:
                    raise ValueError("witnessBase64 is required")
                witness_bytes = base64.b64decode(witness_b64.encode("ascii"), validate=True)
                patch_b64 = req.get("patchDiffBase64")
                patch_bytes: bytes | None = None
                if patch_b64 is not None:
                    if not isinstance(patch_b64, str) or not patch_b64:
                        raise ValueError("patchDiffBase64 must be a non-empty base64 string")
                    patch_bytes = base64.b64decode(patch_b64.encode("ascii"), validate=True)
                repetitions = int(req.get("repetitions", 2))
                min_violations = req.get("minViolations")
                if min_violations is not None:
                    min_violations = int(min_violations)
                require_sandbox = req.get("requireSandbox")
                if require_sandbox is not None:
                    require_sandbox = bool(require_sandbox)
                requires_untrusted_code = bool(req.get("requiresUntrustedCode", False))
                dev_server_only = bool(req.get("devServerOnly", False))
                control_env_raw = req.get("controlEnv")
                control_env = dict(control_env_raw) if isinstance(control_env_raw, dict) else None
                notes = str(req.get("notes") or "")

                receipt = server.kernel.verify(
                    spec_id,
                    oracle_id,
                    witness_bytes,
                    patch_diff=patch_bytes,
                    repetitions=repetitions,
                    min_violations=min_violations,
                    expected_spec_sha256=expected_sha,
                    require_sandbox=require_sandbox,
                    trust_boundary_override=self._effective_trust_boundary(peer_uid),
                    requires_untrusted_code=requires_untrusted_code,
                    dev_server_only=dev_server_only,
                    control_env=control_env,
                    notes=notes,
                )
                response = {
                    "ok": True,
                    "receipt": receipt.to_dict(),
                }
            elif op == "verify_chain":
                chain = req.get("chain")
                if not isinstance(chain, dict):
                    raise ValueError("chain must be a JSON object")
                sandbox = req.get("requireSandbox")
                receipt = server.kernel.verify_chain(
                    chain,
                    require_sandbox=None if sandbox is None else bool(sandbox),
                    trust_boundary_override=self._effective_trust_boundary(peer_uid),
                    notes=str(req.get("notes") or ""),
                )
                response = {"ok": True, "receipt": receipt.to_dict()}
            elif op in {"sign", "freeze", "register_target"}:
                raise PermissionError(
                    f"operation {op!r} is forbidden over the Verify-and-Attest RPC"
                )
            else:
                raise ValueError(f"unsupported operation: {op!r}")
        except Exception as exc:
            response = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

        self.wfile.write(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")


class VerifyAttestClient:
    """Thin pure-data Unix-socket client for untrusted Discovery workers."""

    def __init__(self, socket_path: Path, *, timeout_seconds: float = 120.0) -> None:
        self.socket_path = Path(socket_path)
        self.timeout_seconds = timeout_seconds

    def _request(self, payload: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(encoded) > MAX_RPC_BYTES:
            raise KernelError("RPC request exceeds maximum frame size")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout or self.timeout_seconds)
            client.connect(str(self.socket_path))
            client.sendall(encoded)
            chunks = bytearray()
            while b"\n" not in chunks:
                part = client.recv(65536)
                if not part:
                    break
                chunks.extend(part)
                if len(chunks) > MAX_RPC_BYTES:
                    raise KernelError("RPC response exceeds maximum frame size")
        if not chunks:
            raise KernelError("empty response from Verify-and-Attest daemon")
        resp = json.loads(bytes(chunks).split(b"\n", 1)[0].decode("utf-8"))
        if not isinstance(resp, dict):
            raise KernelError("invalid RPC response")
        if not resp.get("ok"):
            raise KernelError(str(resp.get("error") or "verification RPC failed"))
        return resp

    def public_key(self) -> dict[str, str]:
        return dict(self._request({"operation": "public_key"})["authority"])

    def list_targets(self) -> list[dict[str, Any]]:
        return list(self._request({"operation": "list_targets"})["targets"])

    def verify_chain(self, document: dict[str, Any], *, notes: str = "") -> dict[str, Any]:
        """A chain takes many runs, so the client waits up to an hour for its receipt."""
        request = {"operation": "verify_chain", "chain": document, "notes": notes}
        return dict(self._request(request, timeout=max(self.timeout_seconds, 3600.0))["receipt"])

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
        requires_untrusted_code: bool = False,
        dev_server_only: bool = False,
        control_env: dict[str, str] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "operation": "verify",
            "specId": spec_id,
            "oracleId": oracle_id.value,
            "witnessBase64": base64.b64encode(witness_bytes).decode("ascii"),
            "repetitions": repetitions,
        }
        if min_violations is not None:
            req["minViolations"] = min_violations
        if expected_spec_sha256 is not None:
            req["expectedSpecSha256"] = expected_spec_sha256
        if patch_diff is not None:
            req["patchDiffBase64"] = base64.b64encode(patch_diff).decode("ascii")
        if require_sandbox is not None:
            req["requireSandbox"] = require_sandbox
        if requires_untrusted_code:
            req["requiresUntrustedCode"] = True
        if dev_server_only:
            req["devServerOnly"] = True
        if control_env:
            req["controlEnv"] = dict(control_env)
        if notes:
            req["notes"] = notes
        return dict(self._request(req)["receipt"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--allow-uid", action="append", type=int, default=[])
    parser.add_argument("--socket-mode", type=lambda value: int(value, 8), default=0o660)
    parser.add_argument(
        "--isolated-boundary",
        action="store_true",
        help="Set only when the daemon runs across a real container/CI/UID boundary",
    )
    args = parser.parse_args(argv)

    endpoint = args.socket.expanduser().resolve()
    endpoint.parent.mkdir(parents=True, exist_ok=True)
    if endpoint.exists() or endpoint.is_symlink():
        raise RuntimeError(f"socket path already exists: {endpoint}")

    kernel = ProofKernel(args.state_dir)
    allowed = set(args.allow_uid or [os.getuid()])
    server = VerifyAttestServer(
        endpoint,
        kernel,
        allowed_uids=allowed,
        isolated_boundary=bool(args.isolated_boundary),
    )
    os.chmod(endpoint, args.socket_mode)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        endpoint.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
