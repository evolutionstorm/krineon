"""Phase 2 unit tests for WebBrokerDriver, PrincipalVault, scope checks, and redaction."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from krineon.kernel import (
    ExecutionRequest,
    IngressSpec,
    KernelError,
    OracleId,
    PrincipalCredentials,
    PrincipalVault,
    ProofKernel,
    TargetKind,
    TargetSpec,
    VerdictStatus,
    WebBrokerDriver,
    WebScopeContract,
    redact_secrets,
)
from krineon.kernel.drivers.web_broker import _LoopbackOOBListener


class _LocalTenantFixtureHandler(BaseHTTPRequestHandler):
    store: dict[str, dict[str, str]] = {}

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _caller_tenant(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth == "Bearer token-alpha-12345678":
            return "alpha"
        if auth == "Bearer token-beta-87654321":
            return "beta"
        return None

    def do_GET(self) -> None:  # noqa: N802
        caller = self._caller_tenant()
        if caller is None:
            self._send_json(401, {"error": "unauthorized"})
            return
        if self.path == "/api/items/alpha":
            # Intentional fixture missing tenant check to verify differential oracle
            item = dict(self.store.get("alpha", {"note": "empty"}))
            item["echoAuth"] = self.headers.get("Authorization", "")
            self._send_json(200, item)
            return
        if self.path == "/api/items/beta":
            self._send_json(200, dict(self.store.get("beta", {"note": "beta-only"})))
            return
        self._send_json(404, {"error": "not-found"})

    def do_POST(self) -> None:  # noqa: N802
        caller = self._caller_tenant()
        if caller is None:
            self._send_json(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length") or "0")
        data = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
        if self.path == "/api/items/alpha":
            self.store["alpha"] = {"note": str(data.get("note", ""))}
            self._send_json(200, {"updated": True, "tenant": "alpha"})
            return
        self._send_json(404, {"error": "not-found"})


class WebBrokerDriverTests(unittest.TestCase):
    def setUp(self) -> None:
        _LocalTenantFixtureHandler.store = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalTenantFixtureHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def _make_vault(self) -> PrincipalVault:
        return PrincipalVault(
            {
                "alice": PrincipalCredentials(
                    principal_id="alice",
                    tenant="alpha",
                    headers={"Authorization": "Bearer token-alpha-12345678"},
                    cookies={"sid": "alice-session-cookie"},
                ),
                "bob": PrincipalCredentials(
                    principal_id="bob",
                    tenant="beta",
                    headers={"Authorization": "Bearer token-beta-87654321"},
                    cookies={"sid": "bob-session-cookie"},
                ),
            }
        )

    def test_scope_contract_blocks_out_of_scope_origins_methods_and_paths(self) -> None:
        scope = WebScopeContract(
            allowed_origins=(self.origin,),
            allowed_methods=("GET", "POST"),
            allowed_path_prefixes=("/api/",),
            max_requests_per_run=4,
        )
        scope.validate_request("GET", f"{self.origin}/api/items/alpha")
        with self.assertRaises(KernelError):
            scope.validate_request("DELETE", f"{self.origin}/api/items/alpha")
        with self.assertRaises(KernelError):
            scope.validate_request("GET", "http://other.invalid/api/items/alpha")
        with self.assertRaises(KernelError):
            scope.validate_request("GET", f"{self.origin}/admin/settings")

    def test_cross_tenant_read_mutation_and_secret_redaction_via_kernel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = WebBrokerDriver(vault=self._make_vault())
            kernel = ProofKernel(root / "state", drivers={TargetKind.WEB_CONTRACT: driver})

            baseline_read = json.dumps(
                {
                    "ownerPrincipal": "alice",
                    "actorPrincipal": "bob",
                    "ownerSeedStep": {"method": "POST", "path": "/api/items/alpha", "json": {"note": "{verifierCanary}"}},
                    "actorSteps": [{"method": "GET", "path": "/api/items/beta"}],
                }
            ).encode("utf-8")
            witness_read = json.dumps(
                {
                    "ownerPrincipal": "alice",
                    "actorPrincipal": "bob",
                    "ownerSeedStep": {"method": "POST", "path": "/api/items/alpha", "json": {"note": "{verifierCanary}"}},
                    "actorSteps": [{"method": "GET", "path": "/api/items/alpha"}],
                }
            ).encode("utf-8")

            spec = TargetSpec(
                spec_id="local-tenant-app",
                kind=TargetKind.WEB_CONTRACT,
                source_uri=self.origin,
                revision="c" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=baseline_read,
                metadata={
                    "webContract": {
                        "allowedOrigins": [self.origin],
                        "allowedMethods": ["GET", "POST"],
                        "allowedPathPrefixes": ["/api/"],
                        "maxRequestsPerRun": 8,
                    }
                },
            )
            kernel.registry.register(spec)
            read_receipt = kernel.verify(
                "local-tenant-app",
                OracleId.WEB_CROSS_TENANT_READ,
                witness_read,
                repetitions=2,
                require_sandbox=True,
            )
            self.assertEqual(read_receipt.status, VerdictStatus.CONFIRMED, read_receipt.to_dict())

            # Verify stored telemetry blobs never retain vault bearer tokens
            blob_sha = read_receipt.telemetry_blobs["witnessRuns"][0]["webObservationsSha256"]
            stored = kernel.blobs.get(blob_sha).decode("utf-8")
            self.assertNotIn("token-alpha-12345678", stored)
            self.assertNotIn("token-beta-87654321", stored)
            self.assertIn("[REDACTED]", stored)

            # Verify unauthorized cross-tenant mutation oracle
            baseline_mut = json.dumps(
                {
                    "ownerPrincipal": "alice",
                    "actorPrincipal": "bob",
                    "ownerSeedStep": {"method": "POST", "path": "/api/items/alpha", "json": {"note": "initial"}},
                    "ownerStateCheckStep": {"method": "GET", "path": "/api/items/alpha"},
                    "actorSteps": [{"method": "GET", "path": "/api/items/beta"}],
                }
            ).encode("utf-8")
            witness_mut = json.dumps(
                {
                    "ownerPrincipal": "alice",
                    "actorPrincipal": "bob",
                    "ownerSeedStep": {"method": "POST", "path": "/api/items/alpha", "json": {"note": "initial"}},
                    "ownerStateCheckStep": {"method": "GET", "path": "/api/items/alpha"},
                    "actorSteps": [
                        {"method": "POST", "path": "/api/items/alpha", "json": {"note": "{verifierCanary}"}}
                    ],
                }
            ).encode("utf-8")
            mut_spec = TargetSpec(
                spec_id="local-tenant-mut",
                kind=TargetKind.WEB_CONTRACT,
                source_uri=self.origin,
                revision="d" * 64,
                ingress=IngressSpec(kind="http-steps"),
                benign_baseline=baseline_mut,
                metadata=spec.metadata,
            )
            kernel.registry.register(mut_spec)
            mut_receipt = kernel.verify(
                "local-tenant-mut",
                OracleId.WEB_AUTHZ_MUTATION,
                witness_mut,
                repetitions=2,
                require_sandbox=True,
            )
            self.assertEqual(mut_receipt.status, VerdictStatus.CONFIRMED, mut_receipt.to_dict())

    def test_loopback_oob_listener_and_redaction_helper(self) -> None:
        import urllib.request

        with _LoopbackOOBListener() as listener:
            url = f"{listener.base_url}/cb/token-9988"
            with urllib.request.urlopen(url, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
            self.assertEqual(len(listener.receipts), 1)
            self.assertIn("token-9988", listener.receipts[0]["token"])

        scrubbed = redact_secrets(
            "Authorization: Bearer topsecretvalue12345 custom=mysecret123",
            ["mysecret123"],
        )
        self.assertNotIn("topsecretvalue12345", scrubbed)
        self.assertNotIn("mysecret123", scrubbed)
        self.assertIn("[REDACTED]", scrubbed)


if __name__ == "__main__":
    unittest.main()
