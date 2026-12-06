"""Regression tests for the Phase 1 architectural unification and Verify-and-Attest boundary."""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import threading
from pathlib import Path

import pytest

from krineon.kernel import (
    Driver,
    ExecutionRequest,
    IngressSpec,
    KernelError,
    OracleId,
    ProofKernel,
    RawTelemetry,
    TargetKind,
    TargetSpec,
    VerifyAttestClient,
    VerifyAttestServer,
    verify_receipt_signature,
)
from krineon.store.dag import initialize, link_nodes, put_blob, search_nodes, upsert_node
from scripts.krineon_sdk import main as sdk_main
from scripts.research_harness import provision_workspace


class _DemoKasanDriver(Driver):
    sandbox_kind = "microvm-demo"
    is_isolated = True

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        if request.witness_bytes == b"trigger-kasan":
            return RawTelemetry(
                exit_code=1,
                signal_name=None,
                target_pid=101,
                timed_out=False,
                vm_serial_log=b"[   1.234] BUG: KASAN: slab-use-after-free in demo_recv+0x40/0x80\n",
                sandbox_kind=self.sandbox_kind,
                nonce_hex=request.nonce_hex,
            )
        return RawTelemetry(
            exit_code=0,
            signal_name=None,
            target_pid=100,
            timed_out=False,
            vm_serial_log=b"[   0.500] clean guest boot\n",
            sandbox_kind=self.sandbox_kind,
            nonce_hex=request.nonce_hex,
        )


def test_canonical_dag_is_versioned_searchable_and_relational() -> None:
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA foreign_keys=ON")
    initialize(connection)
    blob = put_blob(connection, b'{"proof":true}', media_type="application/json")
    upsert_node(
        connection,
        "OBS-1",
        "observation",
        title="Detached buffer alias",
        body="remote bytes changed an application-owned chunk",
        blob_sha256=blob,
        campaign_epoch="deadbeef",
    )
    upsert_node(connection, "HYP-1", "hypothesis", title="lifetime mismatch")
    link_nodes(connection, "HYP-1", "supported-by", "OBS-1")
    connection.commit()

    assert connection.execute("SELECT max(version) FROM canonical_schema_migrations").fetchone()[0] == 1
    assert search_nodes(connection, '"remote bytes"')[0]["nodeId"] == "OBS-1"
    assert connection.execute("SELECT edge_kind FROM canonical_edges").fetchone()[0] == "supported-by"


def test_worker_freeze_command_is_retired(tmp_path: Path) -> None:
    campaign = tmp_path / "campaign"
    campaign.mkdir()
    (campaign / "campaign.json").write_text("{}\n", encoding="utf-8")
    target = campaign / "bin"
    target.write_bytes(b"fake")
    assert sdk_main(["--campaign", str(campaign), "freeze", "bin"]) != 0
    assert "frozenTargetArtifacts" not in json.loads((campaign / "campaign.json").read_text(encoding="utf-8"))


def test_workspace_gets_only_lane_scoped_context(tmp_path: Path) -> None:
    campaign = tmp_path / "campaign"
    (campaign / "tasks").mkdir(parents=True)
    (campaign / "campaign.json").write_text(
        json.dumps({"profile": "critical-rce", "commit": "pinned"}) + "\n",
        encoding="utf-8",
    )
    (campaign / "tasks" / "lane.md").write_text("objective\n", encoding="utf-8")
    (campaign / "lane-activation.json").write_text(
        json.dumps(
            {
                "lanes": [
                    {
                        "laneId": "focused-lane",
                        "contextFiles": ["references/safety.md"],
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )

    workspace, _ = provision_workspace(
        campaign,
        {"profile": "critical-rce", "commit": "pinned"},
        "worker",
        "task",
        1,
        "tasks/lane.md",
        "focused-lane",
    )
    assignment = json.loads((workspace / "KRINEON_ASSIGNMENT.json").read_text())
    assert assignment["contextFiles"] == ["references/safety.md"]
    assert (workspace / "KRINEON_CONTEXT" / "references" / "safety.md").is_file()
    compatibility = list((workspace / "KRINEON_REFERENCES").iterdir())
    assert [item.name for item in compatibility] == ["safety.md"]
    assert compatibility[0].is_symlink()


def test_compact_is_a_global_sdk_output_contract(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "campaign.json").write_text(
        json.dumps({"observationEpoch": "test"}) + "\n", encoding="utf-8"
    )
    assert sdk_main(["--compact", "--campaign", str(tmp_path), "status"]) == 0
    output = capsys.readouterr().out
    assert len(output.strip().splitlines()) == 1
    assert json.loads(output)["campaign"] == str(tmp_path)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL is unavailable")
def test_verify_attest_daemon_never_blind_signs_and_signs_only_executed_verdicts(
    tmp_path: Path,
) -> None:
    kernel = ProofKernel(
        tmp_path / "verifier-state",
        drivers={TargetKind.KERNEL_IMAGE: _DemoKasanDriver()},
    )
    spec = TargetSpec(
        spec_id="kernel-demo",
        kind=TargetKind.KERNEL_IMAGE,
        source_uri="/images/bzImage",
        revision="a" * 64,
        ingress=IngressSpec(kind="syz-prog"),
        benign_baseline=b"benign-prog",
    )
    spec_sha = kernel.registry.register(spec)
    endpoint = tmp_path / "verifier.sock"
    server = VerifyAttestServer(
        endpoint,
        kernel,
        allowed_uids={os.getuid()},
        isolated_boundary=True,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = VerifyAttestClient(endpoint)
        authority = client.public_key()
        assert "privateKey" not in authority
        assert "publicKeyPem" in authority

        # Raw blind-sign and target-mutation operations are strictly forbidden
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw_sock:
            raw_sock.connect(str(endpoint))
            raw_sock.sendall(b'{"operation":"sign","value":"forged.json"}\n')
            resp = json.loads(raw_sock.recv(65536).decode("utf-8"))
        assert resp["ok"] is False

        with pytest.raises(KernelError):
            client._request({"operation": "register_target", "spec": spec.to_dict()})

        # Executing a real pure-data derivation produces an ECDSA-P256-signed receipt
        receipt = client.verify(
            "kernel-demo",
            OracleId.KASAN_SPLAT,
            b"trigger-kasan",
            expected_spec_sha256=spec_sha,
            repetitions=2,
        )
        assert receipt["status"] == "confirmed"
        assert receipt["proofTier"] == "stock-ingress"
        assert receipt["trustBoundary"] == "isolated-verifier"
        assert verify_receipt_signature(receipt, authority["publicKeyPem"])
    finally:
        server.shutdown()
        server.server_close()
        endpoint.unlink(missing_ok=True)
        thread.join(timeout=2)
