from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
from pathlib import Path

import pytest

from krineon.coordinator.broker import SigningBroker
from krineon.store.dag import initialize, link_nodes, put_blob, search_nodes, upsert_node
from krineon.worker_cli import ALLOWED, _command
from scripts.experiment_control import (
    ExperimentControlError,
    public_authority,
    sign_control_file,
    verify_file,
)
from scripts.krineon_sdk import main as sdk_main
from scripts.research_harness import provision_workspace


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


def test_worker_surface_excludes_coordinator_signing_and_execution() -> None:
    assert _command(["--compact", "--campaign", "/tmp/c", "observe"]) == "observe"
    assert {"freeze", "hypothesize", "run-experiment", "replay"}.isdisjoint(ALLOWED)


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
def test_signing_broker_keeps_private_key_out_of_client_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    campaign = tmp_path / "campaign"
    campaign.mkdir()
    (campaign / "campaign.json").write_text("{}\n", encoding="utf-8")
    value = campaign / "record.json"
    value.write_text('{"producer":"test"}\n', encoding="utf-8")
    endpoint = tmp_path / "coordinator.sock"
    server = SigningBroker(endpoint, campaign, {os.getuid()})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("KRINEON_COORDINATOR_SOCKET", str(endpoint))
    try:
        authority = public_authority(campaign)
        signature = campaign / "record.sig"
        assert "privateKey" not in authority
        # Phase 0.2: blind caller-file signing over the socket is disabled
        with pytest.raises(ExperimentControlError):
            sign_control_file(campaign, value, signature)
        assert not signature.exists()
    finally:
        server.shutdown()
        server.server_close()
        endpoint.unlink(missing_ok=True)
        thread.join(timeout=2)

    monkeypatch.delenv("KRINEON_COORDINATOR_SOCKET", raising=False)
    local_signature = campaign / "record-local.sig"
    local_result = sign_control_file(campaign, value, local_signature)
    assert local_result["trustBoundary"] == "local-unisolated"
    assert verify_file(campaign / authority["publicKey"], value, local_signature)
