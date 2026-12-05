from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scripts.chromium_replay import CDPClient
from scripts.compile_context import compile_entry, discover_abi, semantic_flags
from scripts.directed_fuzzing import function_distances
from scripts.harness_synthesizer import libfuzzer_fdp_source
from scripts.web_websocket_broker import _frame
from scripts.web_cdp_runner import RUNTIME_AUDIT_HOOK
from scripts.web_contract import WebContractError
from scripts.web_execution_broker import WebExecutionBroker
from scripts.web_protocol_codecs import (
    graphql_alias_variant,
    grpc_web_frame,
    parse_grpc_web_frames,
    parse_rsc_rows,
    parse_websocket_frame,
    websocket_frame,
)


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang is unavailable")
def test_compile_database_drives_clang_ast_abi_and_exact_flags(tmp_path: Path) -> None:
    include = tmp_path / "include"
    include.mkdir()
    (include / "parser.h").write_text(
        "#include <stddef.h>\nint parse_packet(const unsigned char *data, size_t size);\n",
        encoding="utf-8",
    )
    source = tmp_path / "parser.c"
    source.write_text(
        '#include "parser.h"\nint parse_packet(const unsigned char *data, size_t size) { return size && data[0]; }\n',
        encoding="utf-8",
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": "parser.c",
                    "arguments": [
                        "clang",
                        "-I",
                        "include",
                        "-DKRINEON_FIXTURE=1",
                        "-std=c11",
                        "-c",
                        "parser.c",
                        "-o",
                        "parser.o",
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    entry = compile_entry(database, source)
    assert entry is not None
    flags = semantic_flags(entry, source)
    assert str(include.resolve()) in flags
    assert "-DKRINEON_FIXTURE=1" in flags
    abi = discover_abi(
        tmp_path,
        source,
        function="parse_packet",
        compile_commands=database,
    )
    assert abi is not None
    assert abi["abiProvider"] == "clang-ast"
    assert abi["function"].endswith("parse_packet")
    assert abi["cLinkageHeaders"] == ["include/parser.h"]
    assert [item["type"] for item in abi["parameters"]] == [
        "const unsigned char *",
        "size_t",
    ]

    entry["arguments"][1:3] = ["-Iinclude"]
    assert "-I" + str(include.resolve()) in semantic_flags(entry, source)


def test_c_header_is_wrapped_without_cpp_defaults_inside_extern_c() -> None:
    source = libfuzzer_fdp_source(
        {
            "headers": ["parser.h"],
            "cLinkageHeaders": ["parser.h"],
            "function": "parse_packet",
            "parameters": [],
        }
    )
    linkage = source.split('extern "C" {', 1)[1].split("}", 1)[0]
    assert '#include "parser.h"' in linkage
    assert "<cstddef>" not in linkage


def test_directed_distances_walk_reverse_call_graph() -> None:
    graph = {"entry": {"decode"}, "decode": {"danger"}, "other": set(), "danger": set()}
    assert function_distances(graph, ["danger"]) == {"danger": 0, "decode": 1, "entry": 2}


def test_modern_protocol_codecs_are_bounded_and_round_trip() -> None:
    frame = websocket_frame(b"hello", mask=b"1234")
    assert parse_websocket_frame(frame)["payload"] == b"hello"
    rows = parse_rsc_rows(b'1:J{"ok":true}\n2:Ttext\n')
    assert [row["id"] for row in rows] == [1, 2]
    assert graphql_alias_variant("ignored", "viewer", 2) == "query KrineonAliasDiff{k0:viewer k1:viewer}"
    grpc = grpc_web_frame(b"protobuf", text=True)
    assert parse_grpc_web_frames(grpc, text=True)[0]["payload"] == b"protobuf"


class _ChunkSocket:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks

    def recv(self, _size: int) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""


def test_websocket_broker_accepts_short_reads_and_handshake_buffer() -> None:
    wire = websocket_frame(b"hello", mask=b"1234")
    pending = bytearray(wire[:3])
    sock = _ChunkSocket([wire[3:4], wire[4:7], wire[7:]])
    assert parse_websocket_frame(_frame(sock, 1024, pending))["payload"] == b"hello"  # type: ignore[arg-type]


def test_workflow_variable_chaining_preserves_identity_binding() -> None:
    broker = object.__new__(WebExecutionBroker)
    broker.variable_uses = []
    broker.extracted_values = {
        ("create", "itemId"): {
            "value": "resource-42",
            "sha256": "a" * 64,
            "binding": {"identityId": "victim", "originId": "app"},
        }
    }
    consumer = {
        "id": "read",
        "identityId": "victim",
        "originId": "app",
        "body": {"id": "{{steps.create.extract.itemId}}"},
    }
    assert broker.resolve_step_values(consumer)["body"]["id"] == "resource-42"
    with pytest.raises(WebContractError, match="cross-identity"):
        broker.resolve_step_values({**consumer, "identityId": "attacker"})
    cross = broker.resolve_step_values(
        {**consumer, "identityId": "attacker", "allowCrossIdentityVariables": True}
    )
    assert cross["body"]["id"] == "resource-42"
    assert broker.variable_uses[-1]["crossIdentity"] is True


class _Socket:
    def __init__(self) -> None:
        self.sent: list[dict[str, object]] = []

    def send_text(self, value: str) -> None:
        self.sent.append(json.loads(value))


def test_cdp_fetch_falls_back_to_network_post_data_and_installs_runtime_hook() -> None:
    websocket = _Socket()
    client = CDPClient(websocket, "https://example.test", 100)  # type: ignore[arg-type]
    observed: list[dict[str, object]] = []
    client.request_body_loader = lambda request_id, _session: "large=multipart-body"
    client.request_admission_detail = lambda request: observed.append(request) is None or True
    client.handle_event(
        {
            "sessionId": "session-1",
            "method": "Fetch.requestPaused",
            "params": {
                "requestId": "fetch-1",
                "networkId": "network-1",
                "request": {
                    "url": "https://example.test/upload",
                    "method": "POST",
                    "hasPostData": True,
                },
            },
        },
        session_id="session-1",
    )
    assert observed[0]["postData"] == "large=multipart-body"
    assert websocket.sent[-1]["method"] == "Fetch.continueRequest"
    assert "securitypolicyviolation" in RUNTIME_AUDIT_HOOK
    assert "innerHTML" in RUNTIME_AUDIT_HOOK

    client.auto_attach_policy = True
    client.runtime_audit_script = RUNTIME_AUDIT_HOOK
    client.handle_event(
        {
            "method": "Target.attachedToTarget",
            "params": {
                "sessionId": "oopif-1",
                "targetInfo": {"type": "iframe"},
            },
        },
        session_id=None,
    )
    methods = [message["method"] for message in websocket.sent[-7:]]
    assert "Page.addScriptToEvaluateOnNewDocument" in methods
    assert "Fetch.enable" in methods
