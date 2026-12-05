#!/usr/bin/env python3
"""Policy-enforced WebSocket experiment adapter with bounded frame transcripts."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from experiment_control import ensure_authority, sign_file
    from web_budget import SharedWebBudget
    from web_contract import WebCampaignContract, WebContractError, atomic_json, redact, sha256_bytes
    from web_identity import IdentityBroker
    from web_policy import WebPolicyEngine, validate_step_envelope
    from web_protocol_codecs import parse_websocket_frame, websocket_frame
    from web_research_governance import binding_from
    from web_secret_store import SecretStore
    from web_workflow import load_object, verify
except ModuleNotFoundError:
    from scripts.experiment_control import ensure_authority, sign_file
    from scripts.web_budget import SharedWebBudget
    from scripts.web_contract import WebCampaignContract, WebContractError, atomic_json, redact, sha256_bytes
    from scripts.web_identity import IdentityBroker
    from scripts.web_policy import WebPolicyEngine, validate_step_envelope
    from scripts.web_protocol_codecs import parse_websocket_frame, websocket_frame
    from scripts.web_research_governance import binding_from
    from scripts.web_secret_store import SecretStore
    from scripts.web_workflow import load_object, verify


def _headers(sock: socket.socket, maximum: int = 64 * 1024) -> tuple[bytes, bytearray]:
    value = bytearray()
    while b"\r\n\r\n" not in value:
        chunk = sock.recv(4096)
        if not chunk:
            raise WebContractError("WebSocket closed during handshake")
        value.extend(chunk)
        if len(value) > maximum:
            raise WebContractError("WebSocket handshake headers exceed 64 KiB")
    head, extra = bytes(value).split(b"\r\n\r\n", 1)
    return head, bytearray(extra)


def _receive_exact(sock: socket.socket, size: int, pending: bytearray) -> bytes:
    while len(pending) < size:
        chunk = sock.recv(max(1, size - len(pending)))
        if not chunk:
            raise WebContractError("WebSocket closed during a frame")
        pending.extend(chunk)
    value = bytes(pending[:size])
    del pending[:size]
    return value


def _frame(sock: socket.socket, maximum: int, pending: bytearray | None = None) -> bytes:
    buffered = pending if pending is not None else bytearray()
    header = _receive_exact(sock, 2, buffered)
    length = header[1] & 0x7F
    extension = b""
    if length == 126:
        extension = _receive_exact(sock, 2, buffered)
        length = int.from_bytes(extension, "big")
    elif length == 127:
        extension = _receive_exact(sock, 8, buffered)
        length = int.from_bytes(extension, "big")
    if length > maximum:
        raise WebContractError("WebSocket response frame exceeds its cap")
    mask = _receive_exact(sock, 4, buffered) if header[1] & 0x80 else b""
    payload = _receive_exact(sock, length, buffered)
    return header + extension + mask + payload


def execute_step(
    *,
    campaign: Path,
    contract: WebCampaignContract,
    workflow: dict[str, Any],
    step: dict[str, Any],
    ledger: SharedWebBudget,
    output: Path,
    secret_store: SecretStore | None = None,
) -> dict[str, Any]:
    if str(step.get("operationClass") or "") != "websocket":
        raise WebContractError("WebSocket adapter requires operationClass=websocket")
    limits = validate_step_envelope(step)
    origin_id = str(step.get("originId") or "")
    origin = contract.origins.get(origin_id)
    if origin is None:
        raise WebContractError("WebSocket step uses an unknown origin")
    path = str(step.get("path") or "/")
    admitted = contract.admitted_request(
        origin_id=origin_id,
        path_or_url=path,
        method="GET",
        effect_class=str(step.get("effectClass") or "read-only"),
        operation="websocket",
        operation_class="websocket",
    )
    decision = WebPolicyEngine(contract).admit(
        origin_id=origin_id,
        url=admitted["url"],
        method="GET",
        effect_class=str(step.get("effectClass") or "read-only"),
        operation_class="websocket",
        intent=str(limits["intent"]),
        operation="websocket",
    )
    frames = step.get("frames", [])
    if not isinstance(frames, list) or len(frames) > 16:
        raise WebContractError("WebSocket adapter permits at most sixteen frames")
    identity_broker = IdentityBroker(
        contract,
        secret_store=secret_store,
        lease_root=campaign / "evidence" / "web" / "identity-leases",
    )
    identity = identity_broker.authorize(
        str(step.get("identityId") or "anonymous"),
        origin_id=origin_id,
        path_or_url=admitted["url"],
        transport="websocket",
    )
    credential = identity_broker.resolve(identity) if identity else ""
    encoded_frames: list[tuple[str, bytes, bool]] = []
    for item in frames:
        if not isinstance(item, dict):
            raise WebContractError("WebSocket frames must be objects")
        kind = str(item.get("kind") or "text")
        raw = (
            str(item.get("data") or "").encode()
            if kind == "text"
            else base64.b64decode(str(item.get("base64") or ""), validate=True)
        )
        if len(raw) > int(limits["maxInputBytes"]):
            raise WebContractError("WebSocket frame exceeds its input cap")
        encoded_frames.append((kind, raw, item.get("receive") is True))
    sent_budget = sum(len(raw) for _, raw, _ in encoded_frames)
    receive_count = sum(1 for _, _, receive in encoded_frames if receive)
    receive_budget = receive_count * int(limits["maxOutputBytes"])
    operation_id = "op-" + hashlib.sha256(
        f"{workflow['id']}\0{step['id']}\0{time.time_ns()}".encode()
    ).hexdigest()[:40]
    ledger.reserve(
        operation_id=operation_id,
        request_bytes=sent_budget,
        estimated_response_bytes=receive_budget,
        cleanup=False,
        adapter="websocket",
        origin_id=origin_id,
        websocket_bytes=sent_budget + receive_budget,
        lease_seconds=int(limits["timeoutSeconds"]) + 5,
        research_binding=binding_from(workflow, step),
    )
    key = base64.b64encode(os.urandom(16)).decode()
    parsed = urlsplit(admitted["url"])
    headers = [
        f"GET {admitted['path']} HTTP/1.1",
        f"Host: {decision.host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if identity:
        for name, value in identity_broker.injection_headers(identity, credential):
            headers.append(f"{name}: {value}")
    timeout = min(float(limits["timeoutSeconds"]), float(contract.raw["budget"]["maxWallSeconds"]))
    transport: socket.socket | None = None
    peer = ""
    started = time.monotonic()
    transcript: list[dict[str, Any]] = []
    received_bytes = 0
    cancellation_stop = threading.Event()
    cancellation_thread: threading.Thread | None = None
    try:
        for address in decision.addresses:
            try:
                transport = socket.create_connection((address, decision.port), timeout)
                peer = str(transport.getpeername()[0])
                WebPolicyEngine(contract).verify_connected(decision, peer)
                break
            except OSError:
                if transport:
                    transport.close()
                transport = None
        if transport is None:
            raise WebContractError("no authorized WebSocket destination was reachable")
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            transport = context.wrap_socket(transport, server_hostname=decision.sni)
        transport.settimeout(timeout)

        def cancel_transport() -> None:
            while not cancellation_stop.wait(0.05):
                if ledger.is_cancelled(operation_id):
                    if transport is not None:
                        try:
                            transport.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        transport.close()
                    return

        cancellation_thread = threading.Thread(
            target=cancel_transport,
            name=f"krineon-websocket-cancel-{operation_id}",
            daemon=True,
        )
        cancellation_thread.start()
        transport.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("latin-1"))
        response, pending = _headers(transport)
        lines = response.split(b"\r\n")
        if not lines or b" 101 " not in lines[0]:
            raise WebContractError("WebSocket upgrade did not return HTTP 101")
        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        accepted = next(
            (line.split(b":", 1)[1].strip().decode() for line in lines[1:] if line.lower().startswith(b"sec-websocket-accept:")),
            "",
        )
        if accepted != expected:
            raise WebContractError("WebSocket accept hash is invalid")
        for index, (kind, raw, receive) in enumerate(encoded_frames):
            transport.sendall(websocket_frame(raw, opcode=1 if kind == "text" else 2))
            transcript.append({"index": index, "direction": "sent", "kind": kind, "size": len(raw), "sha256": sha256_bytes(raw)})
            if receive:
                decoded = parse_websocket_frame(
                    _frame(transport, int(limits["maxOutputBytes"]), pending)
                )
                received_bytes += len(decoded["payload"])
                transcript.append({"index": index, "direction": "received", "opcode": decoded["opcode"], "size": len(decoded["payload"]), "sha256": sha256_bytes(decoded["payload"])})
        transport.sendall(websocket_frame(b"", opcode=8))
        ledger.reconcile_response(
            operation_id,
            received_bytes,
            websocket_bytes=sent_budget + received_bytes,
        )
    except Exception as exc:
        ledger.abort(operation_id, f"{type(exc).__name__}: {exc}")
        raise
    finally:
        cancellation_stop.set()
        if transport is not None:
            transport.close()
        if cancellation_thread is not None:
            cancellation_thread.join(timeout=1)
    record = {
        "schemaVersion": 1,
        "producer": "krineon-websocket-broker",
        "workflowId": workflow["id"],
        "stepId": step["id"],
        "identityId": identity.id if identity else "anonymous",
        "peer": peer,
        "elapsedMs": int((time.monotonic() - started) * 1000),
        "transcript": transcript,
    }
    output.mkdir(parents=True, exist_ok=False)
    observation = output / "websocket-observation.json"
    atomic_json(observation, redact(record, [credential]), mode=0o600)
    authority = ensure_authority(campaign)
    sign_file(
        Path(authority["privateKey"]),
        observation,
        observation.with_suffix(".json.sig"),
    )
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign")
    parser.add_argument("contract")
    parser.add_argument("workflow")
    parser.add_argument("--signature")
    parser.add_argument("--step", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--ledger")
    parser.add_argument("--secret-store")
    args = parser.parse_args(argv)
    campaign = Path(args.campaign).expanduser().resolve()
    contract_path = Path(args.contract).expanduser().resolve()
    workflow_path = Path(args.workflow).expanduser().resolve()
    signature = (
        Path(args.signature).expanduser().resolve()
        if args.signature
        else workflow_path.with_suffix(workflow_path.suffix + ".sig")
    )
    try:
        contract = WebCampaignContract.load(contract_path)
        check = verify(campaign, contract_path, workflow_path, signature)
        if not check["passed"]:
            raise WebContractError("workflow approval failed: " + ", ".join(check["errors"]))
        workflow = load_object(workflow_path)
        matches = [item for item in workflow["steps"] if item.get("id") == args.step]
        if len(matches) != 1:
            raise WebContractError("--step must select exactly one workflow step")
        ledger_path = (
            Path(args.ledger).expanduser().resolve()
            if args.ledger
            else campaign / "evidence" / "web" / "budget-ledger.sqlite3"
        )
        result = execute_step(
            campaign=campaign,
            contract=contract,
            workflow=workflow,
            step=matches[0],
            ledger=SharedWebBudget(contract, ledger_path),
            output=Path(args.output).expanduser().resolve(),
            secret_store=(
                SecretStore(
                    args.secret_store,
                    forbidden_root=campaign,
                    forbidden_roots=contract.raw["requestInputs"].get("sourceRoots", []),
                )
                if args.secret_store
                else None
            ),
        )
        print(json.dumps({"stepId": result["stepId"], "frames": len(result["transcript"])}, indent=2))
        return 0
    except (OSError, ValueError, WebContractError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
