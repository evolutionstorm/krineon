#!/usr/bin/env python3
"""Learn draft web workflow contracts from retained Chromium traffic.

This module performs no network activity.  It verifies retained artifact
hashes, correlates value-free JSON response evidence with later request
locations, and emits review-required operation and forbidden-terminal drafts.
It never promotes learned traffic to an executable web operation contract.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, unquote, urlsplit

try:
    from .experiment_control import verify_file
    from .web_contract import WebContractError, atomic_json
except ImportError:
    from experiment_control import verify_file
    from web_contract import WebContractError, atomic_json


MAX_EVENTS = 250_000
MAX_SEQUENCE_DEPTH = 8
MAX_SCALAR_EVIDENCE_BYTES = 128 * 1024 * 1024
SENSITIVE_HEADER = re.compile(r"^(?:authorization|cookie|proxy-authorization|set-cookie)$", re.I)
SENSITIVE_FIELD = re.compile(
    r"(?:password|passwd|secret|credential|authorization|cookie|api[_-]?key)", re.I
)
TOKEN_FIELD = re.compile(r"(?:token|nonce|csrf|xsrf|state|code|ticket|capability|signature)", re.I)
ID_FIELD = re.compile(r"(?:^|[_-])(?:id|uuid|guid|key)(?:$|[_-])", re.I)
CAMEL_ID_FIELD = re.compile(r"(?:Id|ID|Uuid|UUID|Guid|GUID|Key)$")
STATUS_FIELD = re.compile(r"(?:status|state|phase|stage|result)", re.I)
VERSION_FIELD = re.compile(r"(?:version|revision|generation|etag|sequence|cursor)", re.I)
TIME_FIELD = re.compile(r"(?:time|timestamp|created|updated|expires|expiry|date|at)$", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
ISO_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}[T ][0-2]\d:[0-5]\d")
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
PRIVILEGED_PATH = re.compile(
    r"(?:admin|private|internal|secret|credential|billing|export|audit|token|key|member|invite)", re.I
)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def stable_id(prefix: str, *values: Any) -> str:
    return f"{prefix}-{sha256_bytes(canonical(values))[:20]}"


def scalar_hash(value: Any) -> str:
    return sha256_bytes(str(value).encode("utf-8", "surrogatepass"))


def evidence_url(value: str) -> str:
    parsed = urlsplit(value)
    query = "&".join(f"{name}={{value}}" for name, _ in parse_qsl(parsed.query, keep_blank_values=True))
    host = parsed.hostname or ""
    if parsed.port is not None:
        host += f":{parsed.port}"
    return f"{parsed.scheme}://{host}{parsed.path}" + (f"?{query}" if query else "")


def classify_value(path: str, value_type: str, value_length: int) -> str:
    leaf = path.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")
    if TOKEN_FIELD.search(leaf):
        return "opaque-token"
    if ID_FIELD.search(leaf) or CAMEL_ID_FIELD.search(leaf):
        return "resource-id"
    if STATUS_FIELD.search(leaf):
        return "status-enum"
    if VERSION_FIELD.search(leaf):
        return "version"
    if TIME_FIELD.search(leaf):
        return "timestamp"
    if value_type == "str" and value_length == 36:
        return "uuid-candidate"
    return "scalar"


def classify_request_value(name: str, value: Any) -> str:
    text = str(value)
    if TOKEN_FIELD.search(name):
        return "opaque-token"
    if ID_FIELD.search(name) or CAMEL_ID_FIELD.search(name) or UUID.match(text):
        return "resource-id" if not UUID.match(text) else "uuid-candidate"
    if STATUS_FIELD.search(name):
        return "status-enum"
    if VERSION_FIELD.search(name):
        return "version"
    if TIME_FIELD.search(name) or ISO_TIME.match(text):
        return "timestamp"
    return "scalar"


def flatten_request_json(value: Any, path: str = "$") -> Iterable[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, item in list(value.items())[:1000]:
            key_text = str(key)
            if SENSITIVE_FIELD.search(key_text) and not TOKEN_FIELD.search(key_text):
                continue
            escaped = key_text.replace("~", "~0").replace("/", "~1")[:240]
            yield from flatten_request_json(item, f"{path}/{escaped}")
    elif isinstance(value, list):
        for index, item in enumerate(value[:1000]):
            yield from flatten_request_json(item, f"{path}/{index}")
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        if str(value):
            yield path, value


def request_occurrences(request: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    url = str(request.get("url") or "")
    parsed = urlsplit(url)
    for index, segment in enumerate(part for part in parsed.path.split("/") if part):
        value = unquote(segment)
        result.append(
            {
                "location": f"url.pathSegments[{index}]",
                "name": f"path-{index}",
                "valueSha256": scalar_hash(value),
                "kind": classify_request_value(f"path-{index}", value),
            }
        )
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        result.append(
            {
                "location": f"url.query.{name}",
                "name": name,
                "valueSha256": scalar_hash(value),
                "kind": classify_request_value(name, value),
            }
        )
    headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
    for name, value in headers.items():
        if SENSITIVE_HEADER.match(str(name)):
            continue
        result.append(
            {
                "location": f"headers.{str(name).lower()}",
                "name": str(name),
                "valueSha256": scalar_hash(value),
                "kind": classify_request_value(str(name), value),
            }
        )
    post_data = request.get("postData")
    if isinstance(post_data, str) and len(post_data.encode("utf-8")) <= 4 * 1024 * 1024:
        try:
            parsed_body = json.loads(post_data)
        except json.JSONDecodeError:
            parsed_body = None
        if parsed_body is not None:
            for path, value in flatten_request_json(parsed_body):
                name = path.rsplit("/", 1)[-1]
                result.append(
                    {
                        "location": f"body{path[1:]}",
                        "name": name,
                        "valueSha256": scalar_hash(value),
                        "kind": classify_request_value(name, value),
                    }
                )
        else:
            for name, value in parse_qsl(post_data, keep_blank_values=True):
                result.append(
                    {
                        "location": f"body.form.{name}",
                        "name": name,
                        "valueSha256": scalar_hash(value),
                        "kind": classify_request_value(name, value),
                    }
                )
    return result[:10000]


def operation_key(request: dict[str, Any]) -> tuple[str, str]:
    parsed = urlsplit(str(request.get("url") or ""))
    segments = []
    for segment in parsed.path.split("/"):
        decoded = unquote(segment)
        if UUID.match(decoded) or decoded.isdigit() or len(decoded) >= 24 and re.fullmatch(r"[0-9a-f-]+", decoded, re.I):
            segments.append("{resource}")
        else:
            segments.append(segment)
    return str(request.get("method") or "GET").upper(), "/".join(segments) or "/"


def load_journey(directory: Path, public_key: Path | None = None) -> dict[str, Any]:
    observation_path = directory / "browser-observation.json"
    signature_path = directory / "browser-observation.json.sig"
    observation = json.loads(observation_path.read_text(encoding="utf-8"))
    if not isinstance(observation, dict):
        raise WebContractError(f"browser observation must be an object: {observation_path}")
    signature_verified = False
    if public_key is not None:
        if not verify_file(public_key, observation_path, signature_path):
            raise WebContractError(f"invalid browser observation signature: {observation_path}")
        signature_verified = True
    events_path = directory / "cdp-events.redacted.json"
    if sha256_bytes(events_path.read_bytes()) != str(observation.get("cdpEventsSha256") or ""):
        raise WebContractError(f"CDP event hash mismatch: {events_path}")
    events = json.loads(events_path.read_text(encoding="utf-8"))
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise WebContractError("CDP evidence must contain at most 250000 events")
    scalar_name = str(observation.get("jsonResponseScalarEvidence") or "")
    if not scalar_name:
        raise WebContractError("browser observation has no JSON scalar evidence")
    scalar_relative = Path(scalar_name)
    if scalar_relative.is_absolute() or ".." in scalar_relative.parts:
        raise WebContractError("JSON scalar evidence path is unsafe")
    scalar_path = (directory / scalar_relative).resolve()
    scalar_path.relative_to(directory.resolve())
    if scalar_path.stat().st_size > MAX_SCALAR_EVIDENCE_BYTES:
        raise WebContractError("JSON scalar evidence exceeds 128 MiB")
    if sha256_bytes(scalar_path.read_bytes()) != str(observation.get("jsonResponseScalarEvidenceSha256") or ""):
        raise WebContractError(f"JSON scalar evidence hash mismatch: {scalar_path}")
    scalar_evidence = json.loads(scalar_path.read_text(encoding="utf-8"))
    if (
        not isinstance(scalar_evidence, dict)
        or scalar_evidence.get("kind") != "krineon-json-response-scalar-evidence"
        or not isinstance(scalar_evidence.get("responses"), list)
        or len(scalar_evidence["responses"]) > 1000
    ):
        raise WebContractError("JSON scalar evidence has an invalid schema or response count")
    for response in scalar_evidence["responses"]:
        if (
            not isinstance(response, dict)
            or not isinstance(response.get("scalars"), list)
            or len(response["scalars"]) > 10000
        ):
            raise WebContractError("JSON scalar evidence has an invalid scalar list")
    return {
        "directory": str(directory),
        "observation": observation,
        "events": events,
        "scalarEvidence": scalar_evidence,
        "signatureVerified": signature_verified,
    }


def analyze_journey(journey: dict[str, Any]) -> dict[str, Any]:
    observation = journey["observation"]
    run_id = str(observation.get("runId") or journey["directory"])
    requests: dict[str, dict[str, Any]] = {}
    responses: dict[str, dict[str, Any]] = {}
    for event_index, event in enumerate(journey["events"]):
        if not isinstance(event, dict):
            continue
        params = event.get("params") if isinstance(event.get("params"), dict) else {}
        request_id = str(params.get("requestId") or "")
        if event.get("method") == "Network.requestWillBeSent":
            request = params.get("request") if isinstance(params.get("request"), dict) else {}
            requests[request_id] = {
                "requestId": request_id,
                "eventIndex": event_index,
                "request": request,
                "response": {},
            }
        elif event.get("method") == "Network.responseReceived":
            response = params.get("response") if isinstance(params.get("response"), dict) else {}
            responses[request_id] = response
            requests.setdefault(
                request_id,
                {"requestId": request_id, "eventIndex": event_index, "request": {}, "response": {}},
            )["response"] = response

    produced: list[dict[str, Any]] = []
    for response in journey["scalarEvidence"].get("responses", []):
        request_id = str(response.get("requestId") or "")
        producer_request = requests.get(request_id, {})
        for scalar in response.get("scalars", []):
            path = str(scalar.get("path") or "")
            produced.append(
                {
                    "producerRequestId": request_id,
                    "producerRunId": run_id,
                    "producerEventIndex": int(response.get("eventIndex") or producer_request.get("eventIndex") or 0),
                    "responsePath": path,
                    "valueSha256": str(scalar.get("valueSha256") or ""),
                    "kind": classify_value(
                        path,
                        str(scalar.get("valueType") or ""),
                        int(scalar.get("valueLength") or 0),
                    ),
                }
            )

    consumers_by_hash: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for request_id, entry in requests.items():
        for occurrence in request_occurrences(entry["request"]):
            consumers_by_hash[occurrence["valueSha256"]].append(
                {
                    **occurrence,
                    "consumerRequestId": request_id,
                    "consumerRunId": run_id,
                    "consumerEventIndex": entry["eventIndex"],
                }
            )
    correlations: list[dict[str, Any]] = []
    for source in produced:
        for consumer in consumers_by_hash.get(source["valueSha256"], []):
            if consumer["consumerEventIndex"] <= source["producerEventIndex"]:
                continue
            correlations.append(
                {
                    "id": stable_id("WTC", observation.get("runId"), source, consumer),
                    **source,
                    **consumer,
                    "kind": source["kind"] if source["kind"] != "scalar" else consumer["kind"],
                    "evidence": {
                        "producer": f"json-response-scalar-evidence.json:{source['producerRequestId']}:{source['responsePath']}",
                        "consumer": f"cdp-events.redacted.json:{consumer['consumerEventIndex']}:{consumer['location']}",
                    },
                    "ordering": "later-in-same-journey",
                }
            )

    return {
        "journey": journey,
        "requests": requests,
        "correlations": correlations,
        "produced": produced,
        "consumers": [item for values in consumers_by_hash.values() for item in values],
        "responses": responses,
    }


def cross_journey_correlations(analyzed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Correlate high-signal values between independently captured actors."""

    consumers: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    for result in analyzed:
        for occurrence in result["consumers"]:
            consumers[occurrence["valueSha256"]].append((result, occurrence))
    correlations: list[dict[str, Any]] = []
    for producer_result in analyzed:
        producer_directory = producer_result["journey"]["directory"]
        for source in producer_result["produced"]:
            if source["kind"] not in {
                "opaque-token",
                "resource-id",
                "uuid-candidate",
                "version",
                "timestamp",
            }:
                continue
            for consumer_result, consumer in consumers.get(source["valueSha256"], []):
                if consumer["consumerRunId"] == source["producerRunId"]:
                    continue
                consumer_directory = consumer_result["journey"]["directory"]
                correlations.append(
                    {
                        "id": stable_id("WTC-XACTOR", source, consumer),
                        **source,
                        **consumer,
                        "kind": source["kind"] if source["kind"] != "scalar" else consumer["kind"],
                        "evidence": {
                            "producer": f"{producer_directory}/json-response-scalar-evidence.json:{source['producerRequestId']}:{source['responsePath']}",
                            "consumer": f"{consumer_directory}/cdp-events.redacted.json:{consumer['consumerEventIndex']}:{consumer['location']}",
                        },
                        "ordering": "cross-journey-application-observed-transfer",
                    }
                )
    return correlations[:100000]


def _actor(observation: dict[str, Any], signature_verified: bool) -> dict[str, Any]:
    identity = observation.get("identity") if isinstance(observation.get("identity"), dict) else {}
    return {
        "id": str(observation.get("identityId") or "anonymous"),
        "tenant": str(observation.get("expectedTenant") or identity.get("tenant") or ""),
        "roles": [str(item) for item in identity.get("roles", [])],
        "session": str(identity.get("session") or ""),
        "evidenceSignatureVerified": signature_verified,
        "reviewRequired": True,
    }


def build_draft_graph(analyzed: list[dict[str, Any]], *, max_depth: int = MAX_SEQUENCE_DEPTH) -> dict[str, Any]:
    operation_groups: dict[tuple[str, str, str], list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    request_to_operation: dict[tuple[str, str], str] = {}
    actors: dict[str, dict[str, Any]] = {}
    correlations = [
        correlation for result in analyzed for correlation in result["correlations"]
    ]
    correlations.extend(cross_journey_correlations(analyzed))
    correlations_by_producer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    correlations_by_consumer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    response_values_by_producer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for result in analyzed:
        for source in result["produced"]:
            response_values_by_producer[
                (source["producerRunId"], source["producerRequestId"])
            ].append(source)
    for correlation in correlations:
        correlations_by_producer[
            (correlation["producerRunId"], correlation["producerRequestId"])
        ].append(correlation)
        correlations_by_consumer[
            (correlation["consumerRunId"], correlation["consumerRequestId"])
        ].append(correlation)
    for result in analyzed:
        observation = result["journey"]["observation"]
        actor = _actor(observation, result["journey"]["signatureVerified"])
        actors[actor["id"]] = actor
        run_id = str(observation.get("runId") or result["journey"]["directory"])
        for request_id, entry in result["requests"].items():
            method, path = operation_key(entry["request"])
            key = actor["id"], method, path
            operation_groups[key].append((result, entry))
            request_to_operation[(run_id, request_id)] = stable_id("WOP-DRAFT", *key)

    operations: list[dict[str, Any]] = []
    for (actor_id, method, path), observations in sorted(operation_groups.items()):
        operation_id = stable_id("WOP-DRAFT", actor_id, method, path)
        produced_values: dict[str, dict[str, Any]] = {}
        prerequisites: dict[str, dict[str, Any]] = {}
        resource_bindings: dict[str, dict[str, Any]] = {}
        statuses: set[int] = set()
        state_hints: dict[str, dict[str, Any]] = {}
        evidence_refs: list[str] = []
        for result, entry in observations:
            observation = result["journey"]["observation"]
            run_id = str(observation.get("runId") or result["journey"]["directory"])
            request_id = entry["requestId"]
            status = int(entry.get("response", {}).get("status") or 0)
            if status:
                statuses.add(status)
            for source in response_values_by_producer[(run_id, request_id)]:
                if source["kind"] != "status-enum":
                    continue
                hint_id = stable_id(
                    "STATE-HINT", operation_id, source["responsePath"], source["valueSha256"]
                )
                state_hints[hint_id] = {
                    "id": hint_id,
                    "from": "before-request",
                    "to": f"response-status-hash:{source['valueSha256'][:16]}",
                    "responsePath": source["responsePath"],
                    "authoritative": False,
                    "reviewRequired": True,
                }
            evidence_refs.append(f"{result['journey']['directory']}/cdp-events.redacted.json:{entry['eventIndex']}")
            for correlation in correlations_by_producer[(run_id, request_id)]:
                value_id = stable_id(operation_id, correlation["responsePath"], correlation["kind"])
                produced_values[value_id] = {
                    "id": value_id,
                    "kind": correlation["kind"],
                    "responsePath": correlation["responsePath"],
                    "provenance": "observed-json-response-to-later-request-correlation",
                    "valueRetained": False,
                    "evidence": correlation["evidence"],
                }
            for correlation in correlations_by_consumer[(run_id, request_id)]:
                producer_op = request_to_operation.get(
                    (
                        correlation["producerRunId"],
                        correlation["producerRequestId"],
                    ),
                    "",
                )
                prerequisite_id = stable_id(producer_op, correlation["responsePath"], correlation["kind"])
                prerequisites[prerequisite_id] = {
                    "valueId": prerequisite_id,
                    "kind": correlation["kind"],
                    "producerOperationId": producer_op,
                    "consumerLocation": correlation["location"],
                    "observedOrdering": correlation["ordering"],
                    "evidence": correlation["evidence"],
                }
                if correlation["kind"] in {"resource-id", "uuid-candidate"}:
                    resource_id = stable_id("RESOURCE-DRAFT", correlation["valueSha256"])
                    resource_bindings[resource_id] = {
                        "id": resource_id,
                        "sourceValueId": prerequisite_id,
                        "owned": False,
                        "disposable": False,
                        "reviewRequired": True,
                    }
        operations.append(
            {
                "id": operation_id,
                "draft": True,
                "executable": False,
                "promotionBlocked": True,
                "actorRef": actors[actor_id],
                "request": {"method": method, "pathTemplate": path},
                "effectClass": "candidate-state-mutation" if method in MUTATING_METHODS else "observed-read",
                "producedValues": list(produced_values.values()),
                "prerequisites": list(prerequisites.values()),
                "resourceBindings": list(resource_bindings.values()),
                "observedStateTransitions": [
                    {"from": "before-request", "to": f"http-{status}", "confirmed": False}
                    for status in sorted(statuses)
                ]
                + list(state_hints.values()),
                "evidence": sorted(set(evidence_refs)),
                "reviewRequired": [
                    "confirm actor authority and role ordering",
                    "confirm resource ownership and disposable fixture binding",
                    "confirm legitimate baseline and independent state oracle",
                    "sign an exact action contract before execution",
                ],
            }
        )

    operation_by_id = {item["id"]: item for item in operations}
    edges = sorted(
        {
            (prerequisite["producerOperationId"], operation["id"], prerequisite["valueId"])
            for operation in operations
            for prerequisite in operation["prerequisites"]
            if prerequisite["producerOperationId"] in operation_by_id
        }
    )
    sequences = enumerate_sequences(operation_by_id, edges, max_depth=max_depth)
    goals = candidate_goals(operations, list(actors.values()), sequences)
    return {
        "schemaVersion": 1,
        "kind": "krineon-learned-web-workflow-draft",
        "draftOnly": True,
        "executable": False,
        "actors": list(actors.values()),
        "operations": operations,
        "valueFlowEdges": [
            {"producerOperationId": source, "consumerOperationId": target, "valueId": value_id}
            for source, target, value_id in edges
        ],
        "candidateSequences": sequences,
        "candidateForbiddenTerminals": goals,
        "coverage": {
            "journeys": len(analyzed),
            "actors": len(actors),
            "operations": len(operations),
            "correlations": len(correlations),
            "crossJourneyCorrelations": sum(
                item.get("ordering") == "cross-journey-application-observed-transfer"
                for item in correlations
            ),
            "sequencesAtLeastFourActions": sum(len(item["operationIds"]) >= 4 for item in sequences),
        },
        "promotionGate": {
            "status": "blocked-pending-human-review",
            "strictCompositionSearchCompatible": False,
            "reason": "learned traffic does not establish ownership, authorization, or a forbidden state oracle",
        },
    }


def enumerate_sequences(
    operations: dict[str, dict[str, Any]],
    edges: list[tuple[str, str, str]],
    *,
    max_depth: int,
) -> list[dict[str, Any]]:
    successors: dict[str, set[str]] = defaultdict(set)
    for source, target, _value_id in edges:
        successors[source].add(target)
    found: set[tuple[str, ...]] = set()

    def walk(path: tuple[str, ...]) -> None:
        if len(path) >= 2:
            found.add(path)
        if len(path) >= max_depth:
            return
        for target in sorted(successors.get(path[-1], set())):
            if target not in path:
                walk((*path, target))

    for operation_id in sorted(operations):
        walk((operation_id,))
    ordered = sorted(found, key=lambda item: (-len(item), item))[:5000]
    return [
        {
            "id": stable_id("WSEQ-DRAFT", item),
            "operationIds": list(item),
            "actionCount": len(item),
            "containsMutation": any(
                operations[operation_id]["effectClass"] == "candidate-state-mutation"
                for operation_id in item
            ),
            "executable": False,
        }
        for item in ordered
    ]


def candidate_goals(
    operations: list[dict[str, Any]], actors: list[dict[str, Any]], sequences: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    goals: list[dict[str, Any]] = []
    for operation in operations:
        method = operation["request"]["method"]
        path = operation["request"]["pathTemplate"]
        privileged_read = method in {"GET", "HEAD"} and PRIVILEGED_PATH.search(path)
        if method not in MUTATING_METHODS and not privileged_read:
            continue
        owner = operation["actorRef"]
        chain = next(
            (item for item in sequences if item["operationIds"][-1] == operation["id"]),
            {"operationIds": [operation["id"]]},
        )
        for other in actors:
            if other["id"] == owner["id"]:
                continue
            relation = "cross-tenant" if other["tenant"] and other["tenant"] != owner["tenant"] else "lower-or-different-role"
            goals.append(
                {
                    "id": stable_id("WGOAL-DRAFT", operation["id"], other["id"], relation),
                    "draft": True,
                    "executable": False,
                    "terminalOperationId": operation["id"],
                    "candidateActorId": other["id"],
                    "ownerActorId": owner["id"],
                    "candidateViolation": "unauthorized-state-mutation" if method in MUTATING_METHODS else "privileged-read",
                    "actorDifferential": relation,
                    "candidateHistory": chain["operationIds"],
                    "requiredControl": "repeat with owner actor and independently read authoritative state",
                    "reviewRequired": True,
                }
            )
        goals.append(
            {
                "id": stable_id("WGOAL-DRAFT", operation["id"], owner["id"], "revoked-session"),
                "draft": True,
                "executable": False,
                "terminalOperationId": operation["id"],
                "candidateActorId": owner["id"],
                "candidateViolation": "post-revocation-authority-retention",
                "actorDifferential": "revoked-session",
                "candidateHistory": chain["operationIds"],
                "requiredControl": "owner-approved session revocation and bounded propagation oracle",
                "reviewRequired": True,
            }
        )
    return goals[:5000]


def learn(
    directories: list[Path],
    *,
    public_key: Path | None = None,
    max_depth: int = 8,
    minimum_actors: int = 2,
) -> dict[str, Any]:
    if len(directories) < 1 or len(directories) > 64:
        raise WebContractError("between one and 64 browser journey directories are required")
    if max_depth < 4 or max_depth > 16:
        raise WebContractError("max depth must be between 4 and 16")
    loaded = [load_journey(path, public_key) for path in directories]
    analyzed = [analyze_journey(item) for item in loaded]
    result = build_draft_graph(analyzed, max_depth=max_depth)
    actor_ids = {
        str(item["observation"].get("identityId") or "anonymous") for item in loaded
    }
    if "anonymous" in actor_ids or len(actor_ids) < minimum_actors:
        raise WebContractError(
            f"traffic learning requires at least {minimum_actors} distinct non-anonymous test actors"
        )
    result["inputs"] = [
        {
            "directory": str(path),
            "browserObservationSha256": sha256_bytes((path / "browser-observation.json").read_bytes()),
            "signatureVerified": loaded[index]["signatureVerified"],
        }
        for index, path in enumerate(directories)
    ]
    result["allInputSignaturesVerified"] = all(item["signatureVerified"] for item in loaded)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journey", nargs="+", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--minimum-actors", type=int, default=2)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        journeys = [path.expanduser().resolve() for path in args.journey]
        public_key = args.public_key.expanduser().resolve() if args.public_key else None
        if args.minimum_actors < 2 or args.minimum_actors > 32:
            raise WebContractError("--minimum-actors must be between 2 and 32")
        result = learn(
            journeys,
            public_key=public_key,
            max_depth=args.max_depth,
            minimum_actors=args.minimum_actors,
        )
        atomic_json(args.output.expanduser().resolve(), result, mode=0o600)
        print(json.dumps(result["coverage"], indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, WebContractError) as error:
        print(f"traffic learner error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
