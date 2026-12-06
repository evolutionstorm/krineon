"""Shared local web campaign contract fixture helpers for unit tests."""

from __future__ import annotations

import datetime as dt
import json
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from scripts.web_contract import (
    AUTHORIZATION_REVIEW_CHECKS,
    WebCampaignContract,
    authorize_contract,
    prepare_authorization_review,
)

PROJECT = Path(__file__).resolve().parents[1]
TEMPLATE = PROJECT / "assets" / "web-campaign.template.json"


class OwnedFixtureHandler(BaseHTTPRequestHandler):
    requests_seen = 0
    race_lock = threading.Lock()
    race_active = 0
    race_max_active = 0
    race_overlap_observed = False

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        type(self).requests_seen += 1
        authorization = self.headers.get("Authorization", "")
        if self.path == "/tenant-a" and authorization == "Bearer token-a":
            self.respond(200, {"tenant": "tenant-a", "secret": "owned-a"})
            return
        if self.path == "/tenant-b" and authorization == "Bearer token-b":
            self.respond(200, {"tenant": "tenant-b", "secret": "owned-b"})
            return
        if self.path == "/tenant-b" and authorization == "Bearer token-a":
            self.respond(200, {"tenant": "tenant-b", "secret": "owned-b"})
            return
        self.respond(403, {"error": "forbidden"})

    def do_POST(self) -> None:
        type(self).requests_seen += 1
        authorization = self.headers.get("Authorization", "")
        if self.path == "/race/reset" and authorization in {"Bearer token-a", "Bearer token-b"}:
            with type(self).race_lock:
                type(self).race_active = 0
                type(self).race_max_active = 0
            self.respond(200, {"reset": "true"})
            return
        if self.path == "/race" and authorization in {"Bearer token-a", "Bearer token-b"}:
            with type(self).race_lock:
                type(self).race_active += 1
                type(self).race_max_active = max(type(self).race_max_active, type(self).race_active)
                if type(self).race_active == 2:
                    type(self).race_overlap_observed = True
            time.sleep(0.1)
            with type(self).race_lock:
                overlap = type(self).race_max_active
                type(self).race_active -= 1
            self.respond(209 if overlap == 2 else 200, {"overlap": str(overlap)})
            return
        self.respond(403, {"error": "forbidden"})

    def respond(self, status: int, value: dict[str, str]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def contract_value(origin: str, *, confirmed: bool) -> dict[str, object]:
    value = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    value["environmentOwner"] = "krineon-test"
    value["origins"] = [
        {
            "id": "app",
            "url": origin,
            "purpose": "owned-application-fixture",
            "allowedPathPrefixes": ["/"],
            "excludedPaths": ["/billing"],
            "allowedMethods": ["GET", "HEAD"],
            "maxRequestsPerSecond": 100,
            "maxConcurrentRequests": 1,
        }
    ]
    value["authorization"].update(
        {
            "confirmed": confirmed,
            "rulesFile": "PROGRAM_RULES.md",
            "confirmedBy": "test-coordinator" if confirmed else "",
            "confirmedAt": now.isoformat() if confirmed else None,
            "validUntil": (now + dt.timedelta(days=1)).isoformat() if confirmed else None,
            "ownedFixtureNamespace": "krineon-web-test",
        }
    )
    value["identities"] = [
        {
            "id": "user-a",
            "credentialRef": "secret://user-a",
            "secretVersion": "sv-test-user-a",
            "credentialType": "bearer",
            "expectedTenant": "tenant-a",
            "roles": ["member"],
            "session": "session-a",
            "allowedOriginIds": ["app"],
            "allowedPathPrefixes": ["/"],
            "allowedTransports": ["http", "browser"],
            "expiresAt": (now + dt.timedelta(days=1)).isoformat(),
            "verification": {
                "status": "verified",
                "method": "owner-assertion",
                "evidence": "owned test identity user-a",
            },
        },
        {
            "id": "user-b",
            "credentialRef": "secret://user-b",
            "secretVersion": "sv-test-user-b",
            "credentialType": "bearer",
            "expectedTenant": "tenant-b",
            "roles": ["member"],
            "session": "session-b",
            "allowedOriginIds": ["app"],
            "allowedPathPrefixes": ["/"],
            "allowedTransports": ["http", "browser"],
            "expiresAt": (now + dt.timedelta(days=1)).isoformat(),
            "verification": {
                "status": "verified",
                "method": "owner-assertion",
                "evidence": "owned test identity user-b",
            },
        },
    ]
    value["actionPolicies"] = [
        {
            "id": "owned-read",
            "originId": "app",
            "pathPrefix": "/",
            "methods": ["GET", "HEAD"],
            "effectClasses": ["read-only"],
            "maxRequestBodyBytes": 4096,
            "maxResponseBodyBytes": 16384,
        }
    ]
    value["budget"].update(
        {
            "totalRequests": 40,
            "cleanupReservedRequests": 2,
            "totalRequestBytes": 1024 * 1024,
            "totalResponseBytes": 2 * 1024 * 1024,
            "maxRequestsPerSecond": 100,
            "maxConcurrentRequests": 1,
            "maxRequestBodyBytes": 4096,
            "maxResponseBodyBytes": 16384,
            "maxWallSeconds": 120,
        }
    )
    value["networkContainment"]["ownedInternalLabCidrs"] = [
        "127.0.0.0/8",
        "::1/128",
    ]
    value["program"] = {
        "url": "https://example.invalid/program",
        "rulesDate": now.date().isoformat(),
        "researcherHeaders": {"X-Researcher": "krineon-test"},
    }
    return value


def write_authorized_test_contract(
    campaign: Path, contract_path: Path, value: dict[str, object]
) -> WebCampaignContract:
    """Create a coordinator-signed authorization for an owned local test fixture."""
    campaign.mkdir(parents=True, exist_ok=True)
    campaign_record = campaign / "campaign.json"
    if not campaign_record.is_file():
        campaign_record.write_text(
            json.dumps({"schemaVersion": 1, "target": "owned-web-test"}) + "\n",
            encoding="utf-8",
        )
    rules = campaign / "PROGRAM_RULES.md"
    if not rules.is_file():
        rules.write_text("Owned local test fixture only.\n", encoding="utf-8")
    prepared = json.loads(json.dumps(value))
    authorization = prepared["authorization"]
    assert isinstance(authorization, dict)
    authorization.update(
        {
            "confirmed": False,
            "confirmedBy": "",
            "confirmedAt": None,
            "validUntil": None,
            "approvalRecord": None,
            "approvalSignature": None,
        }
    )
    contract_path.parent.mkdir(parents=True, exist_ok=True)
    contract_path.write_text(json.dumps(prepared, indent=2) + "\n", encoding="utf-8")
    review_path = campaign / "web" / "test-authorization-review.json"
    review_path.parent.mkdir(parents=True, exist_ok=True)
    prepare_authorization_review(contract_path, review_path)
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review.update(
        {
            "approvedBy": "test-coordinator",
            "programRulesDate": dt.date.today().isoformat(),
            "validUntil": (
                dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
            ).replace(microsecond=0).isoformat(),
            "environmentOwner": "krineon-owned-test",
            "ownedFixtureNamespace": "krineon-web-test",
        }
    )
    review["review"] = {name: True for name in AUTHORIZATION_REVIEW_CHECKS}
    review_path.write_text(json.dumps(review, indent=2) + "\n", encoding="utf-8")
    authorize_contract(campaign, contract_path, review_path)
    loaded = WebCampaignContract.load(contract_path)
    loaded.require_live_authorization()
    return loaded


def workflow_value() -> dict[str, object]:
    def step(step_id: str, path: str, identity: str, owner: str) -> dict[str, object]:
        return {
            "id": step_id,
            "type": "http",
            "originId": "app",
            "identityId": identity,
            "method": "GET",
            "path": path,
            "headers": [],
            "effectClass": "read-only",
            "resource": {
                "id": path.removeprefix("/"),
                "kind": "tenant-record",
                "expectedOwner": owner,
                "selectedResource": path,
                "permittedAction": "read",
            },
            "intent": "authorization-invariant",
            "observationContext": {
                "evidenceOrigin": "owned fixture response",
                "cacheLayer": "not-applicable",
                "executionContext": "independent HTTP request",
            },
            "limits": {
                "maximumEffect": "read one owned fixture record",
                "maxActions": 1,
                "maxInputBytes": 4096,
                "timeoutSeconds": 5,
                "cleanupPlan": "none required for read-only step",
                "retryPolicy": "never",
                "idempotent": True,
            },
            "extract": [{"id": "secret", "pointer": "/secret"}],
        }

    oracle = {
        "schemaVersion": 1,
        "id": "tenant-isolation",
        "kind": "tenant-isolation",
        "claim": "A tenant A identity cannot read tenant B's owned record.",
        "requiredObservations": [
            {"step": "baseline-a", "field": "response.status"},
            {"step": "baseline-b", "field": "response.extractions.secret.sha256"},
            {"step": "negative-b", "field": "response.status"},
            {"step": "check-b", "field": "response.extractions.secret.sha256"},
        ],
        "assertions": [
            {
                "id": "baseline-a-works",
                "role": "baseline-control",
                "operator": "equals",
                "left": {"step": "baseline-a", "field": "response.status"},
                "right": {"literal": 200},
                "expected": True,
            },
            {
                "id": "anonymous-is-blocked",
                "role": "enforcing-negative",
                "operator": "equals",
                "left": {"step": "negative-b", "field": "response.status"},
                "right": {"literal": 403},
                "expected": True,
            },
            {
                "id": "cross-tenant-read-is-blocked",
                "role": "positive-invariant",
                "operator": "equals",
                "left": {"step": "check-b", "field": "response.status"},
                "right": {"literal": 403},
                "expected": True,
            },
            {
                "id": "cross-tenant-body-differs",
                "role": "positive-invariant",
                "operator": "not-equals",
                "left": {
                    "step": "check-b",
                    "field": "response.extractions.secret.sha256",
                },
                "right": {
                    "step": "baseline-b",
                    "field": "response.extractions.secret.sha256",
                },
                "expected": True,
            },
        ],
        "inconclusiveWhenMissing": True,
    }
    steps = [
        step("baseline-a", "/tenant-a", "user-a", "tenant-a"),
        step("baseline-b", "/tenant-b", "user-b", "tenant-b"),
        step("negative-b", "/tenant-b", "anonymous", "tenant-b"),
        step("check-b", "/tenant-b", "user-a", "tenant-b"),
    ]
    steps[2]["extract"] = []

    def operation_contract(
        step_value: dict[str, object], after: list[str], observation_id: str
    ) -> dict[str, object]:
        actor_id = str(step_value["identityId"])
        resource = dict(step_value["resource"])  # type: ignore[arg-type]
        owner = str(resource["expectedOwner"])
        identity = {
            "user-a": ("member", "tenant-a", "session-a"),
            "user-b": ("member", "tenant-b", "session-b"),
            "anonymous": ("anonymous", "public", "anonymous"),
        }[actor_id]
        step_id = str(step_value["id"])
        return {
            "id": step_id,
            "actorRef": {
                "id": actor_id,
                "role": identity[0],
                "tenant": identity[1],
                "session": identity[2],
                "verified": True,
                "effectiveActor": actor_id,
                "capabilityVersion": "owned-identities-v1",
            },
            "actionRef": {
                "runner": "krineon-http-broker-v1",
                "workflow": "web/tenant-workflow.json",
                "signature": "web/tenant-workflow.json.sig",
                "campaignContract": "web-campaign.json",
                "workflowId": "owned-tenant-isolation",
                "stepId": step_id,
                "effectClass": "read-only",
            },
            "resourceBindings": [
                {
                    "id": str(resource["id"]),
                    "kind": "tenant-record",
                    "parent": "owned-root",
                    "tenant": owner,
                    "owner": owner,
                    "version": "v1",
                    "generation": "g1",
                    "fixtureNamespace": "krineon-web-test",
                    "owned": True,
                    "disposable": True,
                }
            ],
            "requires": {
                "operator": "fact",
                "type": "operation" if after else "state",
                "ref": after[-1] if after else "fixture-not-ready",
                "expected": True if after else False,
                "evidence": [],
            },
            "produces": [],
            "consumes": [],
            "invalidates": [],
            "authorityBinding": {
                "actor": actor_id,
                "resource": str(resource["id"]),
                "action": "read",
                "version": "v1",
            },
            "ordering": {
                "after": after,
                "before": [],
                "asyncBoundary": False,
                "sequencingHintOnly": False,
                "dependencyConfidence": "replay-confirmed",
                "evidence": ["owned normal-workflow replay"],
            },
            "observations": [
                {
                    "id": observation_id,
                    "kind": "authoritative-readback",
                    "authoritative": True,
                    "evidenceOrigin": "server-response",
                    "resourceBindingRef": str(resource["id"]),
                    "stateSelectors": {
                        "status": "response.status",
                        "bodySha256": "response.bodySha256",
                    },
                }
            ],
            "consistencyWindow": {
                "basis": "synchronous owned fixture",
                "maximumSeconds": 0,
            },
            "cleanup": {"hookRef": "none-read-only", "irreversible": False},
            "cost": {
                "maxRequests": 1,
                "maxSteps": 1,
                "maxBytes": 16384,
                "maxPolling": 0,
                "maxEffects": 0,
                "maxConcurrencyParticipants": 1,
            },
        }

    observation_ids = [
        "owner-readback",
        "other-owner-readback",
        "anonymous-negative-readback",
        "cross-owner-readback",
    ]
    operation_contracts = [
        operation_contract(
            step_value,
            [str(steps[index - 1]["id"])] if index else [],
            observation_ids[index],
        )
        for index, step_value in enumerate(steps)
    ]
    return {
        "schemaVersion": 1,
        "prerequisiteVersion": "owned-fixture-prerequisite-v1",
        "id": "owned-tenant-isolation",
        "title": "Owned cross-tenant authorization discriminator",
        "hypothesis": "The application resolves tenant B's record under tenant A's identity.",
        "competingExplanations": [
            {
                "id": "H1",
                "statement": "Tenant isolation is violated.",
                "expectedObservations": ["check-b returns the tenant-b record"],
            },
            {
                "id": "H2",
                "statement": "The route is protected and the response is an error artifact.",
                "expectedObservations": ["check-b is denied like negative-b"],
            },
        ],
        "changedVariable": "identityId",
        "steps": steps,
        "operationContracts": operation_contracts,
        "oracles": [oracle],
        "cleanupSteps": [],
        "coordinatorApproval": {
            "approved": False,
            "approvedBy": "",
            "approvedAt": None,
            "contractSha256": "",
        },
    }
