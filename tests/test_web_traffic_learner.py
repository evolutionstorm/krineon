from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts.web_cdp_runner import collect_json_scalar_evidence
from scripts.web_composition_search import search_learned_draft
from scripts.web_traffic_learner import learn, scalar_hash


def write_journey(
    root: Path,
    name: str,
    *,
    actor: str,
    tenant: str,
    requests: list[tuple[str, str, str | None]],
) -> Path:
    directory = root / name
    directory.mkdir()
    events: list[dict[str, object]] = []
    scalar_responses: list[dict[str, object]] = []
    for index, (method, url, produced) in enumerate(requests):
        request_id = f"{name}-{index}"
        events.append(
            {
                "method": "Network.requestWillBeSent",
                "params": {
                    "requestId": request_id,
                    "request": {"method": method, "url": url, "headers": {}},
                },
            }
        )
        events.append(
            {
                "method": "Network.responseReceived",
                "params": {
                    "requestId": request_id,
                    "response": {"status": 200, "url": url, "mimeType": "application/json"},
                },
            }
        )
        if produced is not None:
            scalar_responses.append(
                {
                    "requestId": request_id,
                    "eventIndex": len(events) - 1,
                    "url": url,
                    "status": 200,
                    "bodySha256": "a" * 64,
                    "bodySize": 48,
                    "shape": {"resourceId": "string"},
                    "scalars": [
                        {
                            "path": "$/resourceId",
                            "valueSha256": scalar_hash(produced),
                            "valueType": "str",
                            "valueLength": len(produced),
                        }
                    ],
                }
            )
    events_path = directory / "cdp-events.redacted.json"
    events_path.write_text(json.dumps(events) + "\n", encoding="utf-8")
    scalar_path = directory / "json-response-scalar-evidence.json"
    scalar_path.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "kind": "krineon-json-response-scalar-evidence",
                "responses": scalar_responses,
                "rawResponseBodiesRetained": False,
                "scalarValuesRetained": False,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    observation = {
        "schemaVersion": 1,
        "runId": name,
        "identityId": actor,
        "expectedTenant": tenant,
        "identity": {"roles": ["member"], "session": f"session-{actor}", "tenant": tenant},
        "cdpEventsSha256": hashlib.sha256(events_path.read_bytes()).hexdigest(),
        "jsonResponseScalarEvidence": scalar_path.name,
        "jsonResponseScalarEvidenceSha256": hashlib.sha256(scalar_path.read_bytes()).hexdigest(),
    }
    (directory / "browser-observation.json").write_text(
        json.dumps(observation) + "\n", encoding="utf-8"
    )
    return directory


class WebTrafficLearnerTests(unittest.TestCase):
    def test_cdp_scalar_capture_retains_hashes_not_response_values(self) -> None:
        class FakeClient:
            events = [
                {
                    "method": "Network.responseReceived",
                    "params": {
                        "requestId": "request-1",
                        "response": {
                            "url": "https://fixture.invalid/api/start",
                            "status": 200,
                            "mimeType": "application/json",
                            "headers": {"Content-Type": "application/json"},
                        },
                    },
                }
            ]

            def command(self, method: str, params: dict[str, str], **_kwargs: object) -> dict[str, object]:
                self.assert_command = (method, params)
                return {
                    "body": json.dumps(
                        {
                            "resourceId": "11111111-1111-4111-8111-111111111111",
                            "csrfToken": "private-token-value",
                        }
                    ),
                    "base64Encoded": False,
                }

        evidence = collect_json_scalar_evidence(
            client=FakeClient(),  # type: ignore[arg-type]
            approved_loaded_origins={"https://fixture.invalid"},
            deadline=999999999.0,
            maximum_bytes=1024 * 1024,
        )
        encoded = json.dumps(evidence)
        self.assertNotIn("private-token-value", encoded)
        self.assertNotIn("11111111-1111-4111-8111-111111111111", encoded)
        self.assertFalse(evidence["rawResponseBodiesRetained"])
        self.assertFalse(evidence["scalarValuesRetained"])
        self.assertEqual(len(evidence["responses"][0]["scalars"]), 2)

    def test_learns_value_flow_four_action_chain_and_draft_goals(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = "11111111-1111-4111-8111-111111111111"
            second = "22222222-2222-4222-8222-222222222222"
            third = "33333333-3333-4333-8333-333333333333"
            actor_a = write_journey(
                root,
                "actor-a",
                actor="user-a",
                tenant="tenant-a",
                requests=[
                    ("GET", "https://fixture.invalid/start", first),
                    ("POST", f"https://fixture.invalid/create/{first}", second),
                    ("POST", f"https://fixture.invalid/approve/{second}", third),
                    ("DELETE", f"https://fixture.invalid/commit/{third}", None),
                ],
            )
            actor_b = write_journey(
                root,
                "actor-b",
                actor="user-b",
                tenant="tenant-b",
                requests=[
                    ("GET", f"https://fixture.invalid/admin/export?resourceId={first}", None)
                ],
            )
            learned = learn([actor_a, actor_b], max_depth=8)
            self.assertTrue(learned["draftOnly"])
            self.assertFalse(learned["executable"])
            self.assertEqual(learned["coverage"]["actors"], 2)
            self.assertGreaterEqual(learned["coverage"]["correlations"], 3)
            self.assertGreaterEqual(learned["coverage"]["crossJourneyCorrelations"], 1)
            four = [
                item
                for item in learned["candidateSequences"]
                if len(item["operationIds"]) >= 4
            ]
            self.assertTrue(four)
            self.assertTrue(
                any(
                    goal["actorDifferential"] == "cross-tenant"
                    for goal in learned["candidateForbiddenTerminals"]
                )
            )
            self.assertTrue(
                all(not binding["owned"] for op in learned["operations"] for binding in op["resourceBindings"])
            )

            triage = search_learned_draft(learned)
            self.assertTrue(triage["draftOnly"])
            self.assertFalse(triage["executable"])
            self.assertTrue(triage["fourPlusActionCandidates"])
            self.assertEqual(triage["promotion"]["status"], "blocked-pending-review")

    def test_artifact_hash_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            journey = write_journey(
                root,
                "actor-a",
                actor="user-a",
                tenant="tenant-a",
                requests=[("GET", "https://fixture.invalid/start", "value")],
            )
            (journey / "cdp-events.redacted.json").write_text("[]\n", encoding="utf-8")
            with self.assertRaisesRegex(Exception, "hash mismatch"):
                learn([journey])


if __name__ == "__main__":
    unittest.main()
