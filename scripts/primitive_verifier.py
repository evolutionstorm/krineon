#!/usr/bin/env python3
"""Bind a crash or disclosure lead to repeated challenge-bound observations."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from reality_evidence import safe_campaign_path, sha256_file, validate_attestation


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError(f"expected JSON object: {path}")
    return value


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def verify(args: argparse.Namespace) -> int:
    root = Path(args.campaign_dir).expanduser().resolve()
    if not (root / "campaign.json").is_file():
        raise RuntimeError(f"not a Krineon campaign: {root}")
    crash_mode = bool(re.fullmatch(r"[0-9a-f]{64}", args.crash_id))
    if crash_mode:
        result_dir = root / "dynamic" / "crashes" / args.crash_id
        if not (result_dir / "crash.json").is_file():
            raise RuntimeError("crash record is absent")
    else:
        if args.claim not in {"controlled-read", "pointer-disclosure"}:
            raise RuntimeError("non-crash primitive IDs are limited to read/disclosure claims")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,127}", args.crash_id):
            raise RuntimeError("non-crash primitive ID is invalid")
        result_dir = root / "evidence" / "primitives" / args.crash_id
    attestation_path = safe_campaign_path(root, args.attestation)
    result = validate_attestation(root, attestation_path)
    if not result["passed"]:
        raise RuntimeError("attestation failed validation: " + ", ".join(result["errors"]))
    record = result["record"]
    cases = record["cases"]
    if any(len(cases[name]) < args.minimum_successes for name in ("baseline", "negative", "positive")):
        raise RuntimeError("each case has fewer runs than --minimum-successes")
    positive_kind = {
        "controlled-pc": "controlled-pc",
        "controlled-read": "controlled-read",
        "pointer-disclosure": "pointer-disclosure",
    }.get(args.claim, "controlled-write")
    positive_assertions = result["assertions"].get("positive", {})
    qualifying = [
        (assertion_id, observations)
        for assertion_id, observations in positive_assertions.items()
        if len(observations) >= args.minimum_successes
        and all(item.get("matched") is True for item in observations)
        and all(
            str(item.get("observed", {}).get("claim") or positive_kind)
            in {args.claim, positive_kind}
            for item in observations
        )
    ]
    recipe = read_object(safe_campaign_path(root, record["recipe"]["path"]))
    positive_recipe = next(item for item in recipe["cases"] if item["name"] == "positive")
    positive_kinds = {
        str(item.get("id")): str(item.get("kind"))
        for item in positive_recipe.get("assertions", [])
        if isinstance(item, dict)
    }
    qualifying = [item for item in qualifying if positive_kinds.get(item[0]) == positive_kind]
    if not qualifying:
        raise RuntimeError(f"positive case has no repeated {positive_kind} assertion")
    for control_name in ("baseline", "negative"):
        recipe_case = next(item for item in recipe["cases"] if item["name"] == control_name)
        control_kind = {
            "controlled-read": "no-memory-read",
            "pointer-disclosure": "no-pointer-disclosure",
        }.get(args.claim, "no-memory-write")
        control_ids = {
            str(item.get("id"))
            for item in recipe_case.get("assertions", [])
            if isinstance(item, dict) and item.get("kind") == control_kind
        }
        if args.claim != "controlled-pc" and not control_ids:
            raise RuntimeError(f"{control_name} lacks a {control_kind} assertion")
        for assertion_id in control_ids:
            observations = result["assertions"].get(control_name, {}).get(assertion_id, [])
            if len(observations) < args.minimum_successes or not all(
                item.get("matched") is True for item in observations
            ):
                raise RuntimeError(f"{control_name} {control_kind} control did not hold")
    challenges = {
        run["challengeHex"]
        for run in cases["positive"]
        if isinstance(run, dict) and run.get("challengeHex")
    }
    pids = {
        run["pid"]
        for runs in cases.values()
        for run in runs
        if isinstance(run, dict) and isinstance(run.get("pid"), int)
    }
    expected_processes = sum(len(runs) for runs in cases.values())
    if len(challenges) < args.minimum_successes:
        raise RuntimeError("positive runs did not use distinct harness-generated challenges")
    if len(pids) != expected_processes:
        raise RuntimeError("primitive observations did not use distinct fresh processes")
    assertion_id, observations = qualifying[0]
    allocation_identity = args.claim == "uaf-write" and all(
        item["observed"].get("allocationIdentityMatched") is True for item in observations
    )
    chosen_bytes = args.claim in {"uaf-write", "controlled-write"} and all(
        item["observed"].get("chosenBytesMatched") is True for item in observations
    )
    chosen_pc = args.claim == "controlled-pc"
    controlled_read = args.claim == "controlled-read" and all(
        item["observed"].get("challengeCanaryMatched") is True for item in observations
    )
    pointer_disclosure = args.claim == "pointer-disclosure" and all(
        item["observed"].get("pointerMatched") is True for item in observations
    )
    manifest = {
        "schemaVersion": 1,
        "producer": "krineon-primitive-verifier",
        "subjectId": args.crash_id,
        "subjectKind": "crash" if crash_mode else "non-crash-information-disclosure",
        "claim": args.claim,
        "status": "verified",
        "attestation": {
            "path": attestation_path.relative_to(root).as_posix(),
            "sha256": sha256_file(attestation_path),
            "runId": record["runId"],
        },
        "assertionId": assertion_id,
        "freshProcesses": expected_processes,
        "positiveSuccesses": len(observations),
        "distinctChosenValues": len(challenges),
        "claims": {
            "chosenBytes": chosen_bytes,
            "allocationIdentity": allocation_identity,
            "chosenProgramCounter": chosen_pc,
            "controlledRead": controlled_read,
            "pointerDisclosure": pointer_disclosure,
            "crossProcessStability": len(observations) >= args.minimum_successes,
        },
    }
    if crash_mode:
        manifest["crashId"] = args.crash_id
    result_dir.mkdir(parents=True, exist_ok=True)
    write_json(result_dir / "primitive-verification.json", manifest)
    print(json.dumps(manifest, indent=2))
    return 0


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("campaign_dir")
    value.add_argument(
        "crash_id",
        help="crash fingerprint, or a stable primitive ID for controlled-read/pointer-disclosure",
    )
    value.add_argument("--attestation", required=True)
    value.add_argument(
        "--claim", choices=(
            "uaf-write", "controlled-write", "controlled-pc",
            "controlled-read", "pointer-disclosure",
        ), required=True
    )
    value.add_argument("--minimum-successes", type=int, default=3)
    return value


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.minimum_successes < 2:
        raise SystemExit("--minimum-successes must be at least 2")
    try:
        return verify(args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
