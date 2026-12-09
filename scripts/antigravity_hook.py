#!/usr/bin/env python3
"""Optional Antigravity lifecycle hook for Krineon campaigns (PreToolUse + Stop).

Speaks Antigravity's camelCase protojson stdin/stdout contract:
- PreToolUse (run_command): hard-denies accidental reads of coordinator-private
  secret stores or private Burp MCP payloads, and optionally blocks git-history
  patch-diff mining when KRINEON_FIRST_PRINCIPLES_HOOK=1 is set.
- Stop: when KRINEON_CAMPAIGN is set and this conversation still owns an
  unsubmitted active lease in orchestration.db (and continuationActive is
  false), prompts the agent once to submit durably before exiting.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

PRIVATE_ACCESS_PATTERNS = (
    re.compile(r"(?:^|[\s/'\"=])private/(?:burp-mcp|secrets|keys)(?:$|[\s/'\"])", re.I),
    re.compile(r"\bweb_secret_store\.py\b.*\b(?:reveal|export-raw|dump)\b", re.I),
    re.compile(r"\bKRINEON_SECRET(?:_KEY|_RAW|_TOKEN)?\b"),
)

PATCH_MINING_PATTERN = re.compile(
    r"\bgit\b(?:\s+-C\s+\S+)?\s+(?:log|blame|bisect|whatchanged)\b|"
    r"(?:^|[\s/'\"=])(?:\.git/(?:packed-refs|logs|HEAD|refs)|"
    r"CHANGELOG(?:\.[A-Za-z0-9]+)?|RELEASES?(?:\.[A-Za-z0-9]+)?|deny\.toml)(?:$|[\s/'\"])",
    re.I,
)


def evaluate_pre_tool_use(payload: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    """Check a PreToolUse event and deny coordinator-private secret violations."""
    e = env if env is not None else dict(os.environ)
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    if tool_name != "run_command":
        return {}

    cmd = str(args.get("CommandLine") or "")
    for pat in PRIVATE_ACCESS_PATTERNS:
        if pat.search(cmd):
            return {
                "decision": "deny",
                "reason": (
                    "Krineon policy hook blocked direct shell access to coordinator-private "
                    "secret material or private Burp MCP payloads. Keep secrets inside the "
                    "coordinator secret broker and pass only redacted hashes to workers."
                ),
            }

    if e.get("KRINEON_FIRST_PRINCIPLES_HOOK") == "1" and PATCH_MINING_PATTERN.search(cmd):
        return {
            "decision": "deny",
            "reason": (
                "Krineon first-principles hook blocked git history/blame or excluded "
                "changelog/advisory metadata access during discovery. Use "
                "`scripts/krineon isolate-checkout` and `scripts/krineon search` on "
                "the pinned source revision."
            ),
        }

    return {}


def evaluate_stop(payload: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    """Remind an Antigravity worker once if it still holds an active unsubmitted lease."""
    if payload.get("continuationActive"):
        return {}
    if payload.get("terminationReason") not in {None, "", "NO_TOOL_CALL"}:
        return {}

    e = env if env is not None else dict(os.environ)
    campaign_raw = e.get("KRINEON_CAMPAIGN")
    conv_id = str(payload.get("conversationId") or e.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    if not campaign_raw or not conv_id:
        return {}

    db_path = Path(campaign_raw).expanduser() / "orchestration.db"
    if not db_path.is_file():
        return {}

    agent_ident = f"antigravity:{conv_id}"
    try:
        with sqlite3.connect(db_path) as conn:
            rows = conn.execute(
                """
                SELECT t.task_id, w.worker_id
                FROM tasks t
                JOIN workers w ON t.lease_owner = w.worker_id
                WHERE w.agent = ? AND t.state IN ('running', 'verifying')
                """,
                (agent_ident,),
            ).fetchall()
    except sqlite3.Error:
        return {}

    if not rows:
        return {}

    task_ids = ", ".join(str(r[0]) for r in rows)
    return {
        "decision": "continue",
        "reason": (
            f"Krineon durable queue still shows active claimed task(s) [{task_ids}] for "
            f"{agent_ident}. Submit or release the lease via `scripts/krineon submit-task` "
            "before concluding."
        ),
    }


def evaluate_hook(payload: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    event = str(payload.get("hookEventName") or "")
    if event == "PreToolUse":
        return evaluate_pre_tool_use(payload, env=env)
    if event == "Stop":
        return evaluate_stop(payload, env=env)
    return {}


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        print("{}")
        return 0
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        print("{}")
        return 0
    result = evaluate_hook(payload if isinstance(payload, dict) else {})
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
