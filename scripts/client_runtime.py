#!/usr/bin/env python3
"""Runtime detection, client skill installation, identity binding, and compact worker packets for Codex, OpenCode, OMP, and Antigravity."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import subprocess
import sys
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
HARNESS = PROJECT / "scripts" / "research_harness.py"
CLIENTS = ("codex", "opencode", "omp", "antigravity")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def detect_client_runtime(env: dict[str, str] | None = None) -> dict[str, Any]:
    """Detect whether Krineon is running under Codex, OpenCode, OMP, Antigravity, or a generic shell."""
    e = env if env is not None else dict(os.environ)

    # 1. OMP (Oh My Pi) — exposes PI_SESSION_ID or OMP_* variables
    if e.get("PI_SESSION_ID") or any(k.startswith("OMP_") for k in e):
        raw_id = e.get("PI_SESSION_ID") or e.get("OMP_SESSION_ID") or ""
        return {
            "client": "omp",
            "detectedBy": "PI_SESSION_ID" if e.get("PI_SESSION_ID") else "OMP_*",
            "sessionId": raw_id or None,
            "agentIdentity": f"omp:{raw_id}" if raw_id else None,
            "identityTrustBoundary": "env-var-self-asserted",
            "independentProofCapable": False,
            "invocation": "/skill:krineon",
            "adapterDoc": "skill://krineon/references/omp.md",
            "skillRoot": str(PROJECT),
            "supportsBatchDispatch": True,
            "supportsFreshForklessSpawn": True,
        }

    # 2. OpenCode — exposes OPENCODE_* variables
    if any(k.startswith("OPENCODE_") for k in e):
        raw_id = (
            e.get("OPENCODE_SESSION_ID")
            or e.get("OPENCODE_TASK_ID")
            or e.get("OPENCODE_CHILD_SESSION_ID")
            or ""
        )
        return {
            "client": "opencode",
            "detectedBy": "OPENCODE_*",
            "sessionId": raw_id or None,
            "agentIdentity": f"opencode:{raw_id}" if raw_id else None,
            "identityTrustBoundary": "env-var-self-asserted",
            "independentProofCapable": False,
            "invocation": "@krineon",
            "adapterDoc": str(PROJECT / "references" / "opencode.md"),
            "skillRoot": str(PROJECT),
            "supportsBatchDispatch": False,
            "supportsFreshForklessSpawn": True,
        }

    # 3. Antigravity (agy CLI / Antigravity 2.0 / IDE) — exposes ANTIGRAVITY_* / AGY_* variables
    if (
        e.get("ANTIGRAVITY_CONVERSATION_ID")
        or e.get("ANTIGRAVITY_AGENT")
        or any(k.startswith(("ANTIGRAVITY_", "AGY_")) for k in e)
    ):
        raw_id = (
            e.get("ANTIGRAVITY_CONVERSATION_ID")
            or e.get("ANTIGRAVITY_TRAJECTORY_ID")
            or e.get("AGY_CONVERSATION_ID")
            or ""
        )
        return {
            "client": "antigravity",
            "detectedBy": "ANTIGRAVITY_CONVERSATION_ID" if e.get("ANTIGRAVITY_CONVERSATION_ID") else "ANTIGRAVITY_*",
            "sessionId": raw_id or None,
            "agentIdentity": f"antigravity:{raw_id}" if raw_id else None,
            "identityTrustBoundary": "env-var-self-asserted",
            "independentProofCapable": False,
            "invocation": "krineon",
            "adapterDoc": str(PROJECT / "references" / "antigravity.md"),
            "skillRoot": str(PROJECT),
            "supportsBatchDispatch": True,
            "supportsFreshForklessSpawn": True,
            "sandboxDefaultOffline": True,
        }

    # 4. Codex — exposes CODEX_THREAD_ID / CODEX_AGENT_ID / CODEX_HOME / CODEX_SANDBOX / CODEX_CI
    if any(
        e.get(k)
        for k in ("CODEX_THREAD_ID", "CODEX_AGENT_ID", "CODEX_SANDBOX", "CODEX_CI", "CODEX_MANAGED_BY_NPM")
    ) or (e.get("CODEX_HOME") and not e.get("PI_SESSION_ID")):
        raw_id = (
            e.get("CODEX_AGENT_ID")
            or e.get("CODEX_THREAD_ID")
            or e.get("CODEX_SESSION_ID")
            or ""
        )
        return {
            "client": "codex",
            "detectedBy": "CODEX_*",
            "sessionId": raw_id or None,
            "agentIdentity": f"codex:{raw_id}" if raw_id else None,
            "identityTrustBoundary": "env-var-self-asserted",
            "independentProofCapable": False,
            "invocation": "$krineon",
            "adapterDoc": str(PROJECT / "references" / "codex.md"),
            "skillRoot": str(PROJECT),
            "supportsBatchDispatch": True,
            "supportsFreshForklessSpawn": True,
        }

    return {
        "client": "generic",
        "detectedBy": "default",
        "sessionId": None,
        "agentIdentity": None,
        "identityTrustBoundary": "env-var-self-asserted",
        "independentProofCapable": False,
        "invocation": str(PROJECT / "scripts" / "krineon"),
        "adapterDoc": str(PROJECT / "SKILL.md"),
        "skillRoot": str(PROJECT),
        "supportsBatchDispatch": False,
        "supportsFreshForklessSpawn": False,
    }


def client_skill_targets(
    *,
    home: Path | None = None,
    codex_home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Return canonical skill-installation paths and invocation metadata for Codex, OpenCode, OMP, and Antigravity."""
    h = (home or Path.home()).expanduser().resolve()
    c_home = (
        codex_home
        or (Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else h / ".codex")
    ).expanduser().resolve()
    return {
        "codex": {
            "client": "codex",
            "skillsDir": c_home / "skills",
            "linkPath": c_home / "skills" / "krineon",
            "targetPath": PROJECT,
            "invoke": "$krineon",
            "adapter": "references/codex.md",
            "verifyHint": "Restart Codex and invoke `$krineon`.",
        },
        "opencode": {
            "client": "opencode",
            "skillsDir": h / ".config" / "opencode" / "skills",
            "linkPath": h / ".config" / "opencode" / "skills" / "krineon",
            "targetPath": PROJECT,
            "invoke": "@krineon",
            "adapter": "references/opencode.md",
            "verifyHint": "Restart OpenCode and invoke `@krineon` (or `/krineon-hunt` inside this repo).",
        },
        "omp": {
            "client": "omp",
            "skillsDir": h / ".omp" / "agent" / "skills",
            "linkPath": h / ".omp" / "agent" / "skills" / "krineon",
            "targetPath": PROJECT,
            "invoke": "/skill:krineon",
            "adapter": "references/omp.md",
            "verifyHint": "Run `omp read skill://krineon` or invoke `/skill:krineon` in OMP.",
        },
        "antigravity": {
            "client": "antigravity",
            "skillsDir": h / ".gemini" / "config" / "skills",
            "linkPath": h / ".gemini" / "config" / "skills" / "krineon",
            "targetPath": PROJECT,
            "invoke": "krineon",
            "adapter": "references/antigravity.md",
            "verifyHint": "Start `agy` or Antigravity 2.0/IDE in any workspace; `krineon` is auto-discovered from ~/.gemini/config/skills/krineon.",
        },
    }


def inspect_or_setup_clients(
    *,
    clients: list[str] | None = None,
    apply: bool = False,
    force: bool = False,
    home: Path | None = None,
    codex_home: Path | None = None,
) -> dict[str, Any]:
    """Inspect or symlink Krineon into Codex, OpenCode, OMP, and Antigravity global skill directories."""
    selected = list(CLIENTS) if (not clients or "all" in clients) else list(dict.fromkeys(clients))
    unknown = [c for c in selected if c not in CLIENTS]
    if unknown:
        raise RuntimeError(f"unsupported client(s): {', '.join(unknown)}")

    targets = client_skill_targets(home=home, codex_home=codex_home)
    entries: list[dict[str, Any]] = []

    for name in selected:
        meta = targets[name]
        link_path: Path = meta["linkPath"]
        target_path: Path = meta["targetPath"].resolve()
        skills_dir: Path = meta["skillsDir"]

        status = "missing"
        current_target: str | None = None
        action = "none"
        error: str | None = None

        if link_path.is_symlink():
            try:
                resolved = link_path.resolve(strict=True)
                current_target = str(resolved)
                status = "linked-current" if resolved == target_path else "linked-other"
            except OSError:
                status = "broken-symlink"
        elif link_path.exists():
            status = "existing-non-symlink"

        if apply:
            if status == "linked-current":
                action = "already-linked"
            elif status == "existing-non-symlink" and not force:
                action = "skipped-conflict"
                error = f"{link_path} exists and is not a symlink (pass --force only if you want to back up/replace)"
            else:
                try:
                    skills_dir.mkdir(parents=True, exist_ok=True)
                    if link_path.is_symlink():
                        link_path.unlink()
                    elif link_path.exists() and force:
                        backup = link_path.with_name(f"{link_path.name}.bak-{int(dt.datetime.now().timestamp())}")
                        link_path.rename(backup)
                    link_path.symlink_to(target_path)
                    status = "linked-current"
                    current_target = str(target_path)
                    action = "linked"
                except OSError as exc:
                    action = "failed"
                    error = str(exc)
        else:
            action = "already-linked" if status == "linked-current" else "would-link"

        entries.append({
            "client": name,
            "status": status,
            "action": action,
            "linkPath": str(link_path),
            "targetPath": str(target_path),
            "currentTarget": current_target,
            "invoke": meta["invoke"],
            "adapter": meta["adapter"],
            "verifyHint": meta["verifyHint"],
            "error": error,
        })

    venv_py = PROJECT / ".venv" / "bin" / "python"
    tools_bin = Path.home() / ".local" / "share" / "krineon" / "tools" / "bin"
    return {
        "schemaVersion": 1,
        "producer": "krineon-client-setup",
        "createdAt": utc_now(),
        "applied": apply,
        "skillRoot": str(PROJECT),
        "autoEnvReady": {
            "venvPython": str(venv_py) if venv_py.is_file() else None,
            "toolsBin": str(tools_bin) if tools_bin.is_dir() else None,
        },
        "clients": entries,
    }


def _load_task_row(campaign_root: Path, task_id: str) -> dict[str, Any] | None:
    db = campaign_root / "orchestration.db"
    if not db.is_file():
        return None
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        return dict(row) if row else None


def build_worker_packet(
    campaign_root: Path,
    *,
    client: str,
    task_id: str | None = None,
    role: str = "originator",
    worker_id: str | None = None,
    workspace: Path | None = None,
    finding_id: str | None = None,
) -> dict[str, Any]:
    """Generate a narrow, token-efficient, runtime-native dispatch packet for Codex, OpenCode, OMP, or Antigravity."""
    if client not in CLIENTS:
        raise RuntimeError(f"client must be one of: {', '.join(CLIENTS)}")
    if role not in {"originator", "reviewer"}:
        raise RuntimeError("role must be originator or reviewer")

    root = campaign_root.expanduser().resolve()
    campaign_file = root / "campaign.json"
    if not campaign_file.is_file():
        raise RuntimeError(f"not a Krineon campaign: {root}")
    campaign = json.loads(campaign_file.read_text(encoding="utf-8"))
    task_row = _load_task_row(root, task_id) if task_id else None
    krineon_bin = str(PROJECT / "scripts" / "krineon")
    ws_path = str((workspace or (root / "worktrees" / "_shared")).expanduser().resolve())
    wid = worker_id or f"{client}-{'reviewer' if role == 'reviewer' else 'worker'}-{hashlib.sha256(f'{task_id or role}:{utc_now()}'.encode()).hexdigest()[:6]}"
    target_rev = str(campaign.get("commit") or "pinned")
    profile = str(campaign.get("profile") or "critical-rce")
    is_web = profile == "web-app" or campaign.get("mode") == "authorized-web"
    context_files: list[str] = []
    activation_path = root / "lane-activation.json"
    lane_id = str(task_row.get("lane") or "") if task_row else ""
    if lane_id and activation_path.is_file() and not activation_path.is_symlink():
        activation = json.loads(activation_path.read_text(encoding="utf-8"))
        for lane in activation.get("lanes", []):
            if isinstance(lane, dict) and str(lane.get("laneId")) == lane_id:
                values = lane.get("contextFiles", [])
                if isinstance(values, list):
                    context_files = [str(value) for value in values]
                break

    shared_context_lines = [
        f"export KRINEON_SKILL_ROOT={shlex.quote(str(PROJECT))}",
        f"export KRINEON_BIN={shlex.quote(krineon_bin)}",
        f"export CAMPAIGN={shlex.quote(str(root))}",
        f"export WORKSPACE={shlex.quote(ws_path)}",
        f"export TARGET_REVISION={shlex.quote(target_rev)}",
        f"export PROFILE={shlex.quote(profile)}",
        f"export ROLE={shlex.quote(role)}",
        "export KRINEON_CONTEXT_ROOT=\"$WORKSPACE/KRINEON_CONTEXT\"",
    ]
    if context_files:
        shared_context_lines.append(
            "CONTEXT_FILES=" + shlex.quote(",".join(context_files))
        )
    if is_web:
        shared_context_lines.append(
            "WEB_BOUNDARY=coordinator-only-auth-and-dispatch (no direct authenticated target traffic or literal secrets)"
        )
    else:
        shared_context_lines.append(
            "SCOPE_BOUNDARY=authorized-local-lab-only (no external network, no patch-diff mining)"
        )

    objective = (
        str(task_row.get("objective") or task_row.get("title"))
        if task_row
        else (f"Independently replay finding {finding_id} on pinned artifacts" if role == "reviewer" and finding_id else "Claim next dependency-ready task and collect runtime-backed evidence")
    )
    register_cmd = f"$KRINEON_BIN --compact --campaign \"$CAMPAIGN\" register-self --worker-id {wid} --role {role}" + (
        f" --claim-task {task_id}" if task_id else ""
    )
    submit_cmd = (
        f"$KRINEON_BIN --compact --campaign \"$CAMPAIGN\" replay {finding_id} --worker-id {wid} --role reviewer"
        if (role == "reviewer" and finding_id)
        else f"$KRINEON_BIN --compact --campaign \"$CAMPAIGN\" submit-task --task-id {task_id or '<TASK_ID>'} --worker-id {wid} --lease-token <LEASE> --summary '<summary>' --conclusion '<verdict>'"
    )

    instructions = [
        f"1. Bind identity: `{register_cmd}`",
        "2. Work only in `$WORKSPACE`; ignore parent context.",
        "3. Read `$CONTEXT_FILES` under `$KRINEON_CONTEXT_ROOT`; expand only when blocked.",
        f"4. Objective: {objective}",
        "5. Prefer SDK: `probe`, `observe`, `query-code`, `build`, `synthesize-harness`, `hunt`.",
        f"6. Submit durably before replying: `{submit_cmd}`.",
    ]
    compact_prompt = "\n".join([*shared_context_lines, "", *instructions])

    if client == "codex":
        dispatch = {
            "tool": "spawn_agent",
            "arguments": {
                "fork_turns": "none",
                "message": compact_prompt,
            },
            "identityRule": "Bind worker to canonical Codex agent path/ID returned by spawn_agent (codex:<id>). Fresh reviewer MUST use a new spawn_agent(fork_turns='none'), never followup_task.",
        }
    elif client == "opencode":
        dispatch = {
            "tool": "task",
            "arguments": {
                "subagent_type": "krineon-verifier" if role == "reviewer" else "krineon-researcher",
                "description": f"Krineon {role}: {task_id or finding_id or profile}",
                "prompt": compact_prompt,
            },
            "identityRule": "Bind one immutable OpenCode child-session identifier (opencode:<session-id>) per worker; never reuse an originator child for independent replay.",
        }
    elif client == "antigravity":
        subagent_type = "research" if (is_web and role == "originator") else "self"
        workspace_mode = "inherit" if subagent_type == "research" else "share"
        role_label = (
            "Krineon Independent Verifier"
            if role == "reviewer"
            else ("Krineon Web Analyst" if is_web else "Krineon Originator Researcher")
        )
        dispatch = {
            "tool": "invoke_subagent",
            "arguments": {
                "TypeName": subagent_type,
                "Role": role_label,
                "Workspace": workspace_mode,
                "Prompt": compact_prompt,
            },
            "workflowHint": "For 4+ independent modules or multi-lane fan-outs, use `run_workflow` with `parallel(...)` and isolated agents.",
            "sandboxRule": "Keep `run_command` in Standard Sandbox Mode (`BypassSandbox: false`) for local-lab builds, probes, and fuzzing.",
            "identityRule": "Child binds immutable `antigravity:$ANTIGRAVITY_CONVERSATION_ID` via `krineon register-self`. Use `send_message(Recipient=<conversationId>, ...)` to steer; fresh reviewer MUST call `invoke_subagent` for a distinct `conversationId`.",
        }
    else:  # omp
        dispatch = {
            "tool": "task",
            "arguments": {
                "context": "\n".join(shared_context_lines),
                "tasks": [
                    {
                        "id": wid,
                        "description": f"Krineon {role}: {task_id or finding_id or profile}",
                        "assignment": "\n".join(instructions),
                    }
                ],
            },
            "identityRule": "Child registers automatically with omp:$PI_SESSION_ID via `krineon register-self`. Omit read-only scout agent when durable queue submission is required.",
        }

    return {
        "schemaVersion": 1,
        "producer": "krineon-client-runtime",
        "createdAt": utc_now(),
        "client": client,
        "role": role,
        "workerId": wid,
        "taskId": task_id,
        "findingId": finding_id,
        "campaign": str(root),
        "workspace": ws_path,
        "contextFiles": context_files,
        "promptChars": len(compact_prompt),
        "dispatch": dispatch,
    }


def register_self_worker(
    campaign_root: Path,
    *,
    worker_id: str | None = None,
    agent_identity: str | None = None,
    role: str = "originator",
    claim_task: str | None = None,
) -> dict[str, Any]:
    """Auto-bind the active Codex/OpenCode/OMP/Antigravity session identity to Krineon's durable worker table."""
    root = campaign_root.expanduser().resolve()
    if not (root / "campaign.json").is_file():
        raise RuntimeError(f"not a Krineon campaign: {root}")
    runtime = detect_client_runtime()
    resolved_agent = agent_identity or runtime.get("agentIdentity")
    if not resolved_agent:
        fallback_tok = f"{os.getpid()}-{hashlib.sha256(utc_now().encode()).hexdigest()[:8]}"
        resolved_agent = f"{runtime['client']}:{fallback_tok}"
    resolved_worker = worker_id or re.sub(r"[^A-Za-z0-9_.-]+", "-", resolved_agent)[:48].strip("-")

    reg_cmd = [
        sys.executable,
        str(HARNESS),
        "worker-register",
        str(root),
        resolved_worker,
        "--agent",
        resolved_agent,
        "--role",
        role,
    ]
    reg_res = subprocess.run(reg_cmd, capture_output=True, text=True, check=False, timeout=30)
    if reg_res.returncode != 0 and "already" not in (reg_res.stderr or "").lower():
        raise RuntimeError(f"worker-register failed: {reg_res.stderr.strip() or reg_res.stdout.strip()}")

    claim_info: dict[str, Any] | None = None
    if claim_task:
        claim_cmd = [
            sys.executable,
            str(HARNESS),
            "claim",
            str(root),
            resolved_worker,
            "--json",
        ]
        if claim_task != "next":
            claim_cmd.extend(["--task-id", claim_task])
        c_res = subprocess.run(claim_cmd, capture_output=True, text=True, check=False, timeout=30)
        parsed: dict[str, Any] = {}
        try:
            raw = json.loads(c_res.stdout)
            if isinstance(raw, dict):
                parsed = raw
        except json.JSONDecodeError:
            parsed = {}
        task_obj = parsed.get("task") if isinstance(parsed.get("task"), dict) else parsed
        leased_id = task_obj.get("taskId") or task_obj.get("task_id")
        lease_token = task_obj.get("leaseToken") or task_obj.get("lease_token")
        claim_info = {
            "requestedTaskId": None if claim_task == "next" else claim_task,
            "taskId": leased_id,
            "claimed": c_res.returncode == 0 and bool(leased_id),
            "leaseToken": lease_token,
            "workspace": task_obj.get("workspace"),
            "stderr": c_res.stderr.strip()[-1000:],
        }
        if not lease_token:
            lease_m = re.search(r"(?:lease[_ ]?token|lease)[:= ]\s*([A-Za-z0-9_-]{8,})", c_res.stdout, re.I)
            if lease_m:
                claim_info["leaseToken"] = lease_m.group(1)

    return {
        "schemaVersion": 1,
        "producer": "krineon-client-runtime",
        "registeredAt": utc_now(),
        "runtime": runtime,
        "workerId": resolved_worker,
        "agentIdentity": resolved_agent,
        "identityTrustBoundary": "env-var-self-asserted",
        "independentProofCapable": False,
        "role": role,
        "claim": claim_info,
    }
