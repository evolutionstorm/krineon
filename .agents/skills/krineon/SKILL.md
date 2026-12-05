---
name: krineon
description: >-
  Run authorized zero-day, Critical/RCE, source-audit, local-fuzzing, and
  High/Critical web application campaigns in Antigravity (agy CLI, Antigravity
  2.0, IDE) with isolated subagents, run_workflow fan-outs, sandboxed local
  labs, machine-backed evidence, and independent fresh-conversation replay.
---

# Krineon Antigravity Adapter

Read the canonical skill contract in [SKILL.md](../../../SKILL.md) and the
Antigravity runtime adapter in
[references/antigravity.md](../../../references/antigravity.md) before launching
workers or campaign traffic.

For authorized web application campaigns, also read
[references/web-app.md](../../../references/web-app.md). The root Antigravity
conversation remains the coordinator and owns web authorization, literal
credentials, browser profiles, Burp MCP dispatch, budgets, cleanup, and final
independent replay.

## Fast Start in Antigravity

Use `scripts/krineon` directly—it auto-activates `.venv` and prepends
`~/.local/share/krineon/tools/bin` to `PATH` inside every `run_command` call.
Pass `--compact` for single-line JSON output.

```bash
# 1. Verify active ANTIGRAVITY_CONVERSATION_ID and global skill link
scripts/krineon --compact client-info
scripts/krineon setup-clients --client antigravity --apply

# 2. Fast local-lab loop (run inside Standard Sandbox Mode: BypassSandbox=false)
scripts/krineon --compact --campaign "$CAMPAIGN" quickstart --checkout "$TARGET" --confirm-local-lab
scripts/krineon --compact --campaign "$CAMPAIGN" hunt --source "$TARGET"

# 3. Emit compact invoke_subagent packets and bind antigravity:$ANTIGRAVITY_CONVERSATION_ID
scripts/krineon --compact --campaign "$CAMPAIGN" worker-packet --client antigravity --task-id "$TASK_ID"
scripts/krineon --compact --campaign "$CAMPAIGN" register-self --claim-task "$TASK_ID"
```

- Use `invoke_subagent` with `TypeName="research"` for read-only/web redacted
  work and `TypeName="self"`, `Workspace="share"` for isolated native/source
  researchers and independent verifiers.
- Use `run_workflow` for multi-module or multi-lane parallel fan-outs.
- Never reuse an originator `conversationId` via `send_message` for independent
  finding replay; always call `invoke_subagent` to create a fresh verifier
  conversation.
