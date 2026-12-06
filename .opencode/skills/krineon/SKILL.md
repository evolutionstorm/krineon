---
name: krineon
description: Coordinate authorized Critical/RCE source research and High/Critical web application audits with independent workers, signed execution, evidence gates, and replay. Use for full campaigns against pinned source, owned labs, or explicitly authorized web environments; not for unapproved live testing or availability attacks.
compatibility: opencode
---

# Krineon for OpenCode

Read and follow [the canonical Krineon skill](../../../SKILL.md). Resolve every
script, asset, example, profile, query, and reference path from the repository
root containing that file, not from this adapter directory.

Read and follow the canonical skill, then read
`../../../references/opencode.md`. For a `web-app` campaign, also read
`../../../references/web-app.md` before creating tasks or target traffic.

## Fast OpenCode Workflow

- Use `scripts/krineon --compact` (it auto-activates `.venv` and `~/.local/share/krineon/tools/bin` inside every fresh OpenCode `bash` subshell).
- Run `scripts/krineon setup-clients --client opencode --apply` and `scripts/krineon install-tools` for one-step host setup.
- Generate compact child prompts with `scripts/krineon --compact --campaign "$C" worker-packet --client opencode --task-id "$T"`.
- Dispatch native subagents: `krineon-researcher` (local-lab/source), `explore` (read-only web/source), and a fresh `krineon-verifier` (independent replay).

The canonical skill contains the OpenCode `task`-tool orchestration rules and
the durable worker protocol. The primary agent owns web authorization, secrets,
browser state, MCP dispatch, shared budgets, cleanup, and coordinator replay.
Workers receive only redacted contracts and propose experiments. Task
completion alone is not evidence of a valid submission. OpenCode tool or MCP
permission is not campaign authorization. Unconditionally reject any finding
that requires a user to clone or download untrusted code/repositories or that
impacts only a development server.
