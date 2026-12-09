# Krineon Agent Operating Guide (Codex · OpenCode · OMP · Antigravity)

Use `scripts/krineon` as the single entry point. It automatically activates `.venv`
and prepends `~/.local/share/krineon/tools/bin` to `PATH` inside every fresh subshell.
Pass `--compact` for token-efficient single-line JSON output.

## Fast Lifecycle

```bash
# Step 0 (once per host): link clients & install missing helper tools
scripts/krineon setup-clients --client all --apply
scripts/krineon install-tools --tier core --tier python --apply

# Fast exploration (<60s to first dynamic test; unified orchestration.db)
scripts/krineon --campaign "$C" quickstart --checkout "$TARGET" --confirm-local-lab
scripts/krineon --campaign "$C" build --source "$TARGET" --extract-bitcode
scripts/krineon --campaign "$C" hunt --source "$TARGET"
scripts/krineon --campaign "$C" probe --claim "..." -- ./target_bin input.bin
scripts/krineon --campaign "$C" observe --kind guard --source file.c:10-25 --claim "..."
scripts/krineon --campaign "$C" query-code --kind slice --target fn_name
scripts/krineon --campaign "$C" audit-binary ./target_bin

# Multi-agent dispatch & immutable identity binding
scripts/krineon --compact client-info
scripts/krineon --compact --campaign "$C" worker-packet --client auto --task-id "$T"
scripts/krineon --compact --campaign "$C" register-self --claim-task "$T"
scripts/krineon --campaign "$C" submit-task --task-id "$T" --worker-id "$W" \
  --lease-token "$L" --summary "..." --conclusion "..."

# Strict promotion gate & verification
scripts/krineon --campaign "$C" freeze evidence/bin/target
scripts/krineon --campaign "$C" hypothesize --mechanism ... --baseline ... --negative ... --positive ...
scripts/krineon --campaign "$C" run-experiment HYP-...
scripts/krineon --campaign "$C" replay FINDING-ID --worker-id reviewer-b --role reviewer
scripts/krineon --campaign "$C" hunt-variants --source "$TARGET" --pattern uaf-lifetime
scripts/krineon --campaign "$C" verify-patch --source "$TARGET" --patch fix.patch ...
scripts/krineon benchmark
```

## Runtime Adapter Routing

- **Codex** (`$krineon`): read `references/codex.md`. Spawn isolated children with `fork_turns="none"` using `krineon worker-packet --client codex`.
- **OpenCode** (`@krineon`): read `references/opencode.md`. Dispatch `krineon-researcher` / `krineon-verifier` (or `explore` for read-only web work) using `krineon worker-packet --client opencode`.
- **OMP** (`skill://krineon`): read `references/omp.md`. Dispatch `task` batches with shared `context` using `krineon worker-packet --client omp`; children bind `omp:$PI_SESSION_ID` via `krineon register-self`.
- **Antigravity** (`krineon` via `~/.gemini/config/skills/krineon` or `.agents/skills/krineon/`): read `references/antigravity.md`. Keep builds/probes in Standard Sandbox Mode (`BypassSandbox: false`), dispatch isolated workers with `invoke_subagent` (`TypeName="self"`, `Workspace="share"`, or `TypeName="research"` for read-only web work) or `run_workflow` for parallel fan-outs using `krineon worker-packet --client antigravity`; children bind `antigravity:$ANTIGRAVITY_CONVERSATION_ID` via `krineon register-self`.

## Invariants

- Keep authorization, credentials, browser profiles, Burp MCP dispatch, and final replay in the root coordinator.
- Never promote static leads, SMT models, or single-run crashes without independent fresh-identity replay and enforcing controls.
- Unconditionally reject any finding that requires a user to clone or download untrusted code/repositories, or that impacts only a development server (enforced mechanically in `krineon/kernel/exclusions.py`).
- Isolate target checkouts read-only via `scripts/krineon isolate-checkout` and run repo searches via `scripts/krineon search` so `.git/`, `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`, and `deny.toml` are automatically excluded and the pinned checkout is never mutated.
- Keep worker prompts narrow: pass absolute paths and artifact IDs, not full chat history.
