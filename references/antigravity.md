# Antigravity runtime adapter

Use this adapter when Krineon runs in Google Antigravity (`agy` CLI,
Antigravity 2.0 desktop app, or Antigravity IDE). Antigravity provides isolated
subagents, Python workflow orchestration, terminal sandboxing, and progressive
skill loading; Krineon's single CAS + 4-table DAG (`store/krineon.db`), Proof
Kernel, and mandatory exclusion gates remain authoritative.

## Load and resolve the skill

Antigravity discovers customizations automatically across three tiers:

- **Global skill (all target workspaces):** `~/.gemini/config/skills/krineon`
  (linked automatically by `scripts/krineon setup-clients --client antigravity --apply`).
- **Workspace skill (inside this checkout):** `.agents/skills/krineon/SKILL.md`.
- **Workspace rules:** root `AGENTS.md` (loaded automatically by Antigravity and
  deduplicated by resolved path).

Resolve `scripts/`, `references/`, `assets/`, and `profiles/` from the physical
Krineon skill root (`KRINEON_SKILL_ROOT`), never from the target checkout.

The root Antigravity conversation is the coordinator. For a web campaign, read
`references/web-app.md` before creating worker tasks. Antigravity command
approvals, sandbox bypasses, browser tools, or MCP tool availability do not
broaden campaign authorization.

## Web campaign ownership

The coordinator alone owns these private or authoritative resources:

- the unredacted program intake and authorization review;
- the secret store and literal credentials;
- browser profiles, cookies, local storage, and interactive login state;
- private Burp MCP arguments and returned bodies;
- workflow signatures, the shared budget, cleanup stack, and cancellation;
- controlled HTTP, CDP, Burp, callback, and replay dispatch; and
- final coordinator re-execution and finding promotion.

Do not place those resources in a subagent prompt, shared workspace, task
result, or model-visible evidence. Keep authenticated web execution in the root
coordinator even if a child subagent could inherit MCP or browser tools.

## Worker orchestration and isolated workspaces

Use Antigravity's native subagent and workflow tools directly instead of manual
shell backgrounding or polling loops:

- **Read-only source or redacted web analysis:** call `invoke_subagent` with
  `TypeName="research"`, `Workspace="inherit"`. Antigravity runs `research`
  subagents inside a read-only sandbox with no network access.
- **Native/source researchers (`role="originator"`):** call `invoke_subagent`
  with `TypeName="self"` (or a scoped custom type via `define_subagent`) and
  `Workspace="share"` (or `"branch"`) so parallel builders and fuzzers never
  collide in one working copy.
- **Independent reviewers / verifiers (`role="reviewer"`):** always launch a
  brand-new `invoke_subagent` call (`TypeName="self"`, `Workspace="share"` or
  `"branch"`) with only pinned artifact hashes, redacted inputs, and the replay
  contract. Never reuse an originator subagent via `send_message` for
  independent replay.
- **Multi-module / multi-lane fan-outs (4+ targets):** use `run_workflow` to
  orchestrate `parallel`, `pipeline`, and `phase` stages in Python, aggregating
  redacted observations back to the root coordinator.
- **Reactive wakeup:** do not poll subagent status or use shell `sleep`; wait
  for Antigravity's automatic wakeup notifications when subagents or workflows
  complete.

Pass every worker a narrow stateless brief: absolute skill, campaign, and
read-only isolated checkout paths (`isolate-checkout`), exact revision,
redacted scope and stop conditions, the 4-tuple contract `(TargetSpecRef,
OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`), and explicit prohibition on direct
authenticated target traffic.

## Immutable identity binding and steering

Every Antigravity conversation and subagent receives a unique
`ANTIGRAVITY_CONVERSATION_ID` environment variable inside `run_command`.

- Use `send_message(Recipient=<conversationId>, Message=...)` to steer an active
  worker without altering its identity.
- A subagent's reply message is only a notification; candidates enter
  `store/krineon.db` only when verified via `scripts/krineon verify` (or
  recorded as unverified leads via `scripts/krineon record-lead`).
- Use `manage_subagents(Action="list")` to inspect live workers and
  `manage_subagents(Action="kill", ConversationIds=[...])` only after
  retaining evidence in `$CAMPAIGN` (remember `kill` deletes `share`/`branch`
  workspaces).

## Terminal sandbox discipline and optional safety hook

- Keep `run_command` in **Standard Sandbox Mode (`BypassSandbox: false`)** for
  all local-lab builds, static analyzers, probes, fuzzers, and SMT solving. The
  sandbox naturally enforces zero external network egress during fast P0–P4
  exploration without requiring a Docker container for every exploratory probe.
- Reserve `BypassSandbox: true` strictly for single coordinator-owned commands
  that genuinely require host access outside the workspace, never chained with
  local build or analysis steps.
- An optional Antigravity lifecycle hook is bundled at `.agents/hooks.json`
  (backed by `scripts/antigravity_hook.py`, disabled by default with
  `"enabled": false`). Setting `"enabled": true` activates:
  - `PreToolUse` (`run_command`): blocks accidental shell access to
    coordinator-private secret stores or private Burp MCP payloads (and blocks
    git-history/changelog/advisory access when `KRINEON_FIRST_PRINCIPLES_HOOK=1`).
  - `Stop`: reminds a worker once before exiting if an active legacy queue lease
    remains unsubmitted for its `ANTIGRAVITY_CONVERSATION_ID`.
- Always materialize a read-only worker checkout via
  `scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout --source "$SRC" --revision "$COMMIT"`
  and instruct workers to search strictly via `scripts/krineon --compact search`
  (automatically excludes `.git/`, `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`, and `deny.toml`).

## Browser, MCP, and recovery

Do not assume Antigravity has Playwright, Burp MCP, or browser access enabled
until observed in the active session's tool list. Record measured capability
facts before activating browser/MCP lanes, and enforce `references/burp-mcp.md`
for any Burp MCP calls.

If a subagent is killed or times out, inspect `store/krineon.db` (`scripts/krineon status`),
verify cleanup state for any stateful fixtures, and resume from on-disk
campaign evidence rather than conversation transcript memory.

## Fast Antigravity inner loop

`scripts/krineon` automatically activates `.venv` and prepends
`~/.local/share/krineon/tools/bin` to `PATH` inside every `run_command` call,
and `--compact` emits single-line JSON to keep context lean.

```bash
# Link Krineon into ~/.gemini/config/skills/krineon once
scripts/krineon setup-clients --client antigravity --apply

# Verify active ANTIGRAVITY_CONVERSATION_ID and skill link status
scripts/krineon --compact client-info

# Initialize single store, isolate checkout read-only, and register TargetSpec
scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$NAME" --source "$TARGET" --revision "$REV" --confirm-local-lab
scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout --source "$TARGET" --revision "$REV"
scripts/krineon --compact --campaign "$CAMPAIGN" register-target --spec-json target-spec.json --use-hydrated-env --verify-baseline

# First-principles Researcher-Referee loop (Epoch 1 map/notebook/queue -> Epoch 2 probe/run-experiment/hunt -> Epoch 3 challenge/verify/finish)
scripts/krineon --compact search --source "$RO_SRC" --pattern "<regex>"
scripts/krineon --compact --campaign "$CAMPAIGN" map status --source "$RO_SRC"
scripts/krineon --compact --campaign "$CAMPAIGN" notebook add --module core --category ownership --subject rcbuf --note "..." --source "$RO_SRC"
scripts/krineon --compact --campaign "$CAMPAIGN" queue push --title "..." --site "a.c:42" --second-site "b.c:88" --question "..." --source "$RO_SRC"
scripts/krineon --compact --campaign "$CAMPAIGN" probe --driver micro.c --source "$RO_SRC" --input seed.bin
scripts/krineon --compact --campaign "$CAMPAIGN" run-experiment --tension "$TENSION_ID" --harness micro.c --source "$RO_SRC" --input seed.bin
scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID" --tension "$TENSION_ID" --oracle asan-fault --budget-minutes 5
scripts/krineon --compact --campaign "$CAMPAIGN" challenge packet --subsystem core --source "$RO_SRC"
scripts/krineon --compact --campaign "$CAMPAIGN" verify --spec-id "$SPEC_ID" --oracle asan-fault --witness "$WITNESS"
scripts/krineon --compact --campaign "$CAMPAIGN" finish --source "$RO_SRC" --depth deep
scripts/krineon --compact --campaign "$CAMPAIGN" export --format sarif --source "$TARGET" --output report.sarif
```

For independent replay or subsystem adversarial critique (`challenge packet --subsystem core --source "$RO_SRC"`), launch a fresh `invoke_subagent` conversation with only the pinned `TargetSpec` digest / blind-read challenger packet, pure-data witness, and `scripts/krineon verify`.
