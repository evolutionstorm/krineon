# Krineon Agent Operating Guide (Codex · OpenCode · OMP · Antigravity)

Use `scripts/krineon` as the single entry point. It automatically activates `.venv`
and prepends `~/.local/share/krineon/tools/bin` to `PATH` inside every fresh subshell.
Pass `--compact` for token-efficient single-line JSON output.

## Scientific Investigation Loop

Do not run Krineon as a flat 6-command scan and stop on empty results. Auto-generated harnesses
(`harness`) and flows (`explore-flow --auto`) are tagged `origin="auto-smoke"` for baseline seeding
only and cannot mark stateful surfaces `clean`.

```bash
# Stage 0 (once per host & campaign intake)
scripts/krineon setup-clients --client all --apply
scripts/krineon install-tools --tier core --tier python --apply
scripts/krineon --compact --campaign "$C" init --target "$NAME" --source "$TARGET" --revision "$REV" --confirm-local-lab
scripts/krineon --compact --campaign "$C" isolate-checkout --source "$TARGET" --revision "$REV"
scripts/krineon --compact --campaign "$C" hydrate-deps --source "$TARGET"
scripts/krineon --compact --campaign "$C" register-target --spec-json target-spec.json --use-hydrated-env --verify-baseline

# Stage 1: Map polyglot subsystems, risk tiers, Mental Model, vertical slices & strange-coupling questions
scripts/krineon --compact --campaign "$C" prepass --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" questions --open-only
scripts/krineon --compact --campaign "$C" compose --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" coverage seed --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" schedule --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" schedule --source "$RO_SRC" --fold-tier-c
scripts/krineon --compact --campaign "$C" model --category lock_order --subject core --rule "L1 -> L2" --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" model --slices --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" model --check --source "$RO_SRC"

# Stage 2: Extract normative SPEC-* rules, read cross-layer code & record hypotheses (HYP-*)
scripts/krineon --compact search --source "$RO_SRC" --pattern "<regex>"
scripts/krineon --compact --campaign "$C" spec --source-ref "RFC 9113 §8.3.1" --modality "MUST NOT" --rule-text "Reject mismatched :authority and Host" --must-reject "..."
scripts/krineon --compact --campaign "$C" hypothesize --title "..." --producer "a.c:42" --consumer "b.c:88" --invariant "..." --predicted-failure "..." --source "$RO_SRC"

# Stage 3: Fast 2s microscope (probe with I/O faults, 32-bit, soak & counter fast-forward) & experiments
scripts/krineon --compact --campaign "$C" probe --driver micro.c --source "$RO_SRC" --input seed.bin --watch-line "b.c:88" [--io-fault] [--arch-32] [--fast-forward] [--soak-ops 10000]
scripts/krineon --compact --campaign "$C" spec --evaluate "$SPEC_RULE_ID" --driver micro.c --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" experiment --hypothesis "$HYP_ID" --harness micro.c --source "$RO_SRC" --input seed.bin
# If status == INCONCLUSIVE_UNREACHED, inspect `blockedAt` and iterate the harness/input!

# Stage 4: Run fuzzing / flow / differential / invariant passes and act on `requiredFollowUps`
scripts/krineon --compact --campaign "$C" harness --source "$TARGET" --revision "$REV" --header include/api.h [--fault-inject] [--io-fault] [--soak-ops 10000] [--fast-forward] [--arch-32] [--threaded] [--sched-fuzz]
scripts/krineon --compact --campaign "$C" hunt --spec-id "$SPEC_ID" --oracle asan-fault --budget-minutes 10 --max-rounds 5
scripts/krineon --compact --campaign "$C" mine-invariants --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" variants --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" differential --spec-id "$SPEC_A" --spec-id "$SPEC_B" [--pipeline | --protocol ws|h2 | --opt-diff]
scripts/krineon --compact --campaign "$C" explore-flow --spec-id "$SPEC_ID" [--flow flow.json | --auto --source "$RO_SRC" | --harvest-tests]
scripts/krineon --compact --campaign "$C" topology --config topology.json
scripts/krineon --compact --campaign "$C" solve --source "$RO_SRC"

# Stage 5: Record ASSUME-* preconditions, mark clean with executable evidence + --guard, run challenge-clean & blind calibration
scripts/krineon --compact --campaign "$C" assume --symbol "stream->dep_prev" --precondition "non-NULL while queued==1" --site "sched.c:42" --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" coverage mark --surface "$SURF_ID" --bug-class memory-safety --status clean --actor originator --notes "..." --evidence "$EXP_ID" --guard "a.c:40-48" --assume "$ASSUME_ID" --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" review --kind challenge-clean --cell "$CELL_ID" --packet-only --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" review --kind challenge-clean --cell "$CELL_ID" --reviewer challenger-1 --outcome confirmed --evidence-sha256 "$SHA" --notes "..."
scripts/krineon --compact --campaign "$C" calibrate-slice --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" calibrate-slice --grade "$CAL_ID" --verdict bug-found --cited-line 42 --actor challenger-1

# Stage 6: Hermetic Proof Kernel verification, chaining, repair & export
scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" [--patch fix.patch] [--repetitions 20 --min-violations 3]
scripts/krineon --compact --campaign "$C" chain plan --output plans/
scripts/krineon --compact --campaign "$C" chain verify --chain plans/CHAIN-X.json
scripts/krineon --compact --campaign "$C" suppress --oracle "$ORACLE" --file-path "$REL" --source "$TARGET" --start-line 10 --end-line 25 --justification "..."
scripts/krineon --compact --campaign "$C" repair --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" --patch fix.patch --source "$TARGET"
scripts/krineon --compact --campaign "$C" export --format sarif --source "$TARGET" --output report.sarif
scripts/krineon --compact --campaign "$C" export --format markdown --source "$TARGET" --output report.md

# Stage 7: Fail-closed blindspot, frontier, anomaly & depth-budget gate
scripts/krineon --compact --campaign "$C" blindspots --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" trace
scripts/krineon --compact --campaign "$C" finish --source "$RO_SRC" --depth deep
scripts/krineon --compact benchmark
scripts/krineon tool
```

## Releases

Every update that lands on `main` gets its own release. Raise the version in `pyproject.toml` and `krineon/__init__.py`, push
`main`, then run `python3 -m krineon.runtime.release`, which only checks, and again with `--push`. It creates the branch
`release/VERSION` and the tag `vVERSION`, and refuses a version that exists. Never move or delete either one: fix a bad
release with a new version.

## Runtime Adapter Routing

- **Codex** (`$krineon`): read `references/codex.md`. Spawn isolated stateless children with `spawn_agent(fork_turns="none")`; workers return pure-data 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).
- **OpenCode** (`@krineon`): read `references/opencode.md`. Dispatch `krineon-researcher` / `krineon-verifier` (or `explore` for read-only work) returning pure-data 4-tuples to the coordinator.
- **OMP** (`skill://krineon`): read `references/omp.md`. Dispatch `task` batches with shared `context`; children stay stateless and return pure-data 4-tuples.
- **Antigravity** (`krineon` via `~/.gemini/config/skills/krineon` or `.agents/skills/krineon/`): read `references/antigravity.md`. Keep builds/probes in Standard Sandbox Mode (`BypassSandbox: false`), dispatch isolated workers with `invoke_subagent` (`TypeName="self"`, `Workspace="share"`, or `TypeName="research"` for read-only work) or `run_workflow` for parallel fan-outs.

## Invariants

- Report a campaign as complete only after `finish` exits 0 (`--depth deep` for serious audits). Never mark a stateful surface `clean` with prose notes or `origin="auto-smoke"` runs; require dynamic executable evidence + `--guard FILE:START-END` citations, and never bulk-waive bug classes whose constructs exist in `prepass-cpg.json`.
- Keep authorization, credentials, browser profiles, `TargetSpec` registration, Burp MCP dispatch, and final Proof Kernel verification in the root coordinator or Verifier daemon.
- Never promote static leads, SMT models, or single-run crashes without Proof Kernel differential verification (benign baseline + N fresh-nonce runs + enforcing controls).
- Unconditionally reject any finding that requires a user to clone or download untrusted code/repositories, or that impacts only a development server (`krineon/kernel/exclusions.py`).
- Isolate target checkouts read-only via `scripts/krineon isolate-checkout` and run repo searches via `scripts/krineon search`.
- Keep worker prompts narrow: pass absolute paths, read-only isolated checkout paths, challenger packets, and CAS digests—not full chat history.
