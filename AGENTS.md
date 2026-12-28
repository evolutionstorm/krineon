# Krineon Agent Operating Guide (Codex · OpenCode · OMP · Antigravity)

Use `scripts/krineon` as the single entry point. It automatically activates `.venv`
and prepends `~/.local/share/krineon/tools/bin` to `PATH` inside every fresh subshell.
Pass `--compact` for token-efficient single-line JSON output.

## Fast Lifecycle

```bash
# Step 0 (once per host): link clients & preview/install missing helper tools
scripts/krineon setup-clients --client all --apply
scripts/krineon install-tools --tier core --tier python --apply

# Campaign init, read-only checkout isolation & locked dependency hydration
scripts/krineon --compact client-info
scripts/krineon --compact --campaign "$C" init --target "$NAME" --source "$TARGET" --revision "$REV" --confirm-local-lab
scripts/krineon --compact --campaign "$C" isolate-checkout --source "$TARGET" --revision "$REV"
scripts/krineon --compact --campaign "$C" hydrate-deps --source "$TARGET"        # dry-run; add --apply as a single isolated step if needed
scripts/krineon --compact --campaign "$C" register-target --spec-json target-spec.json --use-hydrated-env --verify-baseline

# Clean-room discovery, compositional attack-graph & budgeted hunting (single CAS + 4-table DAG store/krineon.db)
scripts/krineon --compact search --source "$RO_SRC" --pattern "<regex>"
scripts/krineon --compact --campaign "$C" prepass --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" compose --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" blindspots --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" coverage seed --source "$RO_SRC"      # entry point x bug class ledger, see references/bug-classes.md
scripts/krineon --compact --campaign "$C" coverage show --source "$RO_SRC"      # open cells with their guides and oracles
scripts/krineon --compact --campaign "$C" hunt --spec-id "$SPEC_ID" --oracle asan-fault --budget-minutes 10 --max-rounds 5   # libFuzzer + AFL++, Go or Rust fuzzing; check `degraded` and `warnings`
scripts/krineon --compact --campaign "$C" harness --source "$TARGET" --revision "$REV" --header include/api.h [--fault-inject] [--threaded]   # C/C++ APIs, 3-tier graphs, OOM fault injection & 2-thread TSan harnesses
scripts/krineon --compact --campaign "$C" mine-invariants --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" variants --source "$RO_SRC"           # 15 root-cause patterns, multi-line semantic checks, unchecked call paths & object-hierarchy IDORs
scripts/krineon --compact --campaign "$C" variants --source "$RO_SRC" --like "$LEAD_ID"   # siblings of a finding (or FILE:LINE)
scripts/krineon --compact --campaign "$C" differential --spec-id "$SPEC_A" --spec-id "$SPEC_B" [--pipeline | --protocol ws|h2 | --opt-diff]   # parallel, serial Proxy->Upstream, evolutionary WS/H2, or -O0/-O2 UB diff
scripts/krineon --compact --campaign "$C" explore-flow --spec-id "$SPEC_ID" [--flow flow.json | --auto --source "$RO_SRC"]   # order, repeats, races, leaks, second-order, cross-visitor read/write IDORs
scripts/krineon --compact --campaign "$C" record-lead --title "..." --summary "..." --severity High --confidence conditional --file-path "$REL" --fact "..." --assumption "..." --control authFailAndPass=true

# Hermetic Proof Kernel verification, repair bundle, hygiene & reporting
scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" [--patch fix.patch] [--repetitions 20 --min-violations 3]
scripts/krineon --compact --campaign "$C" chain plan --output plans/             # which recorded bugs could feed each other
scripts/krineon --compact --campaign "$C" chain verify --chain plans/CHAIN-X.json   # proves every link necessary, see references/chains.md
scripts/krineon --compact --campaign "$C" suppress --oracle "$ORACLE" --file-path "$REL" --source "$TARGET" --start-line 10 --end-line 25 --justification "..."
scripts/krineon --compact --campaign "$C" repair --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" --patch fix.patch --source "$TARGET"
scripts/krineon --compact --campaign "$C" export --format sarif --source "$TARGET" --output report.sarif
scripts/krineon --compact --campaign "$C" export --format markdown --source "$TARGET" --output report.md
scripts/krineon --compact --campaign "$C" prune                                  # dry-run; add --apply to remove build caches
scripts/krineon --compact --campaign "$C" finish --source "$RO_SRC"              # exits 1 until every ledger cell is decided
scripts/krineon --compact benchmark                                             # 17 cases with fixed twins, see references/rediscovery-benchmark.md
scripts/krineon tool                                                            # list the helpers in scripts/; `tool NAME --help` runs one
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

- Report a campaign as complete only after `finish` exits 0. Never waive a cell to make it pass: a waiver states why the class does not apply or what blocks the test.
- Keep authorization, credentials, browser profiles, `TargetSpec` registration, Burp MCP dispatch, and final Proof Kernel verification in the root coordinator or Verifier daemon.
- Never promote static leads, SMT models, or single-run crashes without Proof Kernel differential verification (benign baseline + N fresh-nonce runs + enforcing controls).
- Give leads `--requires` and `--produces` so that `chain plan` can connect them. A chain verdict proves that each link is necessary, not that each link is a bug: report `defectLinks`, not the number of steps.
- Unconditionally reject any finding that requires a user to clone or download untrusted code/repositories, or that impacts only a development server (enforced mechanically in `krineon/kernel/exclusions.py`).
- Isolate target checkouts read-only via `scripts/krineon isolate-checkout` and run repo searches via `scripts/krineon search` so `.git/`, `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`, and `deny.toml` are automatically excluded and the pinned checkout is never mutated.
- Keep worker prompts narrow: pass absolute paths, read-only isolated checkout paths, and CAS digests, not full chat history.
