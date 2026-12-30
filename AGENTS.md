# Krineon Agent Operating Guide (Codex · OpenCode · OMP · Antigravity)

Use `scripts/krineon` as the single entry point. It automatically activates `.venv`
and prepends `~/.local/share/krineon/tools/bin` to `PATH` inside every fresh subshell.
Pass `--compact` for token-efficient single-line JSON output.

## The Researcher-Referee Contract (Pure First-Principles Hunting)

Krineon ships **zero** programmatic bug scanners and **zero** auto-harness generators in the CLI.
- **You (the AI)** are the sole vulnerability researcher: read every production file in bounded `<= 300`-line chunks, build the shared mental model (`notebook`), spot cross-file creepy interactions (`queue`), and author every micro-driver (`probe` / `run-experiment` / `hunt`).
- **Krineon** is your lab notebook, coverage odometer, adversarial peer-review harness, and Proof Kernel (`verify`, `chain verify`, `repair`).

```bash
# Stage 0: Campaign intake & clean-room isolation
scripts/krineon setup-clients --client all --apply
scripts/krineon install-tools --tier core --tier python --tier static --apply
scripts/krineon --compact --campaign "$C" init --target "$NAME" --source "$TARGET" --revision "$REV" --confirm-local-lab [--scope-dir src/maglev]
scripts/krineon --compact --campaign "$C" isolate-checkout --source "$TARGET" --revision "$REV"
scripts/krineon --compact --campaign "$C" hydrate-deps --source "$TARGET"
scripts/krineon --compact --campaign "$C" register-target --spec-json target-spec.json --use-hydrated-env --verify-baseline

# Epoch 1: Architecture & Invariant Mapping (`finish` locked; map BOTH endpoints before `queue push`/`hypothesize`)
scripts/krineon --compact --campaign "$C" map status --source "$RO_SRC" --entrypoints
scripts/krineon --compact search --source "$RO_SRC" --pattern "<regex>"
scripts/krineon --compact --campaign "$C" map record --source "$RO_SRC" --file-path src/a.c --start-line 1 --end-line 250 --actor worker-a --invariants "..." --state-flow "..." --creepy "..."
scripts/krineon --compact --campaign "$C" notebook add --module src --category ownership --subject rcbuf --note "+1 on submit; caller frees on <0" --site src/a.c:42 --source "$RO_SRC" --actor worker-a
scripts/krineon --compact --campaign "$C" cpg index --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" cpg query --from-map "$MAP_ID" --kind callers --target parse_frame --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" queue push --title "Callback re-entrancy on state table" --site src/a.c:120 --second-site src/b.c:88 --question "What if cb mutates table while iterating?" --source "$RO_SRC" --actor worker-a
scripts/krineon --compact --campaign "$C" spec --source-ref "RFC 9113 §8.3.1" --modality "MUST NOT" --rule-text "Reject mismatched :authority and Host" --must-reject "..."
scripts/krineon --compact --campaign "$C" epoch --source "$RO_SRC" --advance

# Epoch 2: Cross-Layer Synthesis & Bespoke Experimentation (`finish` locked)
scripts/krineon --compact build-context --source "$TARGET" --file src/a.c
scripts/krineon --compact --campaign "$C" queue claim --worker worker-b --source "$RO_SRC"
# Optional friction-only microscopes (inert OBS-TOOL-*, 0 leads, 0 map/safety credit, 3-query throttle):
scripts/krineon --compact --campaign "$C" z3-solve --from-map "$MAP_ID" --spec guard.json --source "$RO_SRC" --emit-dir seeds/
scripts/krineon --compact --campaign "$C" rea ingest --artifact build/app.so --evidence-json rea.json --operation native-inspect --source "$RO_SRC" --from-map "$MAP_ID"
scripts/krineon --compact --campaign "$C" sweep --from-map "$MAP_ID" --query custom.ql --source "$RO_SRC"
# Write bespoke micro-drivers (C/C++/Rust/Go/JS/TS/Python/prebuilt binary/kcov/TCP/compose):
scripts/krineon --compact --campaign "$C" probe --driver micro.c --source "$RO_SRC" --input seed.bin --watch-line "src/b.c:88" [--with-oom-inject] [--with-sched-fuzz] [--with-io-faults] [--arch-32] [--fast-forward] [--soak-ops 10000] [--export-wire wire.bin]
# Polyglot & multi-tier reach probes (all emit real `executedLines` for `run-experiment` `reached: true`):
scripts/krineon --compact --campaign "$C" probe --driver repro.js --source "$RO_SRC" --input seed.json
scripts/krineon --compact --campaign "$C" probe --exec-bin out/cov/d8 --exec-arg "{input}" --input poc.js --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" probe --driver repro_test.go --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" probe --microvm-spec linux-vm --vmlinux vmlinux --driver repro.bin --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" probe --tcp-addr 127.0.0.1:27017 --input turns.json --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" probe --compose-file docker-compose.yml --target-url http://127.0.0.1:3000/api --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" run-experiment --tension "$TENSION_ID" --harness micro.c --source "$RO_SRC" --input seed.bin
# If status == INCONCLUSIVE_UNREACHED (reached == false), inspect `blockedAt` and iterate!
# Promote a promising AI-authored micro-driver (or LLVMFuzzerTestOneInput + LLVMFuzzerCustomMutator) to `hunt`:
scripts/krineon --compact --campaign "$C" probe --promote ai-state-driver --driver micro.c --source "$TARGET" --revision "$REV" --sanitizer address [--with-oom-inject] [--with-io-faults] [--with-sched-fuzz]
scripts/krineon --compact --campaign "$C" hunt --spec-id ai-state-driver --tension "$TENSION_ID" --oracle asan-fault --budget-minutes 5 --max-rounds 5
scripts/krineon --compact --campaign "$C" queue submit --tension "$TENSION_ID" --worker worker-b --resolution falsified-safe --evidence "$EXP_ID" --guard "src/b.c:85-90" --notes "..." --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" epoch --source "$RO_SRC" --advance

# Epoch 3: Originator-Disjoint Adversarial Critique, ProofKernel Verification & Finish
scripts/krineon --compact --campaign "$C" challenge packet --subsystem src --source "$RO_SRC"
# Fresh fork_turns="none" Challenger blind-reads raw files first (optional Epoch 3 `challenge infer`), then submits REJECT_SHALLOW or ATTEST_DEEP:
scripts/krineon --compact --campaign "$C" challenge infer --subsystem src --challenger challenger-1 --build-spec infer.json --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" challenge submit --subsystem src --challenger challenger-1 --verdict ATTEST_DEEP --counter-experiment "$EXP_CHAL" --notes "..." --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" assume --symbol "stream->dep_prev" --precondition "non-NULL while queued==1" --site "src/a.c:42" --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" [--patch fix.patch] [--repetitions 20 --min-violations 3]
scripts/krineon --compact --campaign "$C" chain plan --output plans/
scripts/krineon --compact --campaign "$C" chain verify --chain plans/CHAIN-X.json
scripts/krineon --compact --campaign "$C" repair --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" --patch fix.patch --source "$TARGET"
scripts/krineon --compact --campaign "$C" export --format sarif --source "$TARGET" --output report.sarif
scripts/krineon --compact --campaign "$C" export --format markdown --source "$TARGET" --output report.md
scripts/krineon --compact --campaign "$C" status --source "$RO_SRC"
scripts/krineon --compact --campaign "$C" finish --source "$RO_SRC" --depth deep
```

## Releases

Every update that lands on `main` gets its own release. Raise the version in `pyproject.toml` and `krineon/__init__.py`, push
`main`, then run `python3 -m krineon.runtime.release`, which only checks, and again with `--push`. It creates the branch
`release/VERSION` and the tag `vVERSION`, and refuses a version that exists. Never move or delete either one: fix a bad
release with a new version.

## Runtime Adapter Routing

- **Codex** (`$krineon`): read `references/codex.md`. Spawn isolated stateless children with `spawn_agent(fork_turns="none")` from `queue claim` / `challenge packet`; workers return pure-data 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).
- **OpenCode** (`@krineon`): read `references/opencode.md`. Dispatch `krineon-researcher` / `krineon-verifier` (or `explore` for read-only work).
- **OMP** (`skill://krineon`): read `references/omp.md`. Dispatch `task` batches with shared `context`; children stay stateless.
- **Antigravity** (`krineon` via `~/.gemini/config/skills/krineon` or `.agents/skills/krineon/`): read `references/antigravity.md`. Keep builds/probes in Standard Sandbox Mode (`BypassSandbox: false`), dispatch isolated workers with `invoke_subagent` (`TypeName="self"`, `Workspace="share"`, or `TypeName="research"` for read-only work) or `run_workflow` for parallel fan-outs.

## Invariants

- Report a campaign as complete only after `finish` exits 0 (`epoch == 3`, `unmappedCode == 0`, `openTensions == 0`, `unchallengedSubsystems == 0`).
- Never mark any cell `clean` with prose notes or `origin="auto-smoke"` runs; `--surface all` bulk waivers are banned.
- `hunt` only fuzzes AI-authored targets (`origin != "auto-smoke"`).
- Keep authorization, credentials, browser profiles, `TargetSpec` registration, Burp MCP dispatch, and final Proof Kernel verification in the root coordinator or Verifier daemon.
- Unconditionally reject any finding that requires a user to clone or download untrusted code/repositories, or that impacts only a development server (`krineon/kernel/exclusions.py`).
- Isolate target checkouts read-only via `scripts/krineon isolate-checkout` and search strictly via `scripts/krineon search`.
