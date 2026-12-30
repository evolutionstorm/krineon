---
name: krineon
description: Run authorized source, native, browser, kernel microVM, and web verification campaigns backed by a clean-room Proof Kernel, one CAS + DAG store, and SARIF / Markdown export.
---

# Krineon

Use Krineon only on a pinned checkout, an owned lab or an authorized environment. Scope never expands implicitly.

## Architecture Contract

Discovery workers stay untrusted and emit pure-data derivations for the minimal Proof Kernel (`krineon/kernel/`):

```text
Derivation = (TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)
Chain = ordered links + one terminal OracleId (references/chains.md)
```

The Proof Kernel resolves immutable `TargetSpec`, checks benign baseline, triggers `OracleId` across `N` fresh-nonce runs, validates confined patches + pinned tests, and signs verdicts inside an isolated boundary.

## The Scientific Investigation Loop

Never run a flat scan and quit on empty results. Auto-generated `harness` / `explore-flow --auto` runs are `origin="auto-smoke"` and cannot mark stateful surfaces `clean`.

1. **Map Risk Tiers, Mental Model & Questions:**
   `scripts/krineon --compact --campaign "$C" prepass --source "$SRC"` · `questions --open-only` · `coverage seed --source "$SRC"` · `schedule --source "$SRC"` · `model --slices --source "$SRC"`
2. **Spec Rules & Hypotheses:** Record `SPEC-*` must-reject rules (`spec`), ownership/lock/trust invariants (`model`), and cross-file theses (`hypothesize` citing >=2 sites):
   `scripts/krineon --compact --campaign "$C" hypothesize --title "..." --producer "a.c:42" --consumer "b.c:88" --invariant "..." --predicted-failure "..." --source "$SRC"`
3. **Probe & Experiment (`targetReached=true`):** Run <2s `probe` (`--io-fault`, `--arch-32`, `--soak-ops`, `--fast-forward`) and bespoke `experiment` drivers. On `INCONCLUSIVE_UNREACHED`, inspect `blockedAt` and iterate:
   `scripts/krineon --compact --campaign "$C" probe --driver drv.c --source "$SRC" --input in.bin`
   `scripts/krineon --compact --campaign "$C" experiment --hypothesis HYP-X --harness drv.c --source "$SRC" --input in.bin`
4. **Adapt on Stall Telemetry:** Act on `requiredFollowUps` from `hunt`, `explore-flow`, `differential`, and run `spec --evaluate SPEC-X`.
5. **Assumptions, Challenge-Clean & Blind Calibration:** Stateful `clean` marks need executable evidence + `--guard FILE:START-END` (+ `--assume ASSUME-X`), disjoint `review --kind challenge-clean`, and periodic `calibrate-slice`:
   `scripts/krineon --compact --campaign "$C" review --kind challenge-clean --cell CELL-X --packet-only --source "$SRC"`
6. **Verify, Chain & Repair:**
   `scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC" --oracle asan-fault --witness "$WITNESS"`
7. **Depth-Gated Finish:** Stop only when `finish` exits 0 ([guides](references/bug-classes.md)):
   `scripts/krineon --compact --campaign "$C" finish --source "$SRC" --depth deep`

## Non-Negotiable Rules

1. **Single store:** Blobs in `store/blobs/sha256/<aa>/<digest>`; DAG in `store/krineon.db` (`<= 6` tables).
2. **Fail-closed:** Use `KRINEON_SANDBOX=require` in CI; prose-only `clean`, CPG-contradicted bulk waivers, falsified `ASSUME-*`, and `CAUGHT_LAZY` calibrations block closure.
3. **Freshness & rejections:** Verifier-private logs only; suppressions and `--guard` auto-reopen on edits; reject untrusted-clone and dev-server-only findings.
4. **Clean-room:** Isolate via `isolate-checkout`; search only via `search`.

## Profiles & Adapters

- Profiles: [native](references/profile-native.md) · [discovery](references/profile-discovery.md) · [V8](references/profile-v8.md) · [kernel](references/profile-kernel.md) · [web](references/profile-web.md) · [control-plane](references/profile-control-plane.md) · [protocol](references/profile-protocol-audit.md) · [safety](references/safety.md)
- Adapters: [Codex](references/codex.md) (`fork_turns="none"`) · [OpenCode](references/opencode.md) · [OMP](references/omp.md) · [Antigravity](references/antigravity.md)
