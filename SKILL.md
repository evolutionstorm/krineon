---
name: krineon
description: Run authorized source, native, browser, kernel microVM, and web verification campaigns backed by a clean-room Proof Kernel, one CAS + DAG store, and SARIF / Markdown export.
---

# Krineon

Use Krineon only on a pinned checkout, an owned lab or an authorized environment. Scope never expands implicitly.

## Architecture Contract

Krineon separates untrusted discovery from a minimal Trusted Computing Base (`krineon/kernel/`). Discovery workers produce pure-data derivations:

```text
Derivation = (TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)
Chain = ordered links + one terminal OracleId (references/chains.md)
```

The Proof Kernel evaluates every derivation hermetically: resolves immutable `TargetSpec`, verifies benign baseline, triggers `OracleId` across `N` fresh-nonce runs, validates confined patches + pinned tests, computes `ProofTier`, and signs verdicts inside an isolated boundary.

## The Scientific Investigation Loop

Never run Krineon as a flat 6-command scan and quit on empty results. Auto-generated `harness` / `explore-flow --auto` runs are tagged `origin="auto-smoke"` and cannot mark stateful surfaces `clean`.

1. **Map Subsystems & Strange-Coupling Questions:**
   `scripts/krineon --compact --campaign "$C" prepass --source "$SRC"` · `questions --open-only` · `coverage seed --source "$SRC"` · `compose --source "$SRC"`
2. **Read Cross-Layer Code & Hypothesize:** Use `search` and record cross-file theses citing >=2 interacting sites:
   `scripts/krineon --compact --campaign "$C" hypothesize --title "..." --producer "a.c:42" --consumer "b.c:88" --invariant "..." --predicted-failure "..." --source "$SRC"`
3. **Probe & Experiment (`targetReached=true`):** Test hypotheses in <2s with `probe`, then run bespoke `experiment` drivers. On `INCONCLUSIVE_UNREACHED`, inspect `blockedAt` and iterate:
   `scripts/krineon --compact --campaign "$C" probe --driver drv.c --source "$SRC" --input in.bin`
   `scripts/krineon --compact --campaign "$C" experiment --hypothesis HYP-X --harness drv.c --source "$SRC" --input in.bin`
4. **Read Stall Telemetry & Adapt:** Read `requiredFollowUps` (`moduleLineCoveragePct`, `topBlockingGuards`, `nearMissSignals`) from `hunt`, `explore-flow`, and `differential`; adapt seeds/harnesses.
5. **Challenger "Break-My-Clean" Review:** Stateful `clean` marks require executable dynamic evidence + `--guard FILE:START-END`, plus originator-disjoint review:
   `scripts/krineon --compact --campaign "$C" review --kind challenge-clean --cell CELL-X --packet-only --source "$SRC"`
6. **Verify, Chain & Repair:**
   `scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC" --oracle asan-fault --witness "$WITNESS"`
7. **Depth-Gated Finish:** Stop only when `finish` exits 0 ([guides](references/bug-classes.md)):
   `scripts/krineon --compact --campaign "$C" finish --source "$SRC" --depth deep`

## Non-Negotiable Rules

1. **Single store:** Blobs in `store/blobs/sha256/<aa>/<digest>`; DAG state in `store/krineon.db` (`<= 6` tables).
2. **Fail-closed:** Set `KRINEON_SANDBOX=require` in CI; prose-only `clean` marks and CPG-contradicted bulk waivers are refused.
3. **Freshness & anti-spoofing:** Oracles read verifier-private logs; suppressions and `--guard` citations auto-reopen on edits.
4. **Rejections:** Reject untrusted-clone findings and dev-server-only issues (`vite dev`, `next dev`, HMR).
5. **Clean-room:** Isolate via `isolate-checkout`; search only via `search`.

## Profiles & Adapters

- Profiles: [native](references/profile-native.md) · [discovery](references/profile-discovery.md) · [V8](references/profile-v8.md) · [kernel](references/profile-kernel.md) · [web](references/profile-web.md) · [control-plane](references/profile-control-plane.md) · [protocol](references/profile-protocol-audit.md) · [safety](references/safety.md)
- Adapters: [Codex](references/codex.md) (`fork_turns="none"`) · [OpenCode](references/opencode.md) · [OMP](references/omp.md) · [Antigravity](references/antigravity.md)
