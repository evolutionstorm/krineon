---
name: krineon
description: Run authorized source, native, browser, kernel microVM, and web verification campaigns backed by a clean-room Proof Kernel, one CAS + DAG store, and SARIF / Markdown export.
---

# Krineon

Use Krineon only on a pinned checkout, an owned lab or an authorized environment. Scope never expands implicitly.

## Researcher-Referee Contract

- **You (the AI) are 100% of the researcher:** Zero canned scanners (`semgrep`/`opengrep`/`cppcheck`/`joern-scan` removed) or auto-harnesses. Read production files in `<= 300`-line chunks, map BOTH endpoints before `queue push`/`hypothesize`, and author every driver.
- **Krineon is your notebook, odometer, read-before-query microscope (`cpg`/`z3-solve`/`rea`/`sweep`), peer-review & Proof Kernel (`krineon/kernel/`):** Inert `OBS-TOOL-*` notes (0 leads, 0 map/safety credit; 3-query cap):

```text
Derivation = (TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)
Chain = ordered links + one terminal OracleId (references/chains.md)
```

## Three Mandatory Epochs

`finish` unlocks only when `epoch == 3`, `unmappedCode == 0`, `openTensions == 0`, and `unchallengedSubsystems == 0`:

1. **Epoch 1 — Architecture & Invariant Mapping:** Isolate read-only (`isolate-checkout`), map every production file in `<= 300`-line chunks (`map record`), compound invariants (`notebook add`), push cross-file theses (`queue push`), and advance (`epoch --advance`):
   `scripts/krineon --compact --campaign "$C" map status --source "$SRC"`
   `scripts/krineon --compact --campaign "$C" notebook add --module core --category ownership --subject rcbuf --note "..."`
   `scripts/krineon --compact --campaign "$C" queue push --title "..." --site "a.c:42" --second-site "b.c:88" --question "..." --source "$SRC"`
2. **Epoch 2 — Cross-Layer Synthesis & Experimentation:** Claim tensions in fresh `fork_turns="none"` workers (`queue claim`), run <2s micro-experiments (`probe`), iterate until `reached: true` (`run-experiment`), promote bespoke drivers to `hunt`, and close tensions (`queue submit`):
   `scripts/krineon --compact --campaign "$C" probe --driver drv.c --source "$SRC" --input in.bin --promote "$SPEC"`
   `scripts/krineon --compact --campaign "$C" run-experiment --tension TENSION-X --harness drv.c --source "$SRC" --input in.bin`
   `scripts/krineon --compact --campaign "$C" hunt --spec-id "$SPEC" --tension "$T" --oracle asan-fault --budget-minutes 5`
3. **Epoch 3 — Adversarial Challenge & Proof/Repair:** Disjoint Challengers blind-read raw source first (optional `challenge infer`), issue `REJECT_SHALLOW` if Worker A echoed static call-graph/decompiler edges without reading both ends & reaching lines via `probe`, or `ATTEST_DEEP`; prove via `verify`/`chain verify`/`repair`; close when `finish` exits 0 ([guides](references/bug-classes.md)):
   `scripts/krineon --compact --campaign "$C" challenge packet --subsystem core --source "$SRC"`
   `scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC" --oracle asan-fault --witness "$WITNESS"`
   `scripts/krineon --compact --campaign "$C" finish --source "$SRC" --depth deep`

## Non-Negotiable Rules

1. **Single store:** Blobs in `store/blobs/sha256/<aa>/<digest>`; DAG in `store/krineon.db` (`<= 6` tables).
2. **Fail-closed:** Prose-only `clean`, `--surface all` bulk waivers, `auto-smoke` targets in `hunt`, and `reached: false` closures are refused.
3. **Clean-room & rejections:** Isolate via `isolate-checkout`; search only via `search`; reject untrusted-clone and dev-server-only findings.

## Profiles & Adapters

- Profiles: [native](references/profile-native.md) · [discovery](references/profile-discovery.md) · [V8](references/profile-v8.md) · [kernel](references/profile-kernel.md) · [web](references/profile-web.md) · [control-plane](references/profile-control-plane.md) · [protocol](references/profile-protocol-audit.md) · [safety](references/safety.md)
- Adapters: [Codex](references/codex.md) (`fork_turns="none"`) · [OpenCode](references/opencode.md) · [OMP](references/omp.md) · [Antigravity](references/antigravity.md)
