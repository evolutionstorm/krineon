---
description: Run Krineon budgeted compiler-native discovery (`hunt`) backed by single CAS and Proof Kernel verification
---

Run Krineon's stateless compiler-native discovery against an authorized pinned TargetSpec:

1. Resolve `--campaign` and `--spec-id` (or `--source` for Stage-0 prepass) from `$ARGUMENTS`, ensuring the checkout is isolated read-only (`isolate-checkout`) and baseline pre-flight passed (`register-target --verify-baseline`).
2. Execute `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID" --tension "$TENSION_ID" --oracle asan-fault --budget-minutes 5 --max-rounds 5`.
3. Report corpus blobs stored in `store/blobs/sha256/`, coverage progression, plateau rotations, and Proof Kernel verdicts recorded in `store/krineon.db`.
4. For any candidate 4-tuple or patch diff, dispatch a fresh `krineon-verifier` subagent to independently run `scripts/krineon verify` / `scripts/krineon repair` and export SARIF 2.1.0 via `scripts/krineon export`.
