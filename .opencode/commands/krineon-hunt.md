---
description: Run Krineon closed-loop autonomous discovery (static -> harness -> fuzz -> SMT -> RCA -> variants)
---

Run Krineon's closed-loop autonomous hunt against an authorized local checkout:

1. Resolve `--campaign` and `--source` from `$ARGUMENTS` (verify campaign authorization is confirmed).
2. Execute `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --source "$TARGET"`.
3. Report static leads, compiled harness status, confirmed minimized crashes with RCA, drafted ASan+GDB primitive recipes, and discovered sibling variants.
4. For any confirmed crash, recommend spawning a fresh `krineon-verifier` subagent using `scripts/krineon worker-packet --client opencode --role reviewer`.
