---
description: Initialize a fast Krineon exploration campaign against an authorized local checkout
---

Initialize a Krineon campaign using the single CAS + 4-table DAG store:

1. Confirm target checkout path, revision, and campaign directory from `$ARGUMENTS`.
2. Run `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$NAME" --source "$TARGET" --revision "$REV" --confirm-local-lab`.
3. Isolate the checkout read-only via `scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout --source "$TARGET" --revision "$REV"`.
4. Run Stage-0 `scripts/krineon --compact --campaign "$CAMPAIGN" prepass --source "$RO_SRC"` and check `scripts/krineon --compact client-info`.
