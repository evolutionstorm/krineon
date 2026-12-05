---
description: Initialize a fast Krineon exploration campaign against an authorized local checkout
---

Initialize a fast Krineon campaign using `scripts/krineon quickstart`:

1. Confirm target checkout path and campaign directory from `$ARGUMENTS`.
2. Run `scripts/krineon --compact --campaign "$CAMPAIGN" quickstart --checkout "$TARGET" --confirm-local-lab`.
3. Inspect available tools via `scripts/krineon --compact client-info` and summarize the next concrete discovery step.
