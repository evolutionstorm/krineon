---
name: krineon
description: Run authorized source, native, browser, sandbox, and High/Critical web security campaigns with falsification controls, machine-backed evidence, and independent replay.
---

# Krineon router

Use Krineon only for a pinned source checkout, an owned local lab, or an
explicitly authorized application. Authorization does not expand implicitly.
Do not use patch-diff or advisory mining to discover undisclosed variants.

The primary agent owns scope, authorization, the durable scheduler, signing,
runtime dispatch, and promotion. Workers analyze assigned mechanisms and
return evidence; they do not promote their own claims. A static lead, crash,
panic, or model assertion is not a finding. Promotion needs a supported ingress,
an invariant failure, a concrete primitive or forbidden terminal, matched
controls, and fresh independent replay.

## Start

Prefer the compact façade:

```sh
scripts/krineon --compact --campaign "$CAMPAIGN" quickstart --checkout "$TARGET" --confirm-local-lab
scripts/krineon --compact --campaign "$CAMPAIGN" status
scripts/krineon --compact --campaign "$CAMPAIGN" worker-packet --client auto --task-id "$TASK_ID"
```

Run `plan` before assigning workers. It writes `lane-activation.json`; each
worker receives only that lane's `contextFiles` in `KRINEON_CONTEXT`. Read those
files first. Expand to [the full methodology](references/full-methodology.md)
only when a lane is blocked or a promotion decision requires it.

Use the active client's runtime adapter:

- Codex: [references/codex.md](references/codex.md). Spawn independent workers
  with `fork_turns="none"`; bind their returned identity to the durable
  scheduler and use a fresh identity for replay.
- OpenCode: [references/opencode.md](references/opencode.md).
- OMP: [references/omp.md](references/omp.md).
- Antigravity: [references/antigravity.md](references/antigravity.md).

## Non-negotiable gates

1. Freeze exact target artifacts and record the campaign epoch.
2. Keep exploration records ineligible for promotion.
3. For a candidate, define baseline, negative, and positive cases whose only
   meaningful difference is the proposed mechanism.
4. Preserve raw output and recompute assertions; tool summaries are hints.
5. Require a separate observer and fresh-identity replay. Never treat a
   `refuted`, incomplete, or same-worker replay as confirmation.
6. Record blockers and negative knowledge with their exact scope. Tool absence,
   adapter failure, or an empty result is a coverage fact, not proof of safety.
7. For web work, authenticated traffic and literal secrets remain in the
   coordinator broker. Workers receive redacted artifacts only.

Read [references/safety.md](references/safety.md) and the lane-selected
promotion contract before runtime work. Use
[references/critical-rce.md](references/critical-rce.md) for native/source
campaigns, [references/web-app.md](references/web-app.md) for authorized web
campaigns, and [references/kernel-sandbox.md](references/kernel-sandbox.md) for
disposable kernel experiments.
