---
name: krineon
description: >-
  Run authorized source, native, kernel microVM, and web verification campaigns
  in Antigravity (agy CLI, Antigravity 2.0, IDE) backed by Krineon's Proof
  Kernel, single CAS + 4-table DAG store, and SARIF 2.1.0 export.
---

# Krineon Antigravity Adapter

Read [SKILL.md](../../../SKILL.md) and [references/antigravity.md](../../../references/antigravity.md)
for the canonical 4-tuple contract `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).

## Fast Start in Antigravity

Keep builds, tests, and probes in Standard Sandbox Mode (`BypassSandbox: false`).
Use `scripts/krineon --compact` for single-line JSON output:

```bash
scripts/krineon --compact client-info
scripts/krineon --compact --campaign "$C" init --target "$NAME" --confirm-local-lab
scripts/krineon --compact --campaign "$C" map status --source "$SRC"
scripts/krineon --compact --campaign "$C" probe --driver drv.c --source "$SRC" --input in.bin
scripts/krineon --compact --campaign "$C" hunt --spec-id "$SPEC" --tension "$TENSION_ID" --budget-minutes 5
scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC" --oracle asan-fault --witness "$WITNESS"
scripts/krineon --compact --campaign "$C" export --format sarif --source "$SRC" --output report.sarif
```

- Dispatch read-only discovery with `invoke_subagent` (`TypeName="research"`) and isolated code/harness workers with `TypeName="self"`, `Workspace="share"`.
- Use `run_workflow` for parallel multi-module discovery fan-outs.
- Keep authorization, credentials, `TargetSpec` registration, and final verification in the coordinator or Verifier daemon.
- Unconditionally reject any finding that requires a user to clone or download untrusted code/repositories or that impacts only a development server.
