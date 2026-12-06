# Profile Card: Browser / V8 / JS Runtime

## TargetSpec Registration

Pin the unmodified runtime checkout commit SHA and exact stock flags (no debug-only or test-only flags for `stock-ingress` claims):

```json
{
  "specId": "v8-d8-release",
  "kind": "git-build",
  "sourceUri": "/path/to/v8",
  "revision": "<40-char-commit-sha>",
  "ingress": { "kind": "file", "argv": [], "nonDefaultConfig": false },
  "buildCommand": ["ninja", "-C", "{out}", "d8"],
  "testCommand": ["{out}/d8", "-e", "1+1"],
  "benignBaselineBase64": "Y29uc29sZS5sb2coMSk7Cg=="
}
```

## Supported Oracles & Rules

- **Oracles:** `asan-fault`, `ubsan-fault`, `controlled-pc`.
- **Flags rule:** Adding `--allow-natives-syntax` or `--expose-gc` sets `nonDefaultConfig: true`, which mechanically downgrades `ProofTier` to `non-default-config`.
- **Differential check:** Benign JavaScript baseline must exit cleanly before the witness script runs across `N` isolated processes with fresh nonces.
- **Mandatory rejections:** Reject any finding that requires a user to clone or download untrusted code/repositories or that impacts only a dev server.

## Workflow

1. Pin build and register `TargetSpec`.
2. Discover candidate JS witnesses with bounded local fuzzing/differential runs.
3. Submit pure-data `.js` `WitnessBlob` (and optional C++ `PatchBlob`) to `krineon verify`.
4. Export SARIF 2.1.0 or Markdown advisory via `krineon export`.
