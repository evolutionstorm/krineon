# Profile Card: Native C / C++ / Rust

## TargetSpec Registration

Pin a `git-build` or digest-pinned `oci-image` target inside Verifier state:

```json
{
  "specId": "libparser-main",
  "kind": "git-build",
  "sourceUri": "/path/to/repo",
  "revision": "<40-char-commit-sha>",
  "ingress": { "kind": "stdin", "argv": [], "customHarness": false },
  "buildCommand": ["clang", "-O0", "-g", "-fsanitize=address,undefined", "{src}/app.c", "-o", "{out}/target"],
  "testCommand": ["sh", "-c", "ctest --test-dir {out}"],
  "pinnedTestPaths": ["tests/"],
  "benignBaselineBase64": "b2sK"
}
```

## Supported Oracles & Driver

- **Driver:** `ContainerDriver` (offline Docker/nsjail: `--network=none`, `--read-only`, `--cap-drop=ALL`, verifier-private `ASAN_OPTIONS=log_path=/krineon-san/sanitizer.log`) or `LocalNativeDriver` for unisolated local development.
- **Oracles:** `asan-fault`, `ubsan-fault`, `controlled-pc`.
- **ProofTier:** Stock CLI/file ingress earns `stock-ingress`; custom libFuzzer harnesses are mechanically labeled `harness-only`.
- **Mandatory rejections:** Findings requiring a user to clone or download untrusted code/repositories, or impacting only a dev server, are unconditionally rejected by `ProofKernel`, `TargetSpecRegistry`, and `PolicySignOff`.

## Workflow

1. `krineon init` + `krineon register-target --spec-json target.json`
2. `krineon prepass --source "$SRC"` then `krineon hunt --source "$SRC"`
3. `krineon verify --spec-id libparser-main --oracle asan-fault --witness witness.bin [--patch fix.patch]`
4. `krineon export --format sarif --source "$SRC" --output report.sarif`
