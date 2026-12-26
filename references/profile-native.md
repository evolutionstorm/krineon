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
- **Oracles:**
  - Memory safety / control flow: `asan-fault`, `ubsan-fault`, `controlled-pc`.
  - Native integrity & boundary: `native-path-escape` (unauthorized file write / path traversal / absolute `Path::join` escape into verifier-owned `{protectedDir}`, even before non-zero exit), `native-integrity-bypass` (tampered/unauthenticated payload committed to `{protectedDir}` / `metadata.boundary.commitArtifact` with fresh `{krineonNonce}`), `native-command-exec` (verifier-owned `{krineonCanaryBin}` child execution with per-run secret + nonce receipt).
- **Boundary tokens (substituted per run by Driver only for integrity/boundary oracles):** `ingress.argv` supports `{allowedDir}`, `{protectedDir}`, `{canaryBin}`; pure-data witnesses support `{krineonAllowedDir}`, `{krineonProtectedDir}`, `{krineonProtectedFile}`, `{krineonNonce}`, `{krineonCanaryBin}`. Stdout/stderr are never trusted.
- **ProofTier:** Stock CLI/file ingress earns `stock-ingress`; custom and generated library harnesses are mechanically labeled `harness-only`. Fuzzing, library harnesses and intermittent bugs: [discovery](profile-discovery.md).
- **Mandatory rejections:** Findings requiring a user to clone or download untrusted code/repositories, or impacting only a dev server, are unconditionally rejected by `ProofKernel`, `TargetSpecRegistry`, and `PolicySignOff`.

## Clean-Room Read-Only Isolation & Repo Search

Never let discovery workers read or format the writable source checkout directly, and never run unscoped `rg`/`find` globs that can leak `.git/packed-refs`, `CHANGELOG*`, `RELEASES*`, `README*`, `docs/`, or `deny.toml`:

1. **Isolate checkout read-only:** `scripts/krineon --compact --campaign "$C" isolate-checkout --source "$SRC" --revision "$REV"` extracts a `0444`/`0555` snapshot with zero `.git/` metadata, strips excluded docs/changelogs/advisories, records a SHA-256 manifest (`isolate-checkout --verify`), and returns `dockerMountArg` (`<path>:/workspace:ro`) for container runs.
2. **Search cleanly:** Use `scripts/krineon --compact search --source "$RO_SRC" --pattern "<regex>"` (or `--files-only`) instead of raw `rg`/`find`.

## Locked Offline Dependency Hydration (Cargo / Go / npm / pip)

`ProofKernel` extracts pinned `git-build` revisions via `git archive` into a fresh temp `{src}` directory, so untracked caches inside the repo are invisible during verification. Never pin a broken `--offline` build into `TargetSpec`. Instead split setup cleanly:

1. **Dry-run plan (sandboxed, offline):** `scripts/krineon --compact --campaign "$C" hydrate-deps --source "$SRC"`
2. **Single isolated locked fetch (coordinator-owned, never chained with builds/fuzzing):** `scripts/krineon --compact --campaign "$C" hydrate-deps --source "$SRC" --apply` (populates `$C/deps/...`, verifies lockfile SHA-256 immutability, records `dependency_cache` in `store/krineon.db`).
3. **Hermetic offline builds & verification:** Register with `register-target --use-hydrated-env` (or set allowlisted `metadata.buildEnv`, e.g. `CARGO_HOME`, `CARGO_NET_OFFLINE`, `CARGO_TARGET_DIR`, `GOMODCACHE`, `GOPROXY=off`). `ProofKernel._run_build()` automatically injects `buildEnv`, enforces offline flags, and expands `{src}`/`{out}`.

## Workflow

1. `krineon init` + (if lockfile deps are uncached) `krineon hydrate-deps --source "$SRC" --apply`
2. `krineon register-target --spec-json target.json --use-hydrated-env`
3. `krineon prepass --source "$SRC"` then `krineon hunt --spec-id libparser-main`
4. `krineon verify --spec-id libparser-main --oracle asan-fault --witness witness.bin [--patch fix.patch]`
5. `krineon export --format sarif --source "$SRC" --output report.sarif`
