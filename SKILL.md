---
name: krineon
description: Run authorized source, native, browser, kernel microVM, and web verification campaigns backed by a clean-room Proof Kernel, one CAS + DAG store, and SARIF / Markdown export.
---

# Krineon

Use Krineon only on a pinned checkout, an owned lab or an authorized environment. Scope never expands implicitly.

## Architecture Contract

Krineon separates untrusted discovery from a minimal Trusted Computing Base
(`krineon/kernel/`). Discovery workers produce pure-data candidate derivations:

```text
Derivation = (TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)
Chain = ordered links + one terminal OracleId (references/chains.md)
```

The Proof Kernel evaluates every derivation hermetically:
1. Resolves immutable `TargetSpec` strictly inside the Verifier registry.
2. Runs benign baseline on stock ingress (must PASS).
3. Runs `WitnessBlob` across `N` isolated fresh-nonce runs (must trigger `OracleId` identically).
4. If `PatchBlob` is supplied: applies the path-confined diff (no traversal or pinned test edits), rebuilds, and requires `WitnessBlob` and pinned upstream tests to PASS.
5. Computes `ProofTier` (`stock-ingress` | `library-api` | `harness-only` | `non-default-config`) and signs verdicts only inside an isolated verifier boundary (`local-unisolated` stays unsigned).

## Six Core CLI Verbs

```sh
scripts/krineon --compact --campaign "$C" init --target "$NAME" --confirm-local-lab
scripts/krineon --compact --campaign "$C" prepass --source "$SRC"
scripts/krineon --compact --campaign "$C" hunt --source "$SRC"
scripts/krineon --compact --campaign "$C" verify --spec-id "$SPEC" --oracle asan-fault --witness "$WITNESS" [--patch "$PATCH"]
scripts/krineon --compact --campaign "$C" suppress --oracle "$ORACLE" --file-path "$REL" --source "$SRC" --justification "$REASON"
scripts/krineon --compact --campaign "$C" export --format sarif --source "$SRC" --output report.sarif
```

Decide entry point x bug class cells with `coverage`; stop only when `finish` exits 0 ([guides](references/bug-classes.md)).

Also: `chain`, `register-target`, `isolate-checkout`, `search`, `hydrate-deps`, `compose`, `blindspots`, `repair`, `variants`, `tool`, `status`.

## Non-Negotiable Rules

1. **Single store:** All blobs live in `store/blobs/sha256/<aa>/<digest>`; all state lives in `store/krineon.db` (`blobs`, `nodes`, `edges`, `verdicts`, `schema_migrations`, `nodes_fts`).
2. **Fail-closed isolation:** Set `KRINEON_SANDBOX=require` in CI or production; missing Docker/nsjail/KVM returns `not-verified` rather than downgrading.
3. **No raw stdout/stderr spoofing:** Sanitizer oracles read exclusively from verifier-private log paths or MicroVM serial logs.
4. **Automatic suppression freshness:** Suppressions hash the normalized source snippet and re-open if the snippet changes.
5. **Credential custody:** Web credentials and sessions stay inside `WebBrokerDriver`'s `PrincipalVault`; stored blobs are redacted.
6. **Mandatory rejections (non-waivable):** Reject any finding that requires a user to clone or download untrusted code/repositories, or that impacts only a development server (`vite dev`, `next dev`, `webpack-dev-server`, HMR, `--reload`, `/@fs/`, `/__open-in-editor`).
7. **Read-only clean-room isolation:** Isolate target checkouts with `isolate-checkout` (`0444`/`0555`, `:ro` mounts) and search only via `search` (auto-excludes `.git/`, `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`, `deny.toml`).

## On-Demand Profile Cards & Client Adapters

- Profiles (<100L each): [native](references/profile-native.md) · [discovery](references/profile-discovery.md) · [V8](references/profile-v8.md) · [kernel](references/profile-kernel.md) · [web](references/profile-web.md) · [control-plane](references/profile-control-plane.md) · [protocol](references/profile-protocol-audit.md)
- Safety policy: [references/safety.md](references/safety.md)
- Client adapters: [Codex](references/codex.md) (`fork_turns="none"` for isolated workers) · [OpenCode](references/opencode.md) · [OMP](references/omp.md) · [Antigravity](references/antigravity.md)
