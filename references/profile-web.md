# Profile Card: Authorized Web Applications

## TargetSpec Registration

Pin an owner-approved `web-contract` with explicit allowed origins, HTTP methods, path prefixes, and per-run request caps:

```json
{
  "specId": "tenant-app",
  "kind": "web-contract",
  "sourceUri": "https://staging.example.invalid",
  "revision": "<64-char-contract-sha256>",
  "ingress": { "kind": "http-steps" },
  "benignBaselineBase64": "<base64-json-benign-steps>",
  "metadata": {
    "webContract": {
      "allowedOrigins": ["https://staging.example.invalid"],
      "allowedMethods": ["GET", "POST", "PUT", "PATCH"],
      "allowedPathPrefixes": ["/api/"],
      "maxRequestsPerRun": 12
    }
  }
}
```

## Disposable Lab Servers (`http-server` ingress)

Server-side effects can only be proven on a server the Kernel starts itself. Use kind `git-build` or `oci-image` with:

```json
"ingress": { "kind": "http-server", "argv": ["node", "server.js", "--port", "{port}"] },
"metadata": { "http": { "readyPath": "/healthz", "startupSeconds": 30, "memory": "1g", "tmpfs": ["/app/.next/cache"] } }
```

- `argv` runs in the foreground and must listen on `127.0.0.1:{port}` (also `$PORT`). For `git-build`, `{out}/target` is the executable and `argv` its arguments. For `oci-image`, `argv` replaces the image entrypoint.
- Each run gets a fresh server. Containers keep `--network=none` and a read-only root. Only the servers of one chain share a private network. Without `KRINEON_SANDBOX=require`, `git-build` servers run unisolated on the host.
- Witness: `{"steps": [{"method": "POST", "path": "/run", "body": "{krineonCanaryBin}"}]}` (body as `json`, `body` or `bodyBase64`), plus an optional check below.

| Oracle | Witness | Lab only |
|---|---|---|
| `web-server-rce` | `steps` that make the server run `{krineonCanaryBin}` | yes |
| `native-path-escape`, `asan-fault`, `ubsan-fault` | `steps` | yes |
| `web-dos` | `dosCheck: {attackSteps}` (at most 10 requests, `readyPath` must stay down for 6 s) | yes |
| `web-request-smuggling` | `smuggleCheck: {attackRaw, victimStep}` with `{verifierCanary}` in `attackRaw` | yes |
| `web-limit-bypass` | `limitCheck: {setupSteps, step, stateStep, requests?}` ([guide](bug-classes/race-condition.md)) | yes |
| `web-state-leak` | `leakCheck: {victimSteps, attackerSteps, verifyStep?, mode?, concurrent?}` with `{verifierCanary}` in `victimSteps` | yes |
| `web-interference` | `interferenceCheck: {setupSteps?, concurrentSteps, observeSteps}` with `{phase}` | yes |
| `web-cost-amplification` | `costCheck: {benignStep, attackStep, minRatio?, minAttackSeconds?}` (attack `<= 8192B`) | yes |
| `web-cache-poisoning` | `cacheCheck: {poisonStep, victimStep}` (deployed targets need `{nonce}` in both paths) | no |
| `web-sql-injection` | `sqlCheck: {step, trueMarker}` with `{sqlCond}` in `step` | no |
| `web-xss` | `xssCheck: {visitPath, storeSteps?}` with `{xssPayload}`, needs Chromium (`KRINEON_CHROME`) | no |

## Custody & Verification (`WebBrokerDriver`)

- **Out-of-band credentials:** Principal tokens/cookies stay inside `PrincipalVault`; witnesses only reference principal IDs and cannot override `Authorization` or `Cookie` headers.
- **Loading principals:** write `principals.json` in the Verifier state directory (`$C/store/verifier/` by default), owned by the coordinator with mode `600`. Workers never read it:

  ```json
  {"alice": {"tenant": "alpha", "headers": {"Authorization": "Bearer ..."}}, "bob": {"tenant": "beta", "cookies": {"sid": "..."}}}
  ```

- **Concurrent requests:** `{"parallel": [step, step]}` inside `steps` or `actorSteps` sends 2 to 32 requests together. Each one counts toward `maxRequestsPerRun`.
- **Isolated sessions:** Each run creates fresh per-principal `CookieJar` openers and enforces scope on redirects.
- **Fresh canaries & redaction:** `{verifierCanary}`, `{nonce}`, `{oobUrl}`, `{dnsAddr}`, and `{dnsPort}` are generated per run; vault secrets are automatically scrubbed from all retained blobs.
- **Oracles:** `web-cross-tenant-read` (including **4xx/5xx error-body canary leaks** when `actorSentCanary` is `false`, recording `leakedViaErrorStatus: true`), `web-authz-mutation`, `web-confused-deputy`, `web-token-leak`, `web-ssrf-oob` (supporting hermetic `dnsResponder` mixed A-records & sequential DNS rebinding via `{dnsAddr}`/`{dnsPort}`, plus `oobMockResponse` upstream chaining), and the checks above. `web-cost-amplification` (`costCheck` `<= 8192B`, e.g., partial-key hash collisions solved via `scripts/krineon z3-solve`) and `web-dos` (`dosCheck` with `<= 10` connections & `stalledRead: true`) also work natively on binary `tcp-server` targets.
- **Error-Body & Client-Held State Inspection:**
  - Never discard HTTP `4xx`/`5xx` responses during `probe` or manual testing without inspecting their full bodies for leaked cross-tenant objects, verbose error fields, SSTI reflection, or SSRF error strings.
  - Always decode client-held cookies, JWTs, signed state blobs, and URL flow/device-code tokens for serialized objects (`pickle`, PHP `unserialize`, Java serialization, ProtoJSON positional arrays) and check for secret reuse across OAuth `client_secret` and session signing keys (`SECRET_KEY`).
  - Run `scripts/krineon inventory-interfaces --source "$RO_SRC"` to diff server-registered `.proto` RPCs/enum variants, GraphQL operations, and OpenAPI routes against client UI references (`uiCoverageDiff.unreferencedServerOperations`) for Epoch 1 mapping priority.
- **Self-planted canaries:** `web-cross-tenant-read` is refused when `actorSteps` contain `{verifierCanary}` or `{nonce}`. Only the owner may plant the secret that the actor reads.
- **Mandatory rejections:** Unconditionally reject findings impacting only a dev server (`vite dev`, `next dev`, `webpack-dev-server`, HMR, `--reload`, `/@fs/`, `/@vite/`, `/__open-in-editor`, `/__webpack_hmr`) or requiring a user to clone/download untrusted code.

## Workflow

1. Register owner-approved `web-contract` `TargetSpec` and load principal credentials in the Verifier.
2. Submit pure-data JSON declarative step witness via `krineon verify`.
3. Record scope/severity decision via `PolicySignOff` and export SARIF/Markdown with `krineon export`.
