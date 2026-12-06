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

## Custody & Verification (`WebBrokerDriver`)

- **Out-of-band credentials:** Principal tokens/cookies stay inside `PrincipalVault`; witnesses only reference principal IDs and cannot override `Authorization` or `Cookie` headers.
- **Isolated sessions:** Each run creates fresh per-principal `CookieJar` openers and enforces scope on redirects.
- **Fresh canaries & redaction:** `{verifierCanary}`, `{nonce}`, and `{oobUrl}` are generated per run; vault secrets are automatically scrubbed from all retained blobs.
- **Oracles:** `web-cross-tenant-read`, `web-authz-mutation`, `web-ssrf-oob`.
- **Mandatory rejections:** Unconditionally reject findings impacting only a dev server (`vite dev`, `next dev`, `webpack-dev-server`, HMR, `--reload`, `/@fs/`, `/@vite/`, `/__open-in-editor`, `/__webpack_hmr`) or requiring a user to clone/download untrusted code.

## Workflow

1. Register owner-approved `web-contract` `TargetSpec` and load principal credentials in the Verifier.
2. Submit pure-data JSON declarative step witness via `krineon verify`.
3. Record scope/severity decision via `PolicySignOff` and export SARIF/Markdown with `krineon export`.
