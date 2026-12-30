# Profile Card: Desktop / Electron Applications

## TargetSpec Registration

Pin the unmodified Electron application build or unpacked `.asar` bundle with `ingress.kind: "electron-app"` and stock flags:

```json
{
  "specId": "desktop-electron-app",
  "kind": "git-build",
  "sourceUri": "/path/to/electron-app",
  "revision": "<40-char-commit-sha>",
  "ingress": { "kind": "electron-app", "argv": ["dist/main.js", "--witness", "{witness}"] },
  "buildCommand": ["npm", "run", "build"],
  "benignBaselineBase64": "eyJ1cmwiOiAiYWJvdXQ6YmxhbmsifQ==",
  "metadata": { "electronBin": "/path/to/electron" }
}
```

## Supported Oracles & Hermetic Guarantees (`ElectronDriver`)

- **`electron-ipc-rce`:** Boots the pinned Electron app inside an ephemeral `--user-data-dir` under `xvfb-run` (or `--ozone-platform=headless`) with a verifier-private `{krineonCanaryBin}` executable canary. Confirms only when an untrusted renderer navigation, IPC call, or deep-link triggers `{krineonCanaryBin}` with matching per-run nonce.
- **`electron-preload-escape`:** Plants a verifier-private main-process/preload secret (`KRINEON_PRELOAD_SECRET`) that the witness cannot self-plant; confirms only when the untrusted renderer leaks that secret across the `contextIsolation` / `preload` boundary.
- **Artifact intake:** Use `scripts/krineon ingest-artifact --artifact app.asar` and `scripts/krineon rea ingest --artifact app.asar --evidence-json rea.json --operation javascript-application` to inspect shipped bundles without trusting decompiled strings.
- **Reach probing:** Use `scripts/krineon probe --driver repro.js --source "$RO_SRC"` (`NODE_V8_COVERAGE`) to prove exact JS/TS line reach (`reached: true`) on main/preload handlers before `verify`.
