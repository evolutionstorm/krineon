# Testing a client, SDK or integration

An SDK or client is attacked by what it receives: a hostile server, a manipulated configuration, or input its host
application passes on. Test it with a server you own. A real service and a real key are rarely needed.

## Client that reads a hostile reply

Register a small program that feeds stdin to the SDK's own parsing or reply handler. Then `hunt`, `differential` and
`verify` work on it as on any other target:

```json
{
  "specId": "sdk-reply",
  "kind": "git-build",
  "sourceUri": "/owned/sdk",
  "revision": "<40-char-commit-sha>",
  "ingress": {"kind": "stdin", "customHarness": true},
  "buildCommand": ["sh", "-c", "cp -r {src}/. {out}/ && install -m 755 {src}/fixture.sh {out}/target"]
}
```

`customHarness` limits the proof to `harness-only`. Show separately that an ordinary application reaches the same code.

## Client and server together

Use a chain with `"sharedTopology": "workspace"` ([chains.md](chains.md)). The owned fake server is an entry under
`services` or a step of its own, and the client step reaches it as `{serviceId.baseUrl}`. Every run starts both again.

## Credentials

- Lab runs need none. Let the fake server accept a value made for the test.
- For a deployed test account, use a `web-contract` target. Tokens stay in the Verifier's `principals.json`
  ([profile-web.md](profile-web.md)), and witnesses name only the user.
- Never put a real key in a target file, build command, witness, fixture or note.
- **Nothing here limits where a program you start outside a container connects.** Containers run without a network. Do not run a client
  that holds a real key as a local target. `KRINEON_SANDBOX=require` refuses local targets.

`assets/sdk-fixture-broker.template.json` is a checklist of what to agree on before a test against a real service:
operations, endpoints, budgets and cleanup. No command reads it.

## What to test

Reply parsing and size limits, redirects that carry credentials to another host, TLS checks that an option disables, signature
checks on webhooks, cached configuration used after an error, tokens written to logs, and state shared between two users
of one client object.
