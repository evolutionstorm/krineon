# Testing a web framework as it is deployed

A bug in a development server does not count, so test the production build. Register it as a lab target that the Kernel
builds and starts itself:

```json
{
  "specId": "shop-node22",
  "kind": "git-build",
  "sourceUri": "/owned/shop",
  "revision": "<40-char-commit-sha>",
  "buildCommand": ["sh", "-c", "cp -r {src}/. {out}/app && cd {out}/app && npm ci && npm run build && printf '#!/bin/sh\\ncd \"$(dirname \"$0\")/app\" && exec node node_modules/next/dist/bin/next start -p \"$1\"\\n' > {out}/target && chmod +x {out}/target"],
  "ingress": {"kind": "http-server", "argv": ["{port}"]},
  "metadata": {"http": {"readyPath": "/", "startupSeconds": 60}}
}
```

`scripts/krineon --compact --campaign "$C" register-target --spec-json shop.json --verify-baseline` builds it once and
checks that it answers. `hydrate-deps` prepares locked dependencies when the build has no network. An `oci-image`
target is better when the project ships an image.

## Rules

- Use the lockfile, a production build and the documented start command. `next dev`, `vite dev` and similar are refused.
- One target per combination that behaves differently: Node version, Node or Edge runtime, standalone output, with or
  without the proxy that is normally in front.
- Name a feature as tested only when a request reached it. A file in the source tree is not proof.

## Surfaces to list in the ledger

| Framework | Entry points |
|---|---|
| Next.js | app and pages routes, route handlers, middleware, Server Functions, RSC, rewrites, image optimization |
| React | server rendering, hydration, the Flight decoder, the client and server boundary |
| Node | raw `http`, Express, Fastify, Koa, native addons, worker threads |

`coverage seed` finds the file-based routes. Add the others with `coverage add`.
How to read a build is in [framework-analysis.md](framework-analysis.md), and how to send requests in
[http-protocol-harness.md](http-protocol-harness.md).
