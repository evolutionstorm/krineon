# Next.js, React and Node: from source to running code

What to compare between the source and the production build. Build and register the target first
([framework-adapters.md](framework-adapters.md)).

```bash
K="scripts/krineon --compact --campaign $C"
$K map status --source "$RO_SRC" --entrypoints   # outside-in entrypoint compass (0 map credit)
$K cpg index --source "$RO_SRC"                  # unified call/field graph (inert, zero leads)
$K coverage seed --source "$RO_SRC"              # entry points for the ledger
$K probe --driver repro.js --source "$RO_SRC"    # NODE_V8_COVERAGE + source-map line reach
```

## What to read in the build

| File | Question |
|---|---|
| `.next/routes-manifest.json`, `app-paths-manifest.json` | Which routes exist that the source does not show at first sight? |
| `.next/server/middleware-manifest.json` | Which paths does the matcher really cover? Try other casing, encoding, locale and data routes. |
| `server-reference-manifest.json` | Which Server Functions can be called, even if no page uses them? |
| `prerender-manifest.json` | What is cached, for how long, and does it depend on the user? |
| source maps | Which source line runs for this generated line? |

## Questions worth an experiment

- **Middleware and handler:** does the handler check access itself? If only middleware does, find a path that reaches the
  handler without it.
- **Path meaning:** do the matcher and the router read the same path the same way?
- **Client and server boundary:** which arguments of a Server Function are trusted because "our form sends them"?
- **Caches:** does the key contain everything the result depends on, such as the user?
- **Environment:** which branches differ between the build you test and the one that is deployed?
- **Dynamic modules:** can a request choose the module or export that is loaded?

A name such as `auth()` on a route proves nothing. Trace what it does with the result.

## From question to proof

Write each question as one baseline request, one that must be refused and one that should be refused but may not be.
Test line reach with `run-experiment` / `probe` (with `NODE_V8_COVERAGE` source-map remapping) and prove bugs with `verify`
using the oracle that fits: `web-cross-tenant-read`,
`web-authz-mutation`, `web-cache-poisoning`, `web-server-rce` or another from [profile-web.md](profile-web.md).
Coverage of server bundles is described in [javascript-coverage-generation.md](javascript-coverage-generation.md).
