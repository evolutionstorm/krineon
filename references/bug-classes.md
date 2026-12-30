# Bug-Class Guides and the Coverage Ledger

The ledger answers one question: what has nobody tested yet? It holds one cell per entry
point and bug class. Each cell is `untested`, `clean`, `vulnerable` or `waived`.

```bash
K="scripts/krineon --compact --campaign $C"
$K coverage seed --source "$RO_SRC"                      # routes, Next.js entry points, registered targets, one codebase row
$K coverage add --kind parser --name "Flight reply decoder" --file-path packages/x/decode.js
$K coverage show --source "$RO_SRC"                      # open cells, each with its guide and oracles
$K coverage mark --surface SURF-... --bug-class xxe --status clean --actor alice \
   --evidence EXP-... --guard parse.js:40-44 --notes "DTDs disabled at parse.js:41, OOB experiment reached safe" --source "$RO_SRC"
$K coverage mark --surface SURF-... --bug-class ssrf --status vulnerable --actor alice --evidence VRD-... --notes "..."
$K coverage mark --surface all --bug-class oauth --status waived --actor alice --notes "no OAuth flow in this app"
$K finish --source "$RO_SRC"                             # exit 1 until nothing is open
```

Rules enforced in code:

- `clean` on stateful surfaces (`web`, `parser`, `native`, `kernel`) requires executable dynamic evidence (an `EXP-*` experiment with `targetReached=true`, `PRB-*` probe, non-auto-smoke hunt/flow/differential run, or refuted ProofKernel verdict) **plus** structured `--guard FILE:START-END` citations. Plain prose/markdown blobs, `origin="auto-smoke"` runs, and scanner hits are refused.
- `vulnerable` needs a confirmed verdict from one of the oracles listed for that class.
- `waived` needs an actor and a reason. Bulk `--surface all` waivers are CPG-gated and refused whenever `prepass-cpg.json` or source files show matching constructs exist in the repo.
- A cell reopens when its verdict is retracted, when the reviewed file changes, or when any cited `--guard` snippet changes.
- `finish` refuses when the ledger is missing or empty, when a discovered entry point or subsystem module is not in it,
  when any cell is untested, when `blindspots` reports `zeroCoveragePackages`, when high-priority frontiers/anomalies remain unaddressed, when `--depth deep|exhaustive` budgets are unmet, or when a possible [chain](chains.md) of confirmed bugs is undecided. A finished campaign reopens as soon as a decision changes.

Entry-point discovery reads route patterns and file conventions. It skips static pages that read no request
input, and it misses custom routers, queue consumers and library APIs. A framework or library checkout may
yield nothing at all. Add those entry points yourself with `coverage add`.

Seven classes describe the design rather than one entry point: `browser-trust`, `confused-deputy`, `data-exposure`,
`exposed-management`, `llm-trust`, `parser-differential` and `sandbox-escape`. They get one cell each on a single
`whole codebase` row. Run [`variants`](variant-patterns.md) for places to start. That row does not count as an entry
point, so it cannot close a campaign alone, and its clean cells do not reopen when a file changes.

| Bug class | Guide | Oracles |
|---|---|---|
| `access-control` | [profile-web.md](profile-web.md) | `web-cross-tenant-read`, `web-authz-mutation`, `web-state-leak` |
| `browser-trust` | [variant-patterns.md](variant-patterns.md) | `web-xss`, `web-authz-mutation` |
| `cache-poisoning` | [profile-web.md](profile-web.md) | `web-cache-poisoning` |
| `command-injection` | [profile-control-plane.md](profile-control-plane.md) | `web-server-rce`, `native-command-exec` |
| `confused-deputy` | [variant-patterns.md](variant-patterns.md) | `web-cross-tenant-read`, `web-authz-mutation`, `web-ssrf-oob` |
| `data-exposure` | [variant-patterns.md](variant-patterns.md) | `web-cross-tenant-read`, `web-state-leak` |
| `denial-of-service` | [profile-web.md](profile-web.md) | `web-dos`, `web-cost-amplification` |
| `deserialization` | [deserialization.md](bug-classes/deserialization.md) | `web-server-rce`, `native-command-exec`, `native-path-escape`, `web-dos` |
| `exposed-management` | [variant-patterns.md](variant-patterns.md) | `web-cross-tenant-read`, `web-authz-mutation`, `web-server-rce` |
| `jwt` | [jwt.md](bug-classes/jwt.md) | `web-cross-tenant-read`, `web-authz-mutation` |
| `llm-trust` | [variant-patterns.md](variant-patterns.md) | `web-ssrf-oob`, `web-cross-tenant-read`, `web-authz-mutation` |
| `memory-safety` | [profile-native.md](profile-native.md) | `asan-fault`, `ubsan-fault`, `controlled-pc`, `kasan-splat` |
| `oauth` | [oauth.md](bug-classes/oauth.md) | `web-cross-tenant-read`, `web-authz-mutation` |
| `parser-differential` | [variant-patterns.md](variant-patterns.md) | `web-authz-mutation`, `web-cross-tenant-read`, `web-ssrf-oob`, `native-integrity-bypass` |
| `path-traversal` | [profile-native.md](profile-native.md) | `native-path-escape`, `native-integrity-bypass` |
| `prototype-pollution` | [prototype-pollution.md](bug-classes/prototype-pollution.md) | `web-server-rce`, `web-authz-mutation`, `web-xss`, `web-dos` |
| `race-condition` | [race-condition.md](bug-classes/race-condition.md) | `web-limit-bypass`, `web-interference`, `web-state-leak`, `web-authz-mutation`, `web-cross-tenant-read`, `native-path-escape`, `native-integrity-bypass`, `kcsan-race` |
| `request-smuggling` | [http-protocol-harness.md](http-protocol-harness.md) | `web-request-smuggling` |
| `sandbox-escape` | [variant-patterns.md](variant-patterns.md) | `web-server-rce`, `native-command-exec`, `native-path-escape` |
| `sql-injection` | [profile-web.md](profile-web.md) | `web-sql-injection` |
| `ssrf` | [profile-web.md](profile-web.md) | `web-ssrf-oob` |
| `template-injection` | [template-injection.md](bug-classes/template-injection.md) | `web-server-rce`, `web-xss` |
| `xss` | [profile-web.md](profile-web.md) | `web-xss` |
| `xxe` | [xxe.md](bug-classes/xxe.md) | `web-ssrf-oob`, `web-dos` |
