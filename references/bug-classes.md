# Bug-Class Guides and the Coverage Ledger

The ledger answers one question: what has nobody tested yet? It holds one cell per entry
point and bug class. Each cell is `untested`, `clean`, `vulnerable` or `waived`.

```bash
K="scripts/krineon --compact --campaign $C"
$K coverage seed --source "$RO_SRC"                      # routes, Next.js entry points, registered targets
$K coverage add --kind parser --name "Flight reply decoder" --file-path packages/x/decode.js
$K coverage show --source "$RO_SRC"                      # open cells, each with its guide and oracles
$K coverage mark --surface SURF-... --bug-class xxe --status clean --actor alice \
   --evidence-file notes/xxe.md --notes "DTDs disabled at parse.js:41, OOB witness refuted" --source "$RO_SRC"
$K coverage mark --surface SURF-... --bug-class ssrf --status vulnerable --actor alice --evidence VRD-... --notes "..."
$K coverage mark --surface all --bug-class oauth --status waived --actor alice --notes "no OAuth flow in this app"
$K finish --source "$RO_SRC"                             # exit 1 until nothing is open
```

Rules enforced in code:

- `clean` needs evidence: a refuted verdict, a review, an analyst lead or a file of notes. Scanner hits are refused.
- `vulnerable` needs a confirmed verdict from one of the oracles listed for that class.
- `waived` needs an actor and a reason. Only waivers accept `all`, for the surface or the bug class but
  not both, and they never overwrite a decided cell.
- A cell reopens when its verdict is retracted or when the reviewed file changes.
- `finish` refuses when the ledger is missing or empty, when a discovered entry point is not in it,
  or when any cell is untested. A finished campaign reopens as soon as a decision changes.

Entry-point discovery reads route patterns and file conventions. It skips static pages that read no request
input, and it misses custom routers, queue consumers and library APIs. A framework or library checkout may
yield nothing at all. Add those entry points yourself with `coverage add`.

| Bug class | Guide | Oracles |
|---|---|---|
| `access-control` | [profile-web.md](profile-web.md) | `web-cross-tenant-read`, `web-authz-mutation` |
| `cache-poisoning` | [profile-web.md](profile-web.md) | `web-cache-poisoning` |
| `command-injection` | [profile-control-plane.md](profile-control-plane.md) | `web-server-rce`, `native-command-exec` |
| `denial-of-service` | [profile-web.md](profile-web.md) | `web-dos` |
| `deserialization` | [deserialization.md](bug-classes/deserialization.md) | `web-server-rce`, `native-command-exec`, `native-path-escape`, `web-dos` |
| `jwt` | [jwt.md](bug-classes/jwt.md) | `web-cross-tenant-read`, `web-authz-mutation` |
| `memory-safety` | [profile-native.md](profile-native.md) | `asan-fault`, `ubsan-fault`, `controlled-pc`, `kasan-splat` |
| `oauth` | [oauth.md](bug-classes/oauth.md) | `web-cross-tenant-read`, `web-authz-mutation` |
| `path-traversal` | [profile-native.md](profile-native.md) | `native-path-escape`, `native-integrity-bypass` |
| `prototype-pollution` | [prototype-pollution.md](bug-classes/prototype-pollution.md) | `web-server-rce`, `web-authz-mutation`, `web-xss`, `web-dos` |
| `race-condition` | [race-condition.md](bug-classes/race-condition.md) | `web-authz-mutation`, `web-cross-tenant-read`, `native-path-escape`, `native-integrity-bypass`, `kcsan-race` |
| `request-smuggling` | [http-protocol-harness.md](http-protocol-harness.md) | `web-request-smuggling` |
| `sql-injection` | [profile-web.md](profile-web.md) | `web-sql-injection` |
| `ssrf` | [profile-web.md](profile-web.md) | `web-ssrf-oob` |
| `template-injection` | [template-injection.md](bug-classes/template-injection.md) | `web-server-rce`, `web-xss` |
| `xss` | [profile-web.md](profile-web.md) | `web-xss` |
| `xxe` | [xxe.md](bug-classes/xxe.md) | `web-ssrf-oob`, `web-dos` |
