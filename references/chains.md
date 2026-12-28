# Bug Chains

A chain is several bugs that reach an impact together that none of them reaches alone. Krineon confirms a chain
only when every link is shown to be necessary. `chain plan` suggests chains, `chain verify` decides.

```bash
K="scripts/krineon --compact --campaign $C"
$K record-lead --title "Uploads land in the plugin directory" --summary "..." --spec-id app --produces file-write:/srv/plugins
$K chain record --verdict VRD-... --requires session@admin --produces secret:api-key --surface "GET /debug"
$K chain plan --goal code-exec --output plans/        # one template per chain, plus the capabilities others lack
$K chain verify --chain plans/CHAIN-....json [--hypothesis HYP-CHAIN-...] [--repetitions 20 --min-violations 5]
$K chain show                                          # chains, and the ones still to decide
$K chain dismiss --chain-id CHAIN-... --actor alice --reason "the token is not valid for /admin"
```

## Capabilities

`CLASS[@BOUNDARY][:SUBJECT]`, for example `secret@admin:session-token`. A side that names no boundary or subject
matches any, and a path matches its parent directories. Classes: `input`, `session`, `secret`, `data-read`,
`file-read`, `file-write`, `state-write`, `internal-request`, `guard-bypass`, `memory-leak`, `memory-corruption`,
`script-exec`, `response-control`, `sql-control`, `argv-control`, `service-restart`, `code-exec`, `denial-of-service`.

- A confirmed verdict produces what its oracle shows. Anything you add is listed as `declared`: your reading, not proof.
- A match by class alone, without the same boundary or subject on both sides, is an assumption. The plan lists it under
  `assumptions`, ranks the chain lower and adds a `check:` note to the template.
- Goals that nothing reaches are listed with the one or two capabilities that are missing (`missing: "a + b"`).
- `compose` also reports `capabilityChains`, built from untested pattern matches. They are ideas and are not saved.
- `finish` refuses while a chain made only of confirmed bugs is neither confirmed nor dismissed. A refuted attempt
  decides nothing, because the chain file may be wrong.

## Chain file

```json
{
  "terminalOracle": "web-server-rce",
  "sharedTopology": "workspace",
  "repetitions": 2,
  "steps": [
    {"stepId": "leak", "specId": "app",
     "witness": {"steps": [{"path": "/debug"}]},
     "captures": {"token": {"from": "json", "pointer": "/admin/token"}},
     "postcondition": "acquired-value", "patch": {"file": "leak.patch"}},
    {"stepId": "admin", "specId": "app",
     "witness": {"steps": [{"path": "/admin?run={krineonCanaryBin}", "headers": {"X-Token": "{leak.token}"}}]}}
  ]
}
```

- `witness`, `control` and `patch` are text, JSON, `{"file": ...}`, `{"blob": SHA256}` or `{"base64": ...}`.
- `control` is the harmless input that replaces the witness. It defaults to the pinned benign baseline of the target.
- `primitiveId`, `filePath` and `startLine` connect a step to the campaign and to report locations.
- `repetitions` with `minViolations` accepts a chain that works only sometimes, such as a race. The rate of the full chain
  decides how often each control must stay safe, so a race that rarely wins is refused rather than guessed.
- `parallelGroup` on consecutive steps fires them simultaneously at a barrier for cross-step or cross-target races.
- `services` lists HTTP or TCP servers (`http-server` or `tcp-server`) that no step talks to directly: `{"serviceId": "inner", "specId": ..., "patch": ...}`.
- `interactive` targets stay alive as a single persistent stdio process across consecutive steps in a `workspace` chain (both locally and inside containers under `KRINEON_SANDBOX=require`), and binary token formats (`{leak.ptr+0x40:p64}`) resolve inside both `bodyBase64` and `sendBase64`.

**Captures.** `{"from": SOURCE}` with `body`, `json` (`pointer`), `header` or `cookie` (`name`) for HTTP steps, and
`stdout`, `stderr`, `json` or `file` (`path` in the workspace) for native ones. `regex` narrows any of them, `reply`
picks a response (default: the last). A plain string is a regex over the body. Inside one HTTP plan, a step with
`"capture": {"csrf": "..."}` gives later steps `{csrf}`.

**Tokens.** `{step.name}` in any later witness. Add an offset or format for leaked addresses: `{leak.ptr+0x40:p64}`,
`:p32`, `:hex`, and `:p64x` or `:p32x` when the leak has no `0x`. Values are percent-encoded in paths and form bodies,
except with `:raw`.

**`sharedTopology`.** `isolated` (default): each step starts from nothing, only captures carry over. `workspace`: the
steps of one run share a writable directory, the protected directory, the command canary and running servers, and
`{step.baseUrl}` names a server. Every run starts with new state and a new nonce.

**`postcondition`.** What a step shows by itself: any oracle ID, `secret-disclosure` (captured the Verifier's planted
secret), `guard-bypass` (the same final request is refused with the control), `staged-write` (wrote the run nonce into
the workspace) or `acquired-value` (a value that is absent with the control and differs per run).

## What is checked

1. All controls: the terminal oracle stays safe.
2. One control, all other witnesses, for each step: still safe. A missing capture is replaced by a random decoy and
   the later steps still run. A step with a supplied control is also left out once.
3. All witnesses, fresh nonce and state each time: violated every time, or at least `minViolations` times.
4. Each `patch` alone, with pinned tests passing: safe again.

The terminal oracle looks at the whole run, so an effect that an earlier step already had refutes the chain. A control
that crashes the target refutes it too, and a timeout gives `not-verified`.

## Reading the result

Necessary is not the same as vulnerable: a normal login is necessary too. Each link therefore states its evidence.

| Evidence | Meaning | Counts as a proven defect |
|---|---|---|
| `patch` | fixing only this link stops the chain | yes |
| `oracle` | an oracle, or a disclosed secret, shows the boundary it crosses | yes |
| `final-effect` | the last step, where the effect shows. It may only trigger what an earlier step planted | no |
| `capability` | it gives the attacker something the control does not | no |
| `necessary-only` | the chain needs it, nothing more is shown | no |

- The last step is `final-effect` in a `workspace` chain. Give it a patch to show that it is a defect itself. In an
  `isolated` chain it runs alone with the attacker's values, so it counts as `oracle`.
- The proof tier is that of the weakest link.
- A warning marks a captured value that never changes. An attacker who knows it can skip that step.
- When a link is withdrawn or refuted, the chain becomes `STALE` and leaves the exports. Verify it again to restore it.

## Limits

- A chain that wins less often than about 1 run in 20 needs a better witness first: at most 100 runs are allowed per check.
- Containers of one chain reach each other over a private Docker network without internet access or access to the host (Docker 28 or
  newer). Local and container targets cannot be mixed when a step names another server.
- `web-server-rce` and the other server oracles judge the last step, which must then be an `http-server` target.
- Patches need a `git-build` target with a pinned test command. Kernel images cannot be patched here.
- Deployed `web-contract` targets and kernel VMs do not share the workspace. A deployed target also keeps its state
  between runs, so use a disposable one. No principal may be the attacker in one step and the victim in another.
