# Chrome/V8 Campaign Profile

The `chrome-v8` profile coordinates authorized source review, structured
fuzzing, crash triage, and local browser validation. It does not download or
modify V8, launch cloud instances, visit live targets, or turn a crash into an
exploit automatically.

Use checked-in V8/Chromium tests, DCHECK/ASSERT invariants, fuzz targets, and
fixtures from the pinned revision as discovery oracles. Do not mine later
regression tests, patch history, advisories, or fixed revisions. Preserve unique
minimized stack clusters and invariant breaks as research leads even before an
RCE chain exists; only filing promotion requires the complete chain.

Its lanes are deliberately non-exhaustive. The open-ended expansion lane and
`task-add` command capture new source-derived directions during a campaign.
Blocked paths use the evidence-driven `schedule-unblock` protocol described in
[blocker-resolution.md](blocker-resolution.md); a lane does not stop merely
because its first harness or assumption failed.

## Initialize the campaign

Pin an existing local V8 checkout and its exact revision:

```bash
scripts/krineon --compact --campaign "$CAMPAIGN" init \
  --target v8 --source /owned/checkouts/v8 --revision "$V8_COMMIT" --confirm-local-lab
scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout \
  --source /owned/checkouts/v8 --revision "$V8_COMMIT"
scripts/krineon --compact --campaign "$CAMPAIGN" register-target \
  --spec-json v8-target-spec.json --verify-baseline
```

Set structured authorization in `campaign.json` before dynamic execution.
Dynamic commands refuse campaigns without `authorization.confirmed: true` and
a named allowed environment.

The official V8 build flow uses `gclient sync`, platform build dependencies,
and `tools/dev/gm.py`; `d8` is V8's developer shell. Record the commands and GN
arguments actually used rather than assuming a named configuration implies a
specific set of mitigations or checks:

- <https://v8.dev/docs/build>
- <https://v8.dev/docs/d8>

## Register exact builds

Create at least three builds of the same pinned revision:

- `release`: closest practical engine behavior to production;
- `asan`: release-style build with AddressSanitizer;
- `ubsan`: build with UndefinedBehaviorSanitizer;
- `tsan`: race-focused build with ThreadSanitizer;
- `msan`: uninitialized-read-focused build with MemorySanitizer;
- `debug`: checks and invariant diagnostics;
- optional `jitless`: a useful negative control, not a replacement for a
  source-level explanation;
- `sandboxed-chrome`: a full Chromium binary for the later browser lane.

Register one target per build role: release, ASan and, if useful, debug. The
Verifier builds from the pinned checkout with `buildCommand`, so source revision,
command and binary belong together. Keep `args.gn` in the pinned source or write
it in the command.

```bash
K="scripts/krineon --compact --campaign $CAMPAIGN"
$K register-target --spec-json d8-release.json --build-timeout 1800 --verify-baseline
$K register-target --spec-json d8-asan.json --build-timeout 1800 --verify-baseline
```

A build longer than 30 minutes does not fit in `--build-timeout`. Build it first,
and let `buildCommand` copy the finished `d8` and its snapshot into `{out}`. Then
note the revision and hash yourself, because nothing can check them for you. All
roles must use the same source, dependencies and patches.

## Run a bounded testcase matrix

```bash
$K differential --spec-id d8-release --spec-id d8-asan --seed-file testcase.js --seconds 60
$K verify --spec-id d8-asan --oracle asan-fault --witness testcase.js
```

`differential` also changes the seed while it searches. To compare one fixed
testcase, run `verify` on each build. Work inside a disposable VM: a local target
is not isolated from the host.

Disagreements and crashes are leads, not vulnerabilities. Expected language-level nondeterminism, debug-only
assertions, OOM, timeouts, and allowed implementation differences must be
removed during triage.

The verdict carries the crash signature, which groups crashes with the same top
frames. It does not say what the attacker controls. A write or a use-after-free
stays a memory fault until `controlled-pc` or another oracle shows more.

## Check the page in sandboxed Chromium

An engine crash in `d8` must also be shown from a web page. Krineon has no command
that replays a page for a memory fault. The `web-xss` oracle uses Chromium, but
only to see whether script runs. Do this step by hand:

1. Use a full Chromium build of the pinned revision with its sandbox on. Never use
   `--no-sandbox`, `--disable-setuid-sandbox` or `--js-flags`.
2. Serve two small pages from `127.0.0.1`: the testcase and a control without the
   trigger. Use a fresh profile and a new browser process for each.
3. Keep the VM free of secrets and block its network outside loopback.
4. Record the binary hash, command line, console output, crash output and process
   list for both runs. On Linux, `Seccomp: 2` and `NoNewPrivs: 1` in
   `/proc/PID/status` of the renderer show that its sandbox is on. For macOS read
   [macos-arm64.md](macos-arm64.md).
5. Store the notes and attach them to the finding with a second person's review:

```bash
$K review --finding-id VRD-... --kind blind-replay --reviewer reviewer-b --originator analyst \
  --outcome confirmed --evidence-sha256 "$SHA" --notes "crashes sandboxed Chromium, control page does not"
```

This shows that a page reaches the fault. It shows neither code execution in the
renderer nor a sandbox escape.

## Fuzzing workers

Use `scripts/fuzzer_orchestrator.py`; do not substitute
`dynamic_harness.py fuzz` for structured engine work. The latter is only a
deterministic smoke mutator.

Register the pinned Fuzzilli CLI and a REPRL-capable `d8`, attach exact build
evidence, harvest source-derived seeds, then launch native jobs:

```bash
python3 scripts/fuzzer_orchestrator.py register CAMPAIGN v8-fuzzilli \
  --engine fuzzilli --engine-binary /owned/fuzzilli/FuzzilliCli \
  --target /owned/v8/out/fuzzilli/d8 --revision FUZZILLI_AND_V8_REVISION \
  --preinstrumented-kind fuzzilli-reprl \
  --instrumentation-evidence /owned/v8/out/fuzzilli/args.gn

python3 scripts/fuzzer_orchestrator.py seed-harvest CAMPAIGN v8-fuzzilli \
  --source /owned/v8/test/mjsunit --extension .js

python3 scripts/fuzzer_orchestrator.py launch CAMPAIGN v8-fuzzilli \
  --workers 16 --duration-seconds 21600 --forward-crashes
```

The same orchestrator supports:

- Fuzzilli for coverage-guided, stateful JavaScript generation and JIT-focused
  sequences: <https://github.com/googleprojectzero/fuzzilli>
- V8's checked-in JS fuzzer and differential tooling under
  `tools/clusterfuzz/`.
- Chromium FuzzTest or libFuzzer targets for native parsers and component APIs.

Pin the fuzzer revision independently of the engine revision. Follow the
fuzzer's own target-build instructions, including any REPRL or coverage
instrumentation. Hash that evidence or run the instrument command so the
injected compiler environment is retained. Do not silently apply fuzzing-only
changes to a build later used as the production-behavior control.

Every fuzz worker must checkpoint its corpus and crash directory to persistent
storage. A Spot VM may disappear at any time. The orchestrator records command
arrays, revisions, initial/final corpus digests, worker topology, engine stats,
duration, deduplicated external crash IDs, replay-confirmed Krineon crash IDs,
and retained paths. Rebuild coverage with `coverage-rebuild`; do not infer
coverage from corpus size or depend on the target self-reporting edge names.

See [fuzzing.md](fuzzing.md) for instrumentation injection, AFL++
master/secondary sync, libFuzzer fork workers, structured generators, corpus
exchange, crash forwarding, and AFL/LLVM coverage rebuilding.

## Promotion gates

A lead advances in this order:

1. **Deterministic engine lead:** reproducible signal, sanitizer finding, or
   semantic differential with nondeterminism excluded.
2. **Minimized first fault:** the smallest practical testcase preserves the
   same root failure, and the earliest invalid state is explained.
3. **Release relevance:** not solely a DCHECK, resource exhaustion, unsupported
   internal intrinsic, or instrumented-shell artifact.
4. **Web reachability:** an owned local page reaches the behavior in full
   Chromium without internal-only V8 flags, and a control page in a second
   fresh process does not.
5. **Critical/RCE terminal:** the primitive reaches bounded real execution or
   another concrete impact that the program explicitly classifies Critical.
6. **Independent replay:** two registered workers with distinct runtime-agent
   identities rebuild or verify the pinned artifacts and reproduce the result
   in fresh processes.
7. **Sandbox claim, if any:** separately demonstrate the sandbox boundary. An
   engine memory-safety result normally establishes renderer compromise, not a
   browser sandbox escape.

Use Chromium's ASan guidance for instrumented full-browser builds and retain
whether the sandbox was enabled for each result:

<https://chromium.googlesource.com/chromium/src/+/HEAD/docs/asan.md>

## Cloud topology

Keep the coordinator, source checkout, build manifests, corpus, and crash store
on a persistent x86-64 workstation. Use disposable workers for fuzzing. Workers
claim Krineon tasks, use isolated worktrees, heartbeat long jobs, synchronize
corpora frequently, and submit results idempotently before shutdown.

Do not put cloud credentials, personal browser profiles, wallets, or unrelated
data in the research image. Expose no debugger, VNC, code-server, or SSH port
directly to the public internet.
