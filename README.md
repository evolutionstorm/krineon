# Krineon

Krineon is a **Researcher-Referee security verification platform** for authorized
source, native library, web framework, desktop (Electron), V8/browser, container,
and Linux kernel research. Source, native, browser, and sandbox campaigns hunt
for complete Critical vulnerabilities, remote code execution (RCE), sandbox
escapes, and zero-days. Web-application campaigns additionally accept
independently reproduced, program-eligible High-severity security invariant
violations.

## The Researcher-Referee Contract (v3.2)

Krineon enforces a strict separation between **research** and **verification**:

- **The AI (or human researcher) is 100% of the researcher:** Zero canned pattern
  scanners (`semgrep`, `opengrep`, `cppcheck`, `joern-scan`, stock CodeQL packs
  are hard-removed) and zero auto-harness generators exist in the CLI. You read
  every production file in bounded `<= 300`-line chunks, build the mental model,
  spot creepy cross-layer seams, and write every micro-driver, harness, and chain.
- **Krineon is your odometer, blackboard, read-before-query microscope, peer-review
  harness & Proof Kernel (`krineon/kernel/`):**
  1. **Territory Odometer, Scoped Campaigns, Wire Quota & Target Role (`map`, `--scope-dir`, `--target-role`):**
     Tracks unread shipped production LoC in `<= 300`-line chunks (`<= 2,500`-LoC
     challengeable subsystems) while granting **0 map credit** to non-shipped tooling
     directories (`bench/`, `benchmarks/`, `evals/`, `examples/`, `codemod/`). Paired
     multi-directory `--scope-dir` runs (e.g., server `<->` client) enforce a **>=30%
     cross-boundary wire quota** in `epoch` (`--site` on producer side, `--second-site`
     on consumer side). `--target-role framework|library` authorizes Idiomatic
     Reference-App Composition backed by a mandatory single-variable matched control
     (`--control-env KEY=VAL`).
  2. **Compounded Blackboard, Mapped-Both-Ends Queue & Exhaust-All-Consumers Primitive Gate (`notebook`, `queue`, `hypothesize`, `chain plan`):**
     Persists invariants/ownership notes across fresh stateless (`fork_turns="none"`)
     workers, refuses `queue push` / `hypothesize` until **both** cited `FILE:LINE`
     endpoints are mapped via `map record`, bans closing real invariant/differential
     breaks as `falsified-safe`, introduces `--resolution confirmed-primitive` (`PRIM-*`)
     auto-spawns a high-priority `TENSION-ESC-*` coached by a mandatory 5-axis
     Weaponization & Self-Bug/Downstream-Reader Rubric (including Session/Flow Swap
     Login CSRF and secondary reprocessors/exporters) plus an **Exhaust-All-Consumers
     gate** (`--consumer-query` from `cpg query --kind callers|paired-consumers` +
     `--consumer-tested` for every distinct consumer/lifetime before
     `condition-blocked`/`falsified-safe`), auto-pushes a mandatory post-verdict
     `TENSION-SIBLING-*` on every confirmed `VRD-*` / `repair` run to sweep sibling
     routes/verb overrides, split-step write paths, and child-unbound IDs, blocks
     standalone-server closure on HTTP duplicate-header/framing differentials until
     probed behind a reverse proxy (`probe --compose-file`), diffs server-registered
     `.proto`/GraphQL/OpenAPI operations against client UI references via
     `inventory-interfaces`, and upgrades `chain plan` into an AI Composition Matrix
     pairing every `(PRIM-*, Notebook Invariant)` and `(PRIM-A, PRIM-B)`.
  3. **Read-Before-Query Microscopes (`cpg`, `z3-solve`, `rea`, `sweep`, `challenge infer`):**
     Gated by `--from-map MAP-*`, exact symbol names, and a 3-query per-actor throttle
     resetting only on a new `MAP-*` read or dynamic `probe`. All tool outputs are inert
     `OBS-TOOL-*` observations granting **0 leads, 0 map credit, and 0 safety credit**.
  4. **Polyglot Execution-Reach Odometer (`probe`, `run-experiment`, `hunt`):** Executes
     AI-authored drivers across C/C++ (`llvm-cov` + `#include "krineon_fuzz.h"` SDK
     with Fail-Then-Reuse `/proc/self/fd`+`maps` rollback snapshots, lock-free
     `kr_race_barrier_t` spin-barriers, Linux `RENAME_EXCHANGE` atomic symlink-swap
     loops, and `KR_ASSERT_POOL_ZEROED` pool-canary checks),
     JS/TS/Node/Next.js (`NODE_V8_COVERAGE` + v3 source-map remapping), prebuilt
     instrumented binaries (`--exec-bin` for `d8`/`workerd`/`mongod`), Cargo Rust
     (`-C instrument-coverage`), Go (`go test -race -coverprofile`), Linux Kernel
     (auto-wrapped `kcov` + `addr2line`), Python, binary TCP (`--tcp-addr`/`--server-cmd`),
     and `docker-compose` stacks (`--compose-file`)—mechanically proving `reached: true/false`
     and promoting bespoke drivers to bounded 5-minute `hunt` bursts tied to a `TENSION-*`/`HYP-*`.
  5. **3 Mandatory Epochs & Originator-Disjoint Challengers (`epoch`, `challenge`, `finish`):**
     Locks `finish` until Epoch 3 is active, `unmappedCode == 0`, `openTensions == 0`,
     every confirmed primitive (`PRIM-*`) either yields a standing `VRD-*` or survives
     originator-disjoint Challenger weaponization (`--primitive-attest`), multi-step
     setup/map/reset/error paths pass the **Fail-Then-Reuse rollback gate**
     (`--rollback-reuse-verified`), and every
     subsystem has an originator-disjoint `ATTEST_DEEP` backed by the Challenger's own
     counter-experiment—checking all 3 phases of `sandboxTemporalWindowRubric`
     (pre-guard intake, post-guard host callbacks, declared vs. OS enforcement;
     `guard_window` notebook category), all 3 `guardChallengeQuestions` (existential
     `any()` vs. universal `all()`, cached metadata across mutable backing, and
     flatten-then-parse differentials), plus Handle-to-Path Fallback, and issuing
     `REJECT_SHALLOW` if Worker A merely echoed static tool edges or failed to compose a primitive.
  6. **Hermetic Proof Kernel (`verify`, `chain verify`, `repair`, `export`) & Hardened Cleanroom:**
     28 fixed out-of-band oracles across `ContainerDriver`, `MicroVMDriver` (including
     **VMM-as-Target** verifier-private ASan/UBSan capture for QEMU/Firecracker/Dragonball,
     optional `nestedKvm`, and mode-`0444` **read-only page-cache corruption sentinels**),
     `WebBrokerDriver` (including 4xx/5xx error-body canary leak detection on
     `web-cross-tenant-read` / `web-state-leak`, hermetic `LoopbackDNSResponder` for
     mixed-A-record and DNS-rebinding SSRF proofs, dual-browser `web-confused-deputy`,
     redirect-fragment `web-token-leak`, credential-exfil & spoofed upstream
     `oobMockResponse` chaining on `web-ssrf-oob`, and browser mode for
     `web-authz-mutation` / `web-cross-tenant-read`), `tcp-server` `costCheck` &
     `dosCheck` (partial-key hash collisions & stalled-read exhaustion under `<= 8 KiB`),
     and `ElectronDriver`, with fail-closed baselines, `protectedFilesInAllowedDir` OS
     path-normalization checks, pre-reject mutation detection (`mutated-before-reject`),
     single-variable `--control-env` checks, archive-only `isolate-checkout` stripping
     untrusted AI-agent/shell configs (`.claude/`, `.cursor/`, `.mcp.json`, `.zshenv`,
     and repo-local agent instruction files), fresh nonces, confined patch verification,
     and SARIF 2.1.0 / Markdown export.

This methodology has supported campaigns uncovering concrete multi-layer bugs
such as the MongoDB 9.0.2 WiredTiger backup-metadata RCE, Node.js 26.2.0
static-`onread` buffer aliasing through UAF/RCE, an upb stale `StringView` after
failed `oneof` decode, gVisor hostinet `SO_REUSEPORT` UID collapse, and React
Flight/Next.js serialization and cache chains.

For shipped binaries, generated bundles, and Electron `.asar` packages, run REA
separately and ingest pinned Evidence via `scripts/krineon rea ingest`. See
[REA evidence](references/rea.md).

## Requirements

Install these core components:

- Git
- Python 3.11 or later
- OpenSSL, for signed verdicts
- Codex, OpenCode, OMP (Oh My Pi), or Antigravity (`agy` CLI / Antigravity 2.0 / IDE)
- The target source code or a repository URL
- A disposable local environment for dynamic testing, when needed

Krineon works best with Codex and GPT-5.6 Sol at `max` reasoning effort.
Program rules and scope intake are optional for source-only campaigns. For a deployed
web application you register the exact origins, methods and paths first, and requests
outside them are refused.

### Helper tools for maximum coverage

Run `scripts/krineon install-tools` to preview and optionally install the helper tools required for your target, or run `scripts/tool_probe.py` to inventory what is already present without installing anything:

```bash
# 1. Dry-run preview (detects missing tools & prints exact install commands, no changes made)
scripts/krineon install-tools
scripts/krineon install-tools --tier all

# 2. Install base native/fuzzing/debug/SMT + Python AST + static microscopes
scripts/krineon install-tools --tier core --tier python --tier static --apply

# 3. Or install the full stack (core + python + static + web + kernel + rust)
scripts/krineon install-tools --tier all --apply

# 4. Or install specific tools only, or export a reviewable shell script first
scripts/krineon install-tools --tool joern --tool codeql --tool z3 --apply
scripts/krineon install-tools --tier all --script-out install-krineon-tools.sh
```

By default `install-tools` performs a non-mutating dry-run; passing `--apply` executes only the missing steps, writes `~/.local/share/krineon/tools/env.sh`, and automatically runs `scripts/tool_probe.py` to verify newly available tools.

| Tool | What it adds | Use it for |
| --- | --- | --- |
| ripgrep (`rg`) | Fast source and artifact search | Every source campaign |
| Tree-sitter CLI and Python modules | Syntax-aware source structure and candidate extraction | Multi-language source analysis |
| Trailmark | Single-revision structure, entrypoint, and data-flow assistance | Supported source languages |
| Joern (`joern`, `joern-parse`) | Code property graphs and cross-function reachability | C, C++, Java, JavaScript, and other supported languages |
| Fraunhofer AISEC CPG (`cpg-neo4j`) | Language-independent AST, DFG, EOG, CFG, CDG, and call-graph evidence | Java, C/C++, Go, Python, Rust, LLVM IR, and hypothesis-only TypeScript/JavaScript analysis |
| SVF (`wpa`) | LLVM points-to, alias, memory-object, and value-flow evidence | One pinned C/C++/Rust LLVM module at a time |
| PhASAR (`phasar-cli`) | LLVM IFDS/IDE data-flow, taint, and typestate analyses | One pinned LLVM module with a reviewed analysis configuration |
| Pysa (`pyre analyze`) | Python forward and backward taint analysis | Python applications with reviewed models and search paths |
| Infer Pulse (`infer`) | Native and JVM ownership, lifetime, and memory-safety diagnostics | C, C++, Objective-C, and Java builds captured from reviewed argv recipes |
| Go callgraph (`callgraph`) | SSA-backed static, CHA, RTA, or VTA call graphs | Go modules and services |
| Z3 CLI and Python module | Concrete inputs for source-bound arithmetic and constraint models | Parsers, integer boundaries, state machines, and protocol checks |
| CodeQL CLI | AI-authored custom `.ql` cross-file variant sweeps (stock packs banned) | Languages and builds supported by CodeQL |
| REA | Evidence from shipped binaries, generated bundles, Electron packages, and other artifacts | Source-versus-artifact differentials |

When Trailmark, Joern, Fraunhofer AISEC CPG, SVF, PhASAR, Pysa, Infer, the Go
call-graph tool, or Z3 is available and applicable, Krineon exposes them as
read-before-query microscopes (`cpg`, `z3-solve`, `rea`, `sweep`, `challenge infer`)
that store inert `OBS-TOOL-*` observations without creating leads or granting map/safety credit. See
[AISEC CPG integration](references/aisec-cpg.md),
[language-specific analysis](references/language-analysis.md), and
[helper-tool installation](references/install-tools.md).

### Artifact, live-lab, truth-ledger, and preflight commands

Krineon can now begin from packaged artifacts as well as readable source. The
artifact lane applies decoded-byte/member/ratio limits, source-identity TOCTOU
checks, traversal and symlink confinement, SHA-256 deduplication, and
fail-closed offline decompilation under `bwrap --unshare-net`. It emits an
`artifact-index/v1` plus `restoration-coverage/v3`; unresolved files remain
explicit coverage gaps. Interface inventory recursively inspects descriptors
inside JAR/WAR/EAR/ZIP layers to depth four and accounts for every route as
expanded or unresolved in shards of at most 500 rows.

```bash
scripts/krineon --campaign "$C" ingest-artifact --artifact app.war --restore
scripts/krineon --campaign "$C" inventory-interfaces --source artifacts/extracted
scripts/krineon --campaign "$C" doctor --min-free-gib 5
scripts/krineon --campaign "$C" lab-readiness --container app --port 8080
scripts/krineon --campaign "$C" lab-inspect --pid 1234 --path /etc/app/config.json
scripts/krineon --campaign "$C" lab-reset --container app
```

The campaign DB uses WAL, a 10-second busy timeout, `BEGIN IMMEDIATE` write
transactions, per-node optimistic revisions, and true read-only inspection.
`doctor` also identifies SQLite builds that lack the WAL-reset corruption fix
(safe lines: 3.44.6, 3.50.7, or 3.51.3+); `status` reports the same safety bit.
The lifecycle ledger distinguishes blocked, unreproduced, refuted, withdrawn,
and stale findings. Refuting or withdrawing a premise transitively stales
dependent chains, originator-disjoint reviews veto future exports, and
`retract` moves prior reports under `_retracted/` with an audited reason.

```bash
scripts/krineon --campaign "$C" lifecycle --finding-id VRD-... \
  --state DYNAMIC_EXISTS --actor analyst --reason reproduced
scripts/krineon --campaign "$C" attest-replay --finding-id VRD-... \
  --reviewer reviewer-b --originator analyst --outcome confirmed \
  --evidence-sha256 "$SHA" --notes 'blind replay passed'
scripts/krineon --campaign "$C" retract --finding-id VRD-... \
  --actor reviewer-b --reason 'upstream premise refuted' --export report.md
scripts/krineon --campaign "$C" trace --event-json trace-event.json
scripts/krineon --campaign "$C" trace
```

Trace metering records duration, dependency/rework context, byte/token usage,
slowest calls, and duplicate context projections. Missing usage remains
`null`; it is never silently summed as zero.

### Source decomposition, blackboard & read-before-query microscopes

Record bounded `<= 300`-line source reads, compound invariants in the shared
blackboard, and use exact-symbol microscopes only after reading code:

```bash
scripts/krineon --campaign "$C" map status --source "$SRC" --entrypoints       # unmapped ranges + framework/Trailmark entrypoints
scripts/krineon --campaign "$C" map record --source "$SRC" --file-path src/a.c --start-line 1 --end-line 200 --actor worker-a --invariants "..." --state-flow "..."
scripts/krineon --campaign "$C" notebook show                                  # compounded AI invariants & ownership
scripts/krineon --campaign "$C" cpg index --source "$SRC"                      # pure graph index (Joern/AISEC/Go-callgraph; zero leads)
scripts/krineon --campaign "$C" cpg query --from-map "$MAP_ID" --kind callers --target decode_frame --source "$SRC"
scripts/krineon --campaign "$C" z3-solve --from-map "$MAP_ID" --spec guard.json --source "$SRC" --emit-dir seeds/
scripts/krineon --campaign "$C" rea ingest --artifact app.so --evidence-json rea.json --operation native-inspect --source "$SRC"
```

All microscope commands emit inert `OBS-TOOL-*` observations (zero auto-leads,
zero map/safety credit, 3-query per-actor throttle on `cpg query` and `sweep`).
Every cited `FILE:LINE` must be read and recorded via `map record` before it can
enter `queue push` or `hypothesize`.

### Build, runtime, and fuzzing helpers

| Tool | What it adds | Use it for |
| --- | --- | --- |
| Docker | Reproducible production builds, isolated services, and disposable test environments | Framework, service, and multi-component campaigns |
| Clang and LLVM | ASan, UBSan, libFuzzer, sanitizer coverage, symbolization, and coverage reports | Native code and browser engines |
| CMake and Ninja | Fast reproducible native builds | C and C++ targets |
| AFL++ (`afl-fuzz`, `afl-showmap`) | Parallel coverage-guided fuzzing and corpus measurement | Instrumented native parsers and protocol targets |
| Fuzzilli and Swift | JavaScript engine generation and REPRL execution | V8 and JavaScript engines |
| `llvm-profdata` and `llvm-cov` | Coverage merging and source-level coverage gaps | LLVM-instrumented targets |
| LLDB or GDB | Independent crash, lifetime, and control-flow observations | Native exploitability verification |
| `minidump_stackwalk` | Stable stack recovery from minidumps | Chromium and crash-reporting targets |
| Node.js and a lockfile-aware package manager | Production JavaScript builds and persistent test workers | React, Next.js, Node.js, and web tooling |
| Rust, Cargo and `cargo-fuzz` with a nightly toolchain | Reproducible Rust builds and coverage-guided fuzzing | Rust projects |
| QEMU/KVM, qemu-img, bpftrace, and syzkaller | Disposable kernel overlays | `kernel-sandbox` campaigns |

`scripts/harness_synthesizer.py` turns parser, protocol, and state-machine
leads into source-hashed libFuzzer, multi-call state-sequence,
FuzzTest/protobuf, or Fuzzilli-template scaffolds. A reviewed adapter supplies
the target ABI; Krineon does not guess it. Compile verification runs through
an offline container. `scripts/binary_layout_analysis.py` produces
offline build-ID, symbol, vtable, struct/slab, and return-window evidence bound
to one artifact hash.

For Chromium and V8, also install `depot_tools` (`gclient`, `gn`, and
`autoninja`), Ninja, Clang, `llvm-symbolizer`, a sandboxed Chrome or Chromium
binary, and Fuzzilli when JavaScript-engine fuzzing is in scope. On macOS,
install Xcode command-line tools, LLDB, `atos`, `codesign`, `lipo`, `otool`, and
`dwarfdump`.

### Web application helpers

| Tool | What it adds | Use it for |
| --- | --- | --- |
| Chrome or Chromium | A real browser that shows whether injected script runs | The `web-xss` oracle |
| Playwright | Optional browser fixture and compatibility support | Owned browser test environments |
| Burp Suite MCP | Filtered proxy history, exact requests, and Repeater preparation | Authorized manual and agent-assisted web testing |
| Nuclei | Template checks that you run yourself | Leads only; Krineon installs it but does not run it |
| ffuf | Endpoint discovery that you run yourself | Approved targets only; Krineon installs it but does not run it |

Burp Suite MCP must already be enabled in Codex, OpenCode, OMP, or Antigravity. Krineon
does not install, configure or limit Burp. The coordinating agent must keep its
calls inside the agreed scope ([guide](references/burp-mcp.md)).

### Application and SDK fixtures

Test an SDK or client against a server you own. Krineon can fuzz its reply parser,
or start client and server together in a chain. Real credentials are not needed for
that. See [testing a client, SDK or integration](references/sdk-fixture-broker.md).

## Supported hosts

Krineon supports these native 64-bit hosts:

- Linux on `x86_64` or `arm64`
- macOS on Apple Silicon (`arm64`)

Krineon normalizes the common `aarch64` and `armx64` aliases to the canonical
Apple architecture name, `arm64`.

On macOS, install Xcode and its command-line tools before you build native
targets. See
[macOS arm64 campaigns](references/macos-arm64.md).

## Setup for Codex, OpenCode, OMP, and Antigravity

Clone Krineon once and link it into all four client skill directories with one
command (dry-run by default; pass `--apply` to create symlinks):

```bash
git clone https://github.com/evolutionstorm/krineon.git
cd krineon
scripts/krineon setup-clients --client all --apply
scripts/krineon --compact client-info
```

| Client | Global skill link | Launch & invoke | Runtime adapter & extras |
| --- | --- | --- | --- |
| **Antigravity** (`agy` / 2.0 / IDE) | `~/.gemini/config/skills/krineon` | `agy` → `krineon` skill | [references/antigravity.md](references/antigravity.md) · `.agents/skills/krineon/SKILL.md`, opt-in `.agents/hooks.json`, root `AGENTS.md` |
| **Codex** | `${CODEX_HOME:-~/.codex}/skills/krineon` | `codex` → `$krineon` | [references/codex.md](references/codex.md) · root `AGENTS.md` |
| **OpenCode** | `~/.config/opencode/skills/krineon` | `opencode` → `@krineon` | [references/opencode.md](references/opencode.md) · `.opencode/agents/`, `/krineon-*` commands (restart OpenCode after linking) |
| **OMP** | `~/.omp/agent/skills/krineon` | `omp` → `/skill:krineon` | [references/omp.md](references/omp.md) · `omp read skill://krineon`; use `--wait-async` + `--max-time` headless |

`scripts/krineon` automatically activates `.venv` and prepends
`~/.local/share/krineon/tools/bin` to `PATH` inside every fresh client subshell.
In all four clients, the top-level session remains the coordinator—retaining
authorization, literal credentials, browser state, MCP dispatch, `TargetSpec`
registration, cleanup, and final Proof Kernel verification—while isolated
workers return pure-data 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`)
stored in `store/krineon.db`.

### Load the skill in Codex

If you prefer manual linking in Codex, create `${CODEX_HOME:-$HOME/.codex}/skills/krineon`
pointing at your Krineon checkout, restart Codex, open the authorized target
checkout, and invoke `$krineon` using the Codex prompt below (see the
[Codex runtime adapter](references/codex.md)).

### Start with only the program rules

If you do not have a checkout yet, attach or paste `PROGRAM_RULES.md` in any
client (swapping `$krineon` for `@krineon`, `/skill:krineon`, or `Use the krineon skill`):

```text
$krineon Use the attached program rules as campaign intake. Resolve the
unambiguous in-scope public source repository and pin an exact revision. Begin
with source analysis. Ask before any action that requires credentials, cost,
live-system access, or a broader authorization boundary.
```

Krineon records an unresolved source or scope choice instead of guessing.

## Copy-paste full zero-day research prompts

Use these ready-to-paste prompts when you want **Antigravity**, **Codex**,
**OpenCode**, or **OMP** to run the full Krineon v3.2 Researcher-Referee
lifecycle—Step 0 tool check, single-CAS + 4-table DAG `init` (with optional
`--scope-dir`), immutable `TargetSpec` registration, 3 Mandatory Epochs (`map`
+ `notebook` + read-before-query `cpg`/`z3-solve`/`rea`/`sweep` + Mapped-Both-Ends
`queue` + polyglot `probe`/`run-experiment` `reached: true` + bounded 5-minute
AI-authored `hunt` + originator-disjoint `challenge` with Epoch 3 `challenge infer`),
client-native stateless subagent isolation, hermetic `ProofKernel` differential
`verify` (`ContainerDriver`, `MicroVMDriver`, `WebBrokerDriver`, `ElectronDriver`),
`chain verify`, one-command `repair` bundle, and stateless SARIF 2.1.0 / Markdown
`export`—in one authorized campaign.

### Antigravity (`agy` CLI / Antigravity 2.0 / IDE)

```text
Use the krineon skill and follow SKILL.md + references/antigravity.md +
references/profile-native.md to run a full first-principles zero-day research
campaign on this pinned checkout (read PROGRAM_RULES.md if present). Stay
strictly first-principles (no git history, blame, advisories, or patch-diff
mining) and test only inside this owned local environment.

Follow the Researcher-Referee Contract (zero canned scanners or auto-harnesses;
you read every production line, model invariants, author every micro-driver, and
verify every bug through the Proof Kernel) inside Standard Sandbox Mode
(BypassSandbox: false for builds, probes, and tests):
1. Check runtime, tools & scope: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools --tier core --tier python --tier static`
   (ask before installing anything). Initialize the campaign via
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` (pass
   `--scope-dir <SUBDIR>` on huge monorepos like V8/MongoDB/Next.js/Linux),
   hydrate locked deps if needed (`hydrate-deps --source .`), isolate read-only
   via `isolate-checkout --source . --revision "$COMMIT"`, and pin the unmodified
   target via `register-target --spec-json target-spec.json --use-hydrated-env
   --verify-baseline`.
2. Epoch 1 — Architecture & Invariant Mapping (`finish` locked): search only via
   `scripts/krineon --compact search --source "$RO_SRC"`. Inspect unread code
   with `scripts/krineon --compact --campaign "$CAMPAIGN" map status --source
   "$RO_SRC" --entrypoints`, read every file in bounded <=300-line chunks via
   `map record --file-path ... --start-line ... --end-line ... --actor worker-a
   --invariants "..." --state-flow "..." --creepy "..."`, compound invariants in
   `notebook add`, optionally run `cpg index --source "$RO_SRC"` and exact-symbol
   `cpg query --from-map "$MAP_ID" --kind callers --target <EXACT_SYMBOL>`
   (3-query throttle; inert OBS-TOOL-* notes grant 0 map/safety credit), push
   cross-file theses ONLY after mapping BOTH endpoints via `queue push --site
   "a:10" --second-site "b:42" ...`, record normative rules via `spec`, and
   advance via `epoch --source "$RO_SRC" --advance`.
3. Epoch 2 — Cross-Layer Synthesis & Bespoke Experimentation (`finish` locked):
   remain root coordinator and dispatch stateless workers via `invoke_subagent`
   (`TypeName="self"`, `Workspace="share"`) or `run_workflow` claiming tasks via
   `queue claim --worker worker-b --source "$RO_SRC"`. Author bespoke drivers
   (C/C++ `#include "krineon_fuzz.h"`, JS/TS `NODE_V8_COVERAGE` + source maps,
   prebuilt `--exec-bin` `llvm-cov`, Rust/Go cov, Kernel `kcov`, TCP/compose)
   and iterate `probe` + `run-experiment --tension "$TENSION_ID"` until
   `reached: true`. Use `z3-solve --from-map "$MAP_ID"` / `rea ingest` / custom
   `.ql`/`.pysa` `sweep` only on concrete friction. Promote bespoke drivers via
   `probe --promote "$SPEC_ID"` and run bounded 5-min bursts:
   `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID"
   --tension "$TENSION_ID" --oracle asan-fault --budget-minutes 5 --max-rounds 5`.
   Close tensions via `queue submit` (`VRD-*` or `reached: true` `EXP-*` +
   `--guard`), then advance via `epoch --source "$RO_SRC" --advance`.
4. Epoch 3 — Adversarial Challenge, ProofKernel Verification & Finish: spawn
   fresh originator-disjoint Challengers (`invoke_subagent`) with
   `challenge packet --subsystem <SUB> --source "$RO_SRC"` (blind-read raw files
   first; optional Epoch 3 `challenge infer`; issue `REJECT_SHALLOW` if Worker A
   merely echoed static edges without reading both ends & reaching lines via
   `probe`, or `ATTEST_DEEP` with the Challenger's own counter-experiment).
   Never promote static leads or unverified crashes, and reject untrusted-clone
   or dev-server-only findings. Prove every bug via `verify --spec-id "$SPEC_ID"
   --oracle "$ORACLE" --witness "$WITNESS"` (memory/native/web oracles plus
   `electron-ipc-rce`, `electron-preload-escape`, `v8-sandbox-violation`,
   `container-escape`, `kernel-lpe`, `kasan-splat`, `kcsan-race`), `chain verify`,
   and `repair` for patch counterfactuals + SARIF 2.1.0 / Markdown `export`.
5. Close only after `coverage seed --source "$RO_SRC"`, deciding every cell with
   executable evidence + `--guard` (no prose-only `clean`, no `--surface all`
   bulk waivers), and `finish --source "$RO_SRC" --depth deep` exiting 0.
```

### Codex (`$krineon`)

```text
$krineon Follow SKILL.md, references/codex.md, and references/profile-native.md
to run a full first-principles zero-day research campaign on this pinned
checkout (read PROGRAM_RULES.md if present). Stay strictly first-principles (no
git history, blame, advisories, or patch-diff mining) and test only in an owned
local environment (never live systems).

Execute the complete Researcher-Referee lifecycle (zero canned scanners or
auto-harnesses; 100% AI reading, modeling, and bespoke experimentation):
1. Check runtime, tools & scope: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools --tier core --tier python --tier static`
   (ask before installing anything). Run
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` (add `--scope-dir` on
   huge monorepos), isolate read-only via `isolate-checkout --source .
   --revision "$COMMIT"`, and pin the unmodified target via `register-target
   --spec-json target-spec.json --use-hydrated-env --verify-baseline`.
2. Epoch 1 — Architecture & Invariant Mapping (`finish` locked): search strictly
   via `scripts/krineon --compact search --source "$RO_SRC"`, run
   `scripts/krineon --compact --campaign "$CAMPAIGN" map status --source
   "$RO_SRC" --entrypoints`, read every file in <=300-line chunks (`map record`
   with substantive `--invariants` & `--state-flow`), build the shared mental
   model (`notebook add`), optionally use read-before-query `cpg index` /
   `cpg query --from-map "$MAP_ID"` (exact symbols, 3-query throttle, 0 leads/
   credit), push Mapped-Both-Ends cross-file theses (`queue push`), record RFC/
   contract rules (`spec`), and run `epoch --source "$RO_SRC" --advance`.
3. Epoch 2 — Cross-Layer Synthesis & Bespoke Experimentation (`finish` locked):
   remain root coordinator, inspect capacity with `list_agents`, and spawn
   stateless workers via `spawn_agent(fork_turns="none")` claiming `queue claim`.
   Write bespoke drivers (C/C++ `krineon_fuzz.h`, JS/TS `NODE_V8_COVERAGE` +
   source maps, prebuilt `--exec-bin` `llvm-cov`, Go/Rust cov, Kernel `kcov`,
   TCP/compose) and iterate `probe` / `run-experiment --tension "$TENSION_ID"`
   until `reached: true` (use `z3-solve --from-map`, `rea ingest`, or custom
   `.ql`/`.pysa` `sweep` only on friction). Promote bespoke drivers via
   `probe --promote "$SPEC_ID"` and run bounded 5-min bursts:
   `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID"
   --tension "$TENSION_ID" --oracle asan-fault --budget-minutes 5 --max-rounds 5`.
   Close tensions via `queue submit`, then advance via `epoch --advance`.
4. Epoch 3 — Adversarial Challenge, ProofKernel Verification & Finish: dispatch
   fresh `spawn_agent(fork_turns="none")` Challengers with `challenge packet
   --subsystem <SUB> --source "$RO_SRC"` (blind-read raw files first; optional
   Epoch 3 `challenge infer`; `REJECT_SHALLOW` on tool-parroted or shallow work;
   `ATTEST_DEEP` with Challenger's own counter-experiment). Reject untrusted-
   clone and dev-server-only findings. Verify every candidate via `verify`
   (`KRINEON_SANDBOX=require` when available; supports native/web/kernel plus
   `electron-ipc-rce`, `electron-preload-escape`, `v8-sandbox-violation`,
   `container-escape`, `kernel-lpe`), `chain verify`, `repair`, and `export
   --format sarif`.
5. Close only after `coverage seed --source "$RO_SRC"`, deciding every cell with
   executable evidence + `--guard`, and `finish --source "$RO_SRC" --depth deep`
   exiting 0.
```

### OpenCode (`@krineon`)

```text
@krineon Follow SKILL.md, references/opencode.md, and
references/profile-native.md to run a full first-principles zero-day research
campaign on this pinned checkout (read PROGRAM_RULES.md if present). Stay
strictly first-principles (no git history, blame, advisories, or patch-diff
mining) and test only in an owned local environment (never live systems).

Execute the complete Researcher-Referee lifecycle (zero canned scanners or
auto-harnesses; 100% AI reading, modeling, and bespoke experimentation):
1. Check runtime, tools & scope: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools --tier core --tier python --tier static`
   (ask before installing anything). Initialize via
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` (pass `--scope-dir` on
   monorepos), isolate read-only via `isolate-checkout --source . --revision
   "$COMMIT"`, dry-run `hydrate-deps --source .` if offline deps are missing,
   and pin via `register-target --spec-json target-spec.json --use-hydrated-env
   --verify-baseline`.
2. Epoch 1 — Architecture & Invariant Mapping (`finish` locked): search strictly
   via `scripts/krineon --compact search --source "$RO_SRC"`, run
   `scripts/krineon --compact --campaign "$CAMPAIGN" map status --source
   "$RO_SRC" --entrypoints`, read every file in <=300-line chunks (`map record`
   with substantive `--invariants` & `--state-flow`), compound invariants in
   `notebook add`, optionally run `cpg index` / `cpg query --from-map "$MAP_ID"`
   (exact symbols, 3-query throttle, inert `OBS-TOOL-*`), push Mapped-Both-Ends
   theses via `queue push`, record `spec` rules, and advance via `epoch
   --source "$RO_SRC" --advance`.
3. Epoch 2 — Cross-Layer Synthesis & Bespoke Experimentation (`finish` locked):
   remain primary coordinator and dispatch bounded parallel `task` workers
   (`krineon-researcher` / `explore`) claiming `queue claim`. Author bespoke
   drivers across C/C++, JS/TS (`NODE_V8_COVERAGE` + source maps), prebuilt
   `--exec-bin`, Go/Rust cov, Kernel `kcov`, or TCP/compose, iterating `probe`
   and `run-experiment --tension "$TENSION_ID"` until `reached: true` (using
   `z3-solve --from-map`, `rea ingest`, or custom `sweep` only on friction).
   Promote bespoke drivers via `probe --promote "$SPEC_ID"` and run bounded
   5-min bursts: `scripts/krineon --compact --campaign "$CAMPAIGN" hunt
   --spec-id "$SPEC_ID" --tension "$TENSION_ID" --oracle asan-fault
   --budget-minutes 5 --max-rounds 5`. Close tensions via `queue submit` and
   advance via `epoch --advance`.
4. Epoch 3 — Adversarial Challenge, ProofKernel Verification & Finish: dispatch
   fresh originator-disjoint Challengers with `challenge packet --subsystem
   <SUB> --source "$RO_SRC"` (blind-read first; optional Epoch 3 `challenge
   infer`; `REJECT_SHALLOW` on tool-parroting; `ATTEST_DEEP` with own
   counter-experiment). Reject untrusted-clone and dev-server-only findings.
   Verify candidates via `verify` (native/web/kernel plus `electron-ipc-rce`,
   `electron-preload-escape`, `v8-sandbox-violation`, `container-escape`,
   `kernel-lpe`), `chain verify`, `repair`, `prune --apply`, and `export`.
5. Close only after `coverage seed --source "$RO_SRC"`, deciding every cell with
   executable evidence + `--guard`, and `finish --source "$RO_SRC" --depth deep`
   exiting 0.
```

### OMP (`/skill:krineon`)

```text
/skill:krineon Read skill://krineon/SKILL.md, skill://krineon/references/omp.md,
and skill://krineon/references/profile-native.md to run a full first-principles
zero-day research campaign on this pinned checkout (read PROGRAM_RULES.md if
present). Stay strictly first-principles (no git history, blame, advisories, or
patch-diff mining) and test only in an owned local environment (never live
systems).

Execute the complete Researcher-Referee lifecycle (zero canned scanners or
auto-harnesses; 100% AI reading, modeling, and bespoke experimentation):
1. Check runtime, tools & scope: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools --tier core --tier python --tier static`
   (ask before installing anything). Initialize via
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` (pass `--scope-dir` on
   monorepos), isolate read-only via `isolate-checkout --source . --revision
   "$COMMIT"`, dry-run `hydrate-deps --source .` if needed, and pin via
   `register-target --spec-json target-spec.json --use-hydrated-env
   --verify-baseline`.
2. Epoch 1 — Architecture & Invariant Mapping (`finish` locked): search strictly
   via `scripts/krineon --compact search --source "$RO_SRC"`, run
   `scripts/krineon --compact --campaign "$CAMPAIGN" map status --source
   "$RO_SRC" --entrypoints`, read every file in <=300-line chunks (`map record`
   with substantive `--invariants` & `--state-flow`), compound invariants in
   `notebook add`, optionally run `cpg index` / `cpg query --from-map "$MAP_ID"`
   (exact symbols, 3-query throttle, inert `OBS-TOOL-*`), push Mapped-Both-Ends
   theses via `queue push`, record `spec` rules, and advance via `epoch
   --source "$RO_SRC" --advance`.
3. Epoch 2 — Cross-Layer Synthesis & Bespoke Experimentation (`finish` locked):
   remain top-level coordinator and dispatch parallel stateless `task` batches
   with shared `context` claiming `queue claim`. Author bespoke drivers across
   C/C++, JS/TS (`NODE_V8_COVERAGE` + source maps), prebuilt `--exec-bin`,
   Go/Rust cov, Kernel `kcov`, or TCP/compose, iterating `probe` and
   `run-experiment --tension "$TENSION_ID"` until `reached: true` (using
   `z3-solve --from-map`, `rea ingest`, or custom `sweep` only on friction).
   Promote bespoke drivers via `probe --promote "$SPEC_ID"` and run bounded
   5-min bursts: `scripts/krineon --compact --campaign "$CAMPAIGN" hunt
   --spec-id "$SPEC_ID" --tension "$TENSION_ID" --oracle asan-fault
   --budget-minutes 5 --max-rounds 5`. Close tensions via `queue submit` and
   advance via `epoch --advance`.
4. Epoch 3 — Adversarial Challenge, ProofKernel Verification & Finish: dispatch
   fresh originator-disjoint Challengers with `challenge packet --subsystem
   <SUB> --source "$RO_SRC"` (blind-read first; optional Epoch 3 `challenge
   infer`; `REJECT_SHALLOW` on tool-parroting; `ATTEST_DEEP` with own
   counter-experiment). Reject untrusted-clone and dev-server-only findings.
   Verify candidates via `verify` (native/web/kernel plus `electron-ipc-rce`,
   `electron-preload-escape`, `v8-sandbox-violation`, `container-escape`,
   `kernel-lpe`), `chain verify`, `repair`, `prune --apply`, and `export`.
5. Close only after `coverage seed --source "$RO_SRC"`, deciding every cell with
   executable evidence + `--guard`, and `finish --source "$RO_SRC" --depth deep`
   exiting 0.
```

> **Tip (other target profiles):** Swap `references/profile-native.md` for the
> matching on-demand profile card:
> - **Browser / V8 / JS runtime:** `references/profile-v8.md` (stock flags only
>   for `stock-ingress`; `v8-sandbox-violation` requiring fatal signal under
>   `--sandbox-testing`; `--scope-dir` + `--exec-bin out/cov/d8` probes).
> - **Linux kernel MicroVM:** `references/profile-kernel.md` (offline QEMU/KVM
>   `MicroVMDriver` with `-net none`, pinned `bzImage`/rootfs SHA-256 digests,
>   disposable qcow2 overlays, `kasan-splat` / `kcsan-race` / virtio-canary
>   `kernel-lpe`, auto-wrapped `kcov` probes, and kernel patch counterfactuals).
> - **Desktop / Electron apps:** `references/profile-electron.md` (disposable
>   headless `ElectronDriver` with CDP `Page.navigate`/`Runtime.evaluate`,
>   `electron-ipc-rce`, mode-0600 file-only `electron-preload-escape`, and
>   `rea ingest --operation javascript-application`).
> - **Container escapes (`runc` / `containerd`):** `references/profile-container.md`
>   (disposable KVM host VM with verifier-private `host-canary.raw` virtio disk,
>   `container-escape` oracle, `--scope-dir`, and `go test -race -coverprofile`).
> - **Authorized web applications:** `references/profile-web.md` (owner-approved
>   `web-contract` `TargetSpec`, out-of-band `PrincipalVault` credential custody
>   inside `WebBrokerDriver`, isolated per-principal sessions, automatic secret
>   redaction, `web-cross-tenant-read` / `web-authz-mutation` / `web-ssrf-oob`
>   oracles, and minimal post-`Confirmed` `PolicySignOff`).
> - **Privileged control planes & compositional chains:**
>   `references/profile-control-plane.md` (manual source mapping of routes,
>   systemd/proxy/D-Bus configs, argv option injection, IPC authority switches,
>   persistent writers, lifecycle triggers, numeric UID canary oracle, and
>   fact-vs-assumption separation).
> - **Bug chains:** `references/chains.md` (`krineon chain` plans multi-step
>   chains from what each bug needs and gives, then proves every link necessary
>   by removing them one at a time).
> - **Protocol, cryptography & deep logic audits:**
>   `references/profile-protocol-audit.md` (four cognitive postures, hostile-
>   committer backdoor framing, aviation-style per-leaf readback, three-
>   orientation "try to make it worse" review, `krineon blindspots` coverage &
>   lockfile drift audit, and positive-control calibrated variant sweeps).

## Test a web application

Use Krineon only on applications and accounts that you own or are explicitly
authorized to test. There are two ways to register one. For a full test use both: a local copy
of the application can also be registered as a `web-contract` on `http://127.0.0.1`.

| | Lab server | Running application |
| --- | --- | --- |
| Target | Krineon builds and starts it, new for every run | Runs somewhere already |
| Register as | `git-build` or `oci-image` with `http-server` ingress | `web-contract` with allowed origins, methods, paths and a request cap |
| Can prove | command execution, denial of service, request smuggling, beaten limits, cache poisoning, SQL injection, XSS | reads and changes across users, cache poisoning, SQL injection, XSS, and SSRF if it runs on the same machine |
| Accounts | made by the test itself | your own test accounts |

### Before you begin

- Read the program rules. Write down the exact origins, prohibited actions and request limits.
- Have two test accounts for tests between users, with records you can lose.
- Put their tokens or cookies in `principals.json` in the Verifier's state directory, with
  mode `600` ([format](references/profile-web.md)). Never put them in a prompt, witness or note.
  Witnesses only name the user, and stored replies are redacted.
- Krineon does not log in for you. It sends the headers and cookies you supply.

### Run it

Start your client in the target's directory and name the task, for example
`$krineon Test this authorized web application under the supplied rules.` The agent then:

1. registers the target, pins scope (`--scope-dir` if needed), and seeds entry points with `coverage seed`;
2. maps source in bounded `<= 300`-line chunks (`map record`), compounds auth/state invariants (`notebook add`), and pushes Mapped-Both-Ends cross-layer theses (`queue push`);
3. tests line reach with `probe` / `run-experiment` (`NODE_V8_COVERAGE` + v3 source-map remapping for Next.js/React/Node, `--compose-file` for multi-tier labs, or `--flow` for multi-step HTTP permutations) until `reached: true`;
4. runs `verify` with the matching ProofKernel oracle (and `chain verify` for multi-step chains), and subjects every subsystem to an originator-disjoint Challenger (`challenge packet`/`submit`);
5. decides every entry point and bug class with executable evidence + `--guard`, until `finish --depth deep` exits 0.

### Know the limits

- Krineon enforces origins, methods, path prefixes and the number of requests **per run**. It keeps
  no total budget, does not clean up on a running application and cannot tell whose data it touches. The agent and you must.
- `verify` sends the witness several times, so it must be safe to repeat.
- It does not click through a browser. Chromium is used only to check for XSS.
- Nothing tests WebSocket messages automatically. `scripts/web_websocket_broker.py` is a small
  client library for your own scripts.

A status code, scanner match or odd reply is not a finding. See
[web applications](references/profile-web.md) and [HTTP requests and framing](references/http-protocol-harness.md).

## Update Krineon

Update the original Krineon clone used by the symbolic link:

```bash
git -C /path/to/krineon status --short
git -C /path/to/krineon pull --ff-only
```

Run the pull only when the status output is empty. If it shows local changes,
preserve or commit them before updating. The Codex, OpenCode, OMP, and Antigravity symbolic
links use the updated files automatically, so you do not need to reinstall the
skill. Restart the active client after the update so it reloads the skill.

Do not change Krineon versions during an active campaign. Record the current
revision with `git -C /path/to/krineon rev-parse HEAD`, finish or checkpoint the
campaign, and then update.

### Pin a release

If another system uses Krineon, pin it to one commit instead of following `main`. From version 1.1 on,
every update has a branch `release/VERSION` and a tag `vVERSION`:

```bash
git clone --branch v3.2.0 https://github.com/evolutionstorm/krineon.git
git -C krineon rev-parse HEAD                    # note this commit and review it
git -C krineon checkout --detach COMMIT          # later, on every machine
```

Store the full commit hash in the system that uses Krineon and check it out by that hash. Branches and tags can be moved
by anyone who controls the repository, a commit hash cannot. Releases are not signed.

## What Krineon does

Krineon separates **AI-led research discipline** from **Proof Kernel truth**. The AI
performs 100% of code reading, threat modeling, and bespoke driver authoring; Krineon
provides bookkeeping, execution-reach odometers, read-before-query microscopes,
originator-disjoint peer review, and hermetic Proof Kernel verification.

### Researcher-Referee Workflow & Microscopes

| Command | What it does |
| --- | --- |
| `init`, `isolate-checkout`, `search` | Creates the single CAS + 4-table DAG store (with optional `--scope-dir` / `--scope-subsystem` and `--target-role framework\|library`), isolates the pinned checkout read-only, and searches cleanly without `.git/` or docs |
| `map`, `notebook`, `queue`, `hypothesize`, `spec`, `assume`, `model` | Pure bookkeeping odometer (`<= 300`-line reads, `<= 2,500`-LoC subsystems, optional `--entrypoints` compass), compounded AI invariant blackboard, Mapped-Both-Ends cross-file tension queue (`confirmed-primitive` -> auto-spawned `TENSION-ESC-*` + 3-Question Weaponization Rubric), normative `SPEC-*` must-reject rules, and global `ASSUME-*` contract breakers |
| `cpg`, `z3-solve`, `rea`, `sweep` | Read-before-query microscopes gated by `--from-map MAP-*`, exact symbols, and a 3-query throttle: untruncated Joern/AISEC/Go-callgraph + SVF/PhASAR (`cpg`), source-bound Z3 seed solving (`z3-solve`), CAS-pinned untrusted REA artifact differentials (`rea`), and AI-authored custom `.ql`/`.pysa` sweeps (`sweep`). All emit inert `OBS-TOOL-*` notes (0 leads, 0 map/safety credit) |
| `probe`, `run-experiment`, `build-context` | Polyglot execution-reach odometer (`reached: true/false` + `blockedAt`) across C/C++ (`llvm-cov` + `#include "krineon_fuzz.h"` OOM/I/O/sched/socketpair SDK), JS/TS/Next.js (`NODE_V8_COVERAGE` + v3 source-map remapping), prebuilt binaries (`--exec-bin` `llvm-cov`), Cargo Rust (`-C instrument-coverage`), Go (`go test -race -coverprofile`), Linux Kernel (auto-wrapped `kcov` + `addr2line`), Python, TCP (`--tcp-addr`/`--server-cmd`), and multi-service `docker-compose` (`--compose-file`) |
| `hunt` | Bounded (`<= 5`-minute burst, tied to `--tension` or `--hypothesis`) libFuzzer / AFL++ fuzzing strictly on AI-authored targets promoted via `probe --promote` (auto-smoke targets refused; supports `LLVMFuzzerCustomMutator` and persistent fault auto-disarm) |
| `epoch`, `challenge`, `review`, `coverage`, `finish` | Enforces 3 Mandatory Epochs, originator-disjoint Challenger blind-reads (`challenge packet`, Epoch 3 `challenge infer`, `REJECT_SHALLOW` on tool-parroting, `ATTEST_DEEP` with Challenger's own counter-experiment), and fail-closed `finish` (no prose-only `clean`, no `--surface all` bulk waivers) |
| `ingest-artifact`, `inventory-interfaces` | Unpacks `.asar` (pure-Python bounded extractor), `.apk`/`.dex`/`.jar` (offline `bwrap --unshare-net` `jadx`), `.dll` (`ilspycmd`), `.war`/`.zip`/`.tar` packages safely under traversal/ratio limits and inventories nested interfaces |

### Proof Kernel: verdicts

`verify` takes a registered target, an oracle and a witness, which is only data. It then:

1. builds the pinned source, or uses the pinned image or approved origin;
2. runs a harmless input, which must not trigger the oracle;
3. runs the witness several times with fresh random values. All runs must trigger it, or an
   agreed number for an intermittent bug;
4. with a patch: applies it, rebuilds, and requires the pinned tests to pass and the bug to be gone;
5. records the result with a tier that says how realistic the setup was: `stock-ingress`,
   `library-api`, `harness-only` or `non-default-config`.

There are **26 out-of-band oracles** covering native memory errors (`asan-fault`, `ubsan-fault`,
`controlled-pc`), native boundary/integrity/exec (`native-path-escape`, `native-integrity-bypass`,
`native-command-exec`), kernel & container escapes (`kasan-splat`, `kcsan-race`, `kernel-lpe`,
`container-escape`), V8 sandbox escapes (`v8-sandbox-violation`), desktop Electron escapes
(`electron-ipc-rce`, `electron-preload-escape`), and 15 web/state/interference/cost/XSS/dual-browser (`web-confused-deputy`, `web-token-leak`) oracles.
A bug that none of them can observe stays a lead.

`chain verify` runs several bugs together (including `tcp-server` targets, persistent `interactive` stdio sessions, and cross-step `parallelGroup` races) and removes each one in turn, to show that every link
is needed ([guide](references/chains.md)).

### Around it

- One database (`<= 6` logical tables) and one CAS blob store per campaign hold maps, notebook entries, tensions, inert microscope observations, probes, verdicts, challenges, and reports.
- The coverage ledger lists each entry point against each bug class. `finish` refuses until Epoch 3 is active, `unmappedCode == 0`, `openTensions == 0`, `unchallengedSubsystems == 0`, and every cell is decided with executable evidence + `--guard` ([guide](references/bug-classes.md)).
- `review` and `challenge` enforce originator-disjoint peer critique. A refuted or withdrawn finding leaves exports, and transitively stales everything that depends on it.
- `export` writes SARIF 2.1.0 or Markdown. `repair` verifies a confined patch counterfactual against pinned upstream tests and sweeps sibling patterns.
- `benchmark` runs ten cases with known answers, including deeply nested inter-procedural, parent-child UAF, and nested-encoding cases ([guide](references/rediscovery-benchmark.md)).

## Research coverage

| Target | Support |
| --- | --- |
| C and C++ libraries & daemons (`nghttp2`, `OpenSSL`, `upb`, `workerd`, `MongoDB`) | Full: `--scope-dir`, `build-context`, `#include "krineon_fuzz.h"` (OOM/I/O/sched/socketpair), `--exec-bin` `llvm-cov` probes, `CustomMutator` `hunt`, sanitizer & boundary ProofKernel oracles, `repair` |
| Web frameworks & APIs (`Next.js`, `React`, `Node.js`) | Full: `NODE_V8_COVERAGE` + v3 source-map remapping (`probe`/`run-experiment`), `--compose-file` multi-tier labs, `http-server` & `web-contract` ProofKernel with 13 web/race/XSS/smuggling oracles |
| Desktop applications (`Electron`) | Strong: safe `.asar` `ingest-artifact`, untrusted `rea ingest --operation javascript-application`, `NODE_V8_COVERAGE` probes, disposable headless `ElectronDriver` (CDP + mode-0600 file-only secret) with `electron-ipc-rce` & `electron-preload-escape` |
| V8 / JS engine sandbox bypasses | Strong: `--scope-dir src/maglev`, `<2s` `--exec-bin out/cov/d8` `llvm-cov` probes, strict `non-default-config` flag tiering, fatal-signal `v8-sandbox-violation` oracle separating cage escapes from in-sandbox crashes |
| Linux kernel & container escapes (`runc`, `containerd`, namespaces) | Strong: `--scope-dir io_uring` / `libcontainer`, auto-wrapped `kcov` + `addr2line` & `go test -race -coverprofile` probes, offline QEMU/KVM `MicroVMDriver` with `kasan-splat`, `kcsan-race`, and virtio-disk-only `kernel-lpe` & `container-escape` oracles |
| Rust & Go libraries / services | Strong: `rustc -C instrument-coverage` / `cargo test` `llvm-cov` probes, `go test -race -coverprofile`, Go SSA `callgraph` CPG indexing, Miri/Loom verification, and native/HTTP/TCP ProofKernel oracles |
| Binary TCP protocols & multi-service stacks | Strong: `--tcp-addr` / `--server-cmd` (`sendHex`/`sendBase64` turns) and `--compose-file` auto-mounted coverage probes plus `tcp-server`, `interactive`, and `chain verify` ProofKernel execution |

The files in `profiles/` and many templates in `assets/` are checklists for agents. No command reads them.

## Finding requirements

Krineon enforces these:

- The harmless input is clean and the witness triggers the oracle in fresh runs.
- `verify` calls a finding `reportable` only with a sign-off that names a reviewer and severity and confirms
  the scope (`--policy-reviewer`, `--policy-severity`, `--confirm-scope`), and only for the tier `stock-ingress`
  unless you allow another.
- A finding that needs the user to clone or download untrusted code, or that affects only a development server, is
  rejected, once the target, the notes or a flag says so.
- Exports contain confirmed verdicts only, unless you pass `--include-all`, and never refuted, withdrawn or stale ones.

These are up to you. Nothing checks them:

- The impact is real for this program, and every precondition is in the report.
- A second person reproduced it. Record that with `review`, because it is optional and `export` does not wait for it.
- The tested version is current, and the setup matches a supported deployment.
- Isolation: without a container or VM, the target runs unprotected on your machine. Set `KRINEON_SANDBOX=require` to
  refuse that. Verdicts are signed only by a Verifier service under a separate user, and are otherwise marked
  `local-unisolated`.

Read [pre-filing](references/pre-filing.md) before you submit anything.

## Safety

Use Krineon only on source code, accounts, systems, and environments that you
own or are explicitly authorized to test. Runtime permission does not grant
campaign authorization.

Do not use Krineon to access third-party data, degrade a shared service, move
funds that you do not own, test production users, or publish embargoed findings.
Prefer disposable local virtual machines or containers for unsafe targets.

## Documentation

- [Skill instructions](SKILL.md)
- [Codex runtime adapter](references/codex.md)
- [OpenCode skill adapter](.opencode/skills/krineon/SKILL.md)
- [OpenCode runtime adapter](references/opencode.md)
- [OMP runtime adapter](references/omp.md)
- [Antigravity skill adapter](.agents/skills/krineon/SKILL.md)
- [Antigravity runtime adapter](references/antigravity.md)
- [Research methodology](references/methodology.md)
- [Install helper tools](references/install-tools.md)
- [Language-specific static analysis](references/language-analysis.md)
- [Compiler-backed extraction and boundary solving](references/compiler-backed-analysis.md)
- [Fraunhofer AISEC CPG integration](references/aisec-cpg.md)
- [Critical/RCE promotion contract](references/critical-rce.md)
- [Bug classes and the coverage ledger](references/bug-classes.md)
- [Variant analysis: 15 root-cause patterns](references/variant-patterns.md)
- [Hunting, library harnesses and semantic discovery](references/profile-discovery.md)
- [Avoiding false positives](references/false-positive-control.md)
- [Experiments for logic bugs](references/semantic-experiments.md)
- [Reading a security path in source](references/semantic-ir.md)
- [REA shipped-artifact reverse-engineering evidence](references/rea.md)
- [Burp Suite MCP integration](references/burp-mcp.md)
- [Runtime fingerprint disagreements](references/fingerprint-disagreement.md)
- [Capability-conditioned lane activation](references/capability-lane-activation.md)
- [Runtime feedback loop](references/runtime-feedback.md)
- [Bug chains](references/chains.md)
- [Explicit and implicit state-machine analysis](references/state-machine-analysis.md)
- [Held-out multi-stage evaluation](references/multistage-evaluation.md)
- [Chrome and V8 campaigns](references/chrome-v8.md)
- [Profile: Native C/C++](references/profile-native.md)
- [Profile: V8 / JS Runtime](references/profile-v8.md)
- [Profile: Linux Kernel MicroVM](references/profile-kernel.md)
- [Profile: Desktop / Electron](references/profile-electron.md)
- [Profile: Container Escapes](references/profile-container.md)
- [Profile: Authorized Web Applications](references/profile-web.md)
- [workerd native lifetime research](references/workerd-native.md)
- [Safety rules](references/safety.md)
