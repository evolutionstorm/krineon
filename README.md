# Krineon

Krineon coordinates authorized source and web application research. Source,
native, browser, and sandbox campaigns search for complete Critical
vulnerabilities, remote code execution (RCE), sandbox escapes, and zero-days.
Web-application campaigns additionally accept independently reproduced,
program-eligible High-severity security invariant violations.

## Division of labor

Krineon is a research coordinator, falsification system, and evidence gate; it
is not a standalone semantic vulnerability oracle. Its built-in extractors and
adapters produce bounded, provenance-linked signals and coverage gaps. A
frontier reasoning model still supplies most target-specific semantic analysis,
cross-component chain construction, and custom harness work, including Joern
queries, debugger or bpftrace probes, and C, JavaScript, or Python reproducers.
An empty extractor result never means that a target is safe.

This division of labor has already supported campaigns that produced concrete
results such as the MongoDB 9.0.2 WiredTiger backup-metadata RCE, Node.js 26.2.0
static-`onread` buffer aliasing through UAF/RCE, an upb stale `StringView` after
failed `oneof` decode, gVisor hostinet `SO_REUSEPORT` UID collapse, and React
Flight/Next.js serialization and cache chains. Krineon's contribution is the
methodology that keeps that model-led work falsifiable: pinned artifacts,
explicit invariants, enforcing controls, independent replay, retained raw
evidence, and promotion gates. Improving the built-in semantic tooling reduces
manual model work; it is not a prerequisite for the methodology to produce
high-quality results.

For shipped binaries, generated bundles and Electron packages, you can run REA
separately and record what it shows as facts for a lead. Krineon does not run it. See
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

# 2. Install base native/fuzzing/debug/SMT + Python AST modules
scripts/krineon install-tools --tier core --tier python --apply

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
| Joern (`joern`, `joern-parse`, `joern-scan`) | Code property graphs and cross-function reachability | C, C++, Java, JavaScript, and other supported languages |
| Fraunhofer AISEC CPG (`cpg-neo4j`) | Language-independent AST, DFG, EOG, CFG, CDG, and call-graph evidence | Java, C/C++, Go, Python, Rust, LLVM IR, and hypothesis-only TypeScript/JavaScript analysis |
| SVF (`wpa`) | LLVM points-to, alias, memory-object, and value-flow evidence | One pinned C/C++/Rust LLVM module at a time |
| PhASAR (`phasar-cli`) | LLVM IFDS/IDE data-flow, taint, and typestate analyses | One pinned LLVM module with a reviewed analysis configuration |
| Pysa (`pyre analyze`) | Python forward and backward taint analysis | Python applications with reviewed models and search paths |
| Infer Pulse (`infer`) | Native and JVM ownership, lifetime, and memory-safety diagnostics | C, C++, Objective-C, and Java builds captured from reviewed argv recipes |
| Go callgraph (`callgraph`) | SSA-backed static, CHA, RTA, or VTA call graphs | Go modules and services |
| Z3 CLI and Python module | Concrete inputs for source-bound arithmetic and constraint models | Parsers, integer boundaries, state machines, and protocol checks |
| cppcheck | Additional C and C++ diagnostics | Native targets |
| Semgrep or OpenGrep | Fast structural rules and target-specific pattern checks | Source reconnaissance |
| CodeQL CLI | Deeper cross-file data-flow queries | Languages and builds supported by CodeQL |
| REA | Evidence from shipped binaries, generated bundles, Electron packages, and other artifacts | Source-versus-artifact differentials |

When Trailmark, Joern, Fraunhofer AISEC CPG, SVF, PhASAR, Pysa, Infer, the Go
call-graph tool, Z3, or cppcheck is available and applicable, Krineon's static
pipeline runs it and retains its provenance. AISEC CPG exports are normalized
into semantic evidence without creating a finding
or queue lead. Inferred unresolved-call edges and experimental TypeScript
results remain explicitly non-authoritative. Any tool match remains a
hypothesis until a controlled runtime experiment validates it. See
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

### Source facts and helper scripts

Record what you read in the source as facts, and what you did not check as assumptions:

```bash
scripts/krineon --campaign "$C" record-lead --title 'length is narrowed before allocation' \
  --summary 'decode_frame casts a 64-bit length to int' --file-path src/parser.cc --start-line 40 \
  --fact 'cast at line 41' --assumption 'the caller does not limit the length'
scripts/krineon --campaign "$C" variants --source "$SRC" --sink decode_frame   # callers and their checks
scripts/krineon --campaign "$C" compose --source "$SRC"                        # routes, sinks and links between them
scripts/krineon tool                                                           # list the helper scripts
scripts/krineon tool cpg_query_service --help                                  # run one of them
```

`cpg_query_service` indexes a Joern or AISEC export and answers questions about
slices, callers, callees, aliases, guards and integer narrowing. Its `serve` mode
accepts JSON lines without rebuilding the index. Several languages in one
repository are analyzed one by one. SVF and PhASAR output is normalized into
pointer pairs and cross-boundary flows. These are leads, never findings.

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
**OpenCode**, or **OMP** to run the full Krineon verification lifecycle—Step 0
tool check, single-CAS + 4-table DAG `init`, immutable `TargetSpec` registration,
`<5s` Stage-0 `prepass`, stateless compiler-native budgeted `hunt` (libFuzzer
`-fsanitize-coverage=trace-cmp`, AFL++/CmpLog, CAS corpus persistence, plateau
rotation), client-native multi-agent isolation, hermetic `ProofKernel`
differential `verify` (native `ContainerDriver`, Linux `MicroVMDriver`, or
`WebBrokerDriver`), snippet-hashed `suppress`, one-command `repair` bundle
(confined patch counterfactual + pinned tests + sibling sweep), and stateless
SARIF 2.1.0 / Markdown `export`—in one authorized campaign.

### Antigravity (`agy` CLI / Antigravity 2.0 / IDE)

```text
Use the krineon skill and follow SKILL.md + references/antigravity.md +
references/profile-native.md to run a full security verification campaign on
this pinned checkout (read PROGRAM_RULES.md if present). Stay strictly
first-principles (no git history, blame, advisories, or patch-diff mining) and
test only inside this owned local environment.

Execute the complete Krineon lifecycle inside Standard Sandbox Mode
(BypassSandbox: false for builds, probes, and tests):
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Initialize single store, hydrate locked dependencies if needed, & pin
   immutable TargetSpec: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab`. If lockfile deps
   (`Cargo.lock`, `go.sum`, `package-lock.json`) are missing from local cache,
   dry-run `scripts/krineon --compact --campaign "$CAMPAIGN" hydrate-deps
   --source .` and ask permission to run `--apply` as a single isolated step
   (never chained with builds/fuzzing). Then register the unmodified target via
   `scripts/krineon --compact --campaign "$CAMPAIGN" register-target
   --spec-json target-spec.json --use-hydrated-env` (stock ingress, build
   command, pinned upstream test command, benign baseline).
3. Read-only isolation, clean-room search & Stage-0 Pre-Pass (<5s): isolate the
   pinned checkout read-only via
   `scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout --source .
   --revision "$COMMIT"` (zero `.git/`, `0444`/`0555`, `:ro` mount spec), use
   `scripts/krineon --compact search --source "$RO_SRC"` for all code searches
   (auto-excludes `.git/`, `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`,
   `deny.toml`), and run
   `scripts/krineon --compact --campaign "$CAMPAIGN" prepass --source "$RO_SRC"`
   and `scripts/krineon --compact --campaign "$CAMPAIGN" compose --source "$RO_SRC"`
   to index manifests/lockfiles, structural leads, and compositional control-plane
   chains (routes, systemd/proxy authority, list-based subprocess option injection,
   IPC authority switches, persistent writes, and lifecycle reload triggers) into
   `store/krineon.db` while skipping active snippet-hashed suppressions.
4. Stateless compiler-native discovery: run budgeted multi-round fuzzing via
   `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID"
   --oracle asan-fault --budget-minutes 10 --max-rounds 5` (persists corpus and
   candidate WitnessBlobs in `store/blobs/sha256/...`, rotates on coverage
   plateaus, and submits witnesses directly to the Proof Kernel).
5. Multi-agent isolation: stay root coordinator owning authorization, TargetSpec
   registration, credentials, and final verification. Dispatch narrow stateless
   workers via `invoke_subagent` (`TypeName="self"`, `Workspace="share"` for
   isolated code/harness discovery; `TypeName="research"` for read-only
   analysis) or `run_workflow` for multi-module fan-outs. Workers return only
   pure-data 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).
6. Hermetic verification, repair bundle & SARIF export: never promote static
   leads or unverified crashes, and unconditionally reject any finding that
   requires a user to clone/download untrusted code or that impacts only a
   dev server. Verify every candidate via
   `scripts/krineon --compact --campaign "$CAMPAIGN" verify --spec-id "$SPEC_ID"
   --oracle "$ORACLE" --witness "$WITNESS"` (supports memory-safety oracles
   `asan-fault`/`ubsan-fault`/`controlled-pc` AND out-of-band native integrity/
   boundary oracles `native-path-escape`, `native-integrity-bypass`,
   `native-command-exec`; set `KRINEON_SANDBOX=require` when an isolated
   container/KVM sandbox is available). Record reviewed suppressions
   with `suppress` (auto-invalidates if the source snippet changes). For
   confirmed defects with a fix diff, run the one-command repair bundle:
   `scripts/krineon --compact --campaign "$CAMPAIGN" repair --spec-id "$SPEC_ID"
   --oracle "$ORACLE" --witness "$WITNESS" --patch fix.patch --source .`
   (verifies confined patch + pinned regression tests + sibling sweep + SARIF
   2.1.0 & Markdown export), or export reports directly via `export --format
   sarif --source . --output report.sarif` and `export --format markdown`.
7. Close the campaign: run `coverage seed --source "$RO_SRC"`, decide every entry
   point x bug class cell with evidence (guides and oracles in
   references/bug-classes.md), and stop only when `finish --source "$RO_SRC"`
   exits 0.
```

### Codex (`$krineon`)

```text
$krineon Follow SKILL.md, references/codex.md, and references/profile-native.md
to run a full security verification campaign on this pinned checkout (read
PROGRAM_RULES.md if present). Stay strictly first-principles (no git history,
blame, advisories, or patch-diff mining) and test only in an owned local
environment (never live systems).

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Initialize single store & pin immutable TargetSpec: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` and register the
   unmodified target inside Verifier state via `register-target --spec-json
   target-spec.json` (stock ingress, build command, pinned test command, benign
   baseline).
3. Read-only isolation, clean-room search & Stage-0 Pre-Pass (<5s): isolate the
   checkout read-only via `isolate-checkout --source . --revision "$COMMIT"`,
   use `scripts/krineon --compact search --source "$RO_SRC"` for all repo
   searches (auto-excludes `.git/`, `docs/`, `CHANGELOG*`, `RELEASES*`,
   `README*`, `deny.toml`), and run
   `scripts/krineon --compact --campaign "$CAMPAIGN" prepass --source "$RO_SRC"`
   and `scripts/krineon --compact --campaign "$CAMPAIGN" compose --source "$RO_SRC"`
   to write prioritized `lead` nodes and compositional attack-graph chains
   (ingress, service/systemd authority, argv option injection, IPC switches,
   writers/consumers, and reload triggers) into `store/krineon.db` while
   skipping active snippet-hashed suppressions.
4. Stateless compiler-native discovery: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID"
   --oracle asan-fault --budget-minutes 10 --max-rounds 5` (libFuzzer
   `-fsanitize-coverage=trace-cmp`, single-CAS corpus persistence, plateau
   rotation, direct Proof Kernel submission).
5. Multi-agent isolation: remain root coordinator, inspect capacity with
   `list_agents`, and spawn isolated stateless workers via
   `spawn_agent(fork_turns="none")` (steer with `send_message`; cancel
   superseded work with `interrupt_agent`). Workers return only pure-data
   candidate 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).
6. Hermetic verification, repair bundle & SARIF export: never promote static
   leads or unverified crashes, and unconditionally reject any finding that
   requires a user to clone/download untrusted code or that impacts only a
   dev server. Verify every candidate with `verify --spec-id
   "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS"` (using
   `KRINEON_SANDBOX=require` in isolated runs), record reviewed suppressions
   with `suppress`, run `repair --spec-id "$SPEC_ID" --oracle "$ORACLE"
   --witness "$WITNESS" --patch fix.patch --source .` for confirmed patch
   counterfactual + sibling sweep, and export SARIF 2.1.0 + Markdown via
   `export --format sarif --source . --output report.sarif`.
7. Close the campaign: run `coverage seed --source "$RO_SRC"`, decide every entry
   point x bug class cell with evidence (guides and oracles in
   references/bug-classes.md), and stop only when `finish --source "$RO_SRC"`
   exits 0.
```

### OpenCode (`@krineon`)

```text
@krineon Follow SKILL.md, references/opencode.md, and
references/profile-native.md to run a full security verification campaign on
this pinned checkout (read PROGRAM_RULES.md if present). Stay strictly
first-principles (no git history, blame, advisories, or patch-diff mining) and
test only in an owned local environment (never live systems).

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Initialize single store, isolate checkout, hydrate locked deps if needed, &
   pin immutable TargetSpec: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` and
   `scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout --source .
   --revision "$COMMIT"`. If lockfile deps are missing offline, dry-run
   `hydrate-deps --source .` and ask permission to run `--apply` as a single
   isolated step. Then pin via `register-target --spec-json target-spec.json
   --use-hydrated-env --verify-baseline`.
3. Clean-room search & Stage-0 Pre-Pass (<5s): search strictly via
   `scripts/krineon --compact search --source "$RO_SRC"` (auto-excludes `.git/`,
   `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`, `deny.toml`) and run
   `scripts/krineon --compact --campaign "$CAMPAIGN" prepass --source "$RO_SRC"`
   and `scripts/krineon --compact --campaign "$CAMPAIGN" compose --source "$RO_SRC"`
   into `store/krineon.db` (manifests, structural leads, and compositional
   control-plane attack chains).
4. Stateless compiler-native discovery: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID"
   --oracle asan-fault --budget-minutes 10 --max-rounds 5` (single-CAS corpus
   persistence, plateau rotation, direct Proof Kernel submission). Record any
   conditional/non-Critical leads via `record-lead`.
5. Multi-agent isolation: remain primary coordinator and dispatch bounded
   parallel `task` workers (`krineon-researcher` for isolated source/fuzzing
   discovery, `explore` for read-only analysis). Workers return only pure-data
   candidate 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).
6. Hermetic verification, repair bundle, hygiene & SARIF export: unconditionally
   reject any finding that requires a user to clone/download untrusted code or
   that impacts only a dev server. Verify every candidate via `verify --spec-id
   "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS"` (memory-safety oracles
   and native integrity/boundary oracles `native-path-escape`,
   `native-integrity-bypass`, `native-command-exec`), manage snippet-hashed
   suppressions via `suppress`, run `repair` for patch verification + sibling
   sweep, prune build caches via `prune --apply`, and export SARIF 2.1.0 +
   Markdown via `export`.
7. Close the campaign: run `coverage seed --source "$RO_SRC"`, decide every entry
   point x bug class cell with evidence (guides and oracles in
   references/bug-classes.md), and stop only when `finish --source "$RO_SRC"`
   exits 0.
```

### OMP (`/skill:krineon`)

```text
/skill:krineon Read skill://krineon/SKILL.md, skill://krineon/references/omp.md,
and skill://krineon/references/profile-native.md to run a full security
verification campaign on this pinned checkout (read PROGRAM_RULES.md if
present). Stay strictly first-principles (no git history, blame, advisories, or
patch-diff mining) and test only in an owned local environment (never live
systems).

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Initialize single store, isolate checkout, hydrate locked deps if needed, &
   pin immutable TargetSpec: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" init --target "$TARGET"
   --source . --revision "$COMMIT" --confirm-local-lab` and
   `scripts/krineon --compact --campaign "$CAMPAIGN" isolate-checkout --source .
   --revision "$COMMIT"`. If lockfile deps are missing offline, dry-run
   `hydrate-deps --source .` and ask permission to run `--apply` as a single
   isolated step. Then pin via `register-target --spec-json target-spec.json
   --use-hydrated-env --verify-baseline`.
3. Clean-room search & Stage-0 Pre-Pass (<5s): search strictly via
   `scripts/krineon --compact search --source "$RO_SRC"` (auto-excludes `.git/`,
   `docs/`, `CHANGELOG*`, `RELEASES*`, `README*`, `deny.toml`) and run
   `scripts/krineon --compact --campaign "$CAMPAIGN" prepass --source "$RO_SRC"`
   and `scripts/krineon --compact --campaign "$CAMPAIGN" compose --source "$RO_SRC"`
   into `store/krineon.db` (manifests, structural leads, and compositional
   control-plane attack chains).
4. Stateless compiler-native discovery: run
   `scripts/krineon --compact --campaign "$CAMPAIGN" hunt --spec-id "$SPEC_ID"
   --oracle asan-fault --budget-minutes 10 --max-rounds 5` (single-CAS corpus
   persistence, plateau rotation, direct Proof Kernel submission). Record any
   conditional/non-Critical leads via `record-lead`.
5. Multi-agent isolation: remain top-level coordinator and dispatch parallel
   `task` batches with shared `context`. Workers stay stateless and return only
   pure-data 4-tuples `(TargetSpecRef, OracleId, WitnessBlob, PatchBlob?)` or chain files (`references/chains.md`).
6. Hermetic verification, repair bundle, hygiene & SARIF export: unconditionally
   reject any finding that requires a user to clone/download untrusted code or
   that impacts only a dev server. Verify every candidate via `verify --spec-id
   "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS"` (memory-safety oracles
   and native integrity/boundary oracles `native-path-escape`,
   `native-integrity-bypass`, `native-command-exec`), manage snippet-hashed
   suppressions via `suppress`, run `repair` for patch verification + sibling
   sweep, prune build caches via `prune --apply`, and export SARIF 2.1.0 +
   Markdown via `export`.
7. Close the campaign: run `coverage seed --source "$RO_SRC"`, decide every entry
   point x bug class cell with evidence (guides and oracles in
   references/bug-classes.md), and stop only when `finish --source "$RO_SRC"`
   exits 0.
```

> **Tip (other target profiles):** Swap `references/profile-native.md` for the
> matching on-demand profile card:
> - **Browser / V8 / JS runtime:** `references/profile-v8.md` (stock flags only
>   for `stock-ingress`; debug/natives flags automatically downgrade `ProofTier`
>   to `non-default-config`).
> - **Linux kernel MicroVM:** `references/profile-kernel.md` (offline QEMU/KVM
>   `MicroVMDriver` with `-net none`, pinned `bzImage`/rootfs SHA-256 digests,
>   disposable qcow2 overlays, `kasan-splat` / `kcsan-race` serial telemetry,
>   and kernel patch rebuild counterfactuals).
> - **Authorized web applications:** `references/profile-web.md` (owner-approved
>   `web-contract` `TargetSpec`, out-of-band `PrincipalVault` credential custody
>   inside `WebBrokerDriver`, isolated per-principal sessions, automatic secret
>   redaction, `web-cross-tenant-read` / `web-authz-mutation` / `web-ssrf-oob`
>   oracles, and minimal post-`Confirmed` `PolicySignOff`).
> - **Privileged control planes & compositional chains:**
>   `references/profile-control-plane.md` (`krineon compose` attack-graph pass
>   correlating routes, systemd/proxy/D-Bus configs, list-based subprocess option
>   injection, IPC authority switches, persistent writers, lifecycle triggers,
>   numeric UID canary oracle, and fact-vs-assumption separation).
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

1. registers the target and lists its entry points with `coverage seed`;
2. looks for candidates with `compose`, `variants`, `mine-invariants` and `explore-flow`;
3. writes each candidate as a list of HTTP requests, the witness;
4. runs `verify` with the oracle that fits, and records what it could not prove with `record-lead`;
5. decides every entry point and bug class, until `finish` exits 0.

`explore-flow` works on lab servers. It skips, reorders, repeats and overlaps the steps of a
normal use, sends each step as another user, and looks for one user's values in the replies to the next.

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
git clone --branch v1.3 https://github.com/evolutionstorm/krineon.git
git -C krineon rev-parse HEAD                    # note this commit and review it
git -C krineon checkout --detach COMMIT          # later, on every machine
```

Store the full commit hash in the system that uses Krineon and check it out by that hash. Branches and tags can be moved
by anyone who controls the repository, a commit hash cannot. Releases are not signed.

## What Krineon does

Krineon has two halves. Discovery suggests bugs and may be wrong. The Proof Kernel runs
each suggestion and decides.

### Discovery: leads

| Command | What it does |
| --- | --- |
| `prepass`, `compose` | Reads manifests, routes, service files and dangerous calls, and links the ones that could feed each other |
| `variants` | Looks for 15 known root causes, call paths that skip a check, checks of the wrong object, and siblings of a known bug ([guide](references/variant-patterns.md)) |
| `mine-invariants` | Finds code that skips a check most similar code makes |
| `hunt` | Fuzzes C and C++ with libFuzzer and AFL++, Go modules with Go's own fuzzer, and Rust crates with `cargo-fuzz`. Slow and memory-heavy inputs become leads too. Other languages only get blind mutation |
| `harness` | Writes fuzz targets for a C or C++ library from its header: single calls, call sequences, and parent-to-child handle graphs |
| `differential` | Searches for inputs on which two programs or live HTTP servers disagree—including odd JSON, numbers, Unicode, and nested JWT/Base64/gzip/multipart encodings—plus `--opt-diff` (`-O0` vs `-O2`) |
| `explore-flow` | Skips, reorders, repeats and overlaps HTTP steps, switches users, and looks for cross-visitor read/write IDORs, header-carried IDs, data leaks, and silent concurrent state corruption |
| `ingest-artifact`, `inventory-interfaces` | Unpacks packages safely and lists the interfaces they describe |

The source commands read text and simple structure, not full program semantics. They miss
dynamic calls, framework magic and unusual names. Most of the reasoning about a target is still
done by the agent or by you. An empty result never means that a target is safe.

### Proof Kernel: verdicts

`verify` takes a registered target, an oracle and a witness, which is only data. It then:

1. builds the pinned source, or uses the pinned image or approved origin;
2. runs a harmless input, which must not trigger the oracle;
3. runs the witness several times with fresh random values. All runs must trigger it, or an
   agreed number for an intermittent bug;
4. with a patch: applies it, rebuilds, and requires the pinned tests to pass and the bug to be gone;
5. records the result with a tier that says how realistic the setup was: `stock-ingress`,
   `library-api`, `harness-only` or `non-default-config`.

There are 21 oracles, for memory errors, file and command boundaries, kernel faults, and web/state/interference/cost bugs.
A bug that none of them can observe stays a lead.

`chain verify` runs several bugs together (including `tcp-server` targets, persistent `interactive` stdio sessions, and cross-step `parallelGroup` races) and removes each one in turn, to show that every link
is needed ([guide](references/chains.md)).

### Around it

- One database and one blob store per campaign hold leads, verdicts, reviews and reports.
- The coverage ledger lists each entry point against each bug class. `finish` refuses until every
  cell is decided with evidence or a reason ([guide](references/bug-classes.md)).
- `review` records a second person's result. A refuted or withdrawn finding leaves the reports,
  and so does everything that depends on it. The outcome `not-reproduced` alone does not remove it.
- `export` writes SARIF or Markdown. `repair` checks a patch and looks for similar code.
- `benchmark` runs ten cases with known answers, including deeply nested inter-procedural, parent-child UAF, and nested-encoding cases ([guide](references/rediscovery-benchmark.md)).
- `scripts/krineon tool` lists helpers for static analysis, long fuzzing campaigns and crash triage.

## Research coverage

| Target | Support |
| --- | --- |
| C and C++ programs and C libraries | Best: fuzzing, harnesses, sanitizer oracles, patch checks |
| Web applications and APIs | Good for a local copy, narrower for a deployed one |
| Go and Rust | Fuzzing. Crashes are leads: no oracle covers a panic, and a Rust memory fault needs its own proof |
| Linux kernel | Verifies a witness in an offline VM. You bring the witness and the image |
| Chrome, V8, workerd | Verifies on builds you register. Fuzzilli runs through a helper, and the check in a real browser is manual |
| Services, proxies, control planes | `compose`, chains and the command and file oracles |
| Java, Python, JavaScript and others | Source leads, blind mutation, and the oracles for commands, files and web effects |
| C++ library APIs, CI systems, mobile and desktop apps, AI assistants | Leads only, unless the effect is one an oracle can see |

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
- [workerd native lifetime research](references/workerd-native.md)
- [Safety rules](references/safety.md)
