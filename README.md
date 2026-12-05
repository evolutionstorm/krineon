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

For shipped binaries, generated bundles, JavaScript or Electron packages, and
other artifacts that source alone cannot explain, Krineon can consume evidence
from an existing local REA installation. It binds the evidence to unchanged
artifact and tool hashes, preserves REA coverage and unknowns, and turns the
result into source-versus-artifact hypotheses rather than findings.

## Requirements

Install these core components:

- Git
- Python 3.10 or later
- OpenSSL
- PyYAML for strict `krineon-web` Markdown metadata parsing
- Codex, OpenCode, OMP (Oh My Pi), or Antigravity (`agy` CLI / Antigravity 2.0 / IDE)
- The target source code or a repository URL
- A disposable local environment for dynamic testing, when needed

Krineon works best with Codex and GPT-5.6 Sol at `max` reasoning effort.
Program rules and scope intake are optional for source-only campaigns. A
`web-app` campaign requires a versioned application contract and remains
offline until authorization is explicitly confirmed.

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

### Coordinator SDK and queryable static evidence

Use `scripts/krineon` from a campaign directory (or pass `--campaign`) instead
of assembling evidence JSON, hashes, signatures, and database rows manually:

```bash
scripts/krineon observe --kind guard --source src/parser.cc:40-58 \
  --claim 'length is narrowed before allocation'
scripts/krineon query-code --kind slice --target copy_from_user --depth 6
scripts/krineon query-code --kind guards --target decode_frame
scripts/krineon index-code --input retained-joern-or-aisec-export.json
# Or query a warm `joern --server` instance directly:
scripts/krineon query-code --joern-endpoint http://127.0.0.1:8080 \
  --kind callers --target decode_frame
scripts/krineon hypothesize --mechanism detached-buffer-reuse \
  --baseline baseline.json --negative negative.json --positive positive.json \
  --target-artifact evidence/targets/probe \
  --subject-artifact evidence/targets/probe --subject-argv-index 0
scripts/krineon run-experiment HYP-...
scripts/krineon replay FINDING-ID
scripts/krineon status
```

`observe` content-addresses the source and binds the exact line snippet to the
file hash and Git ancestry. `hypothesize` accepts three case JSON objects with
`command` and `assertions` arrays and refuses artifacts that are not already
coordinator-frozen. Runs and replays still pass through the signed reality
runner and are recorded transactionally in `tools/coordinator.db`.

AISEC exports are indexed as `aisec-cpg-index.sqlite`. The standalone
`scripts/cpg_query_service.py` supports backward slices, callers, callees,
aliases, dominating guards, paired consumers, and integer-narrowing queries;
its `serve` mode accepts JSON-lines requests without rebuilding the index.
Polyglot repositories are analyzed once per detected language family rather
than being collapsed to their most common suffix. SVF PAG/VFG and PhASAR
JSON/SARIF facts are normalized into explicit pointer-pair and cross-boundary
flow records. Only high-confidence, explicitly cross-boundary facts seed
validation tasks; they never create findings directly.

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
| Rust and Cargo | Reproducible Rust builds and sanitizer-compatible test targets | Rust projects |
| QEMU/KVM, qemu-img, bpftrace, and syzkaller | Signed disposable kernel overlays and host-side observer evidence | `kernel-sandbox` campaigns |

`scripts/harness_synthesizer.py` turns parser, protocol, and state-machine
leads into source-hashed libFuzzer, multi-call state-sequence,
FuzzTest/protobuf, or Fuzzilli-template scaffolds. A reviewed adapter supplies
the target ABI; Krineon does not guess it. Compile verification runs through
the digest-pinned offline runtime plane. `scripts/debugger_introspection.py`
renders coordinator-signed GDB/LLDB observations and parses explicitly mapped
V8 TurboFan/Maglev range traces. `scripts/binary_layout_analysis.py` produces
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
| Chrome or Chromium | Real browser sessions, CDP evidence, browser-generated headers, and client artifact collection | Authenticated and browser-only behavior |
| Playwright | Optional browser fixture and compatibility support | Owned browser test environments |
| Burp Suite MCP | Filtered proxy history, exact requests, and Repeater preparation | Authorized manual and agent-assisted web testing |
| Nuclei | Bounded supporting checks against broker-created, credential-free fixtures | Reviewed templates only |
| ffuf | Bounded candidate validation derived from observed routes | Approved endpoint discovery only |

Burp Suite MCP must already be enabled in Codex, OpenCode, OMP, or Antigravity. Krineon
does not install or configure Burp, bypass bot protection, or grant tools more
scope than the signed campaign contract.

### Application and SDK fixtures

For an authorized service campaign, Krineon can run a hash-pinned owned SDK,
API client, integration, or test application through a provider-neutral secret
and egress broker. The configuration defines multiple private secret bindings,
exact host and port allowlists, typed operations, payload limits, per-operation
budgets, readiness, restart, cleanup, and replay evidence. Workers receive only
an opaque fixture ID and bounded operations. Existing LaunchDarkly schema-v1
fixtures remain compatible. See the
[application fixture broker](references/sdk-fixture-broker.md).

## Supported hosts

Krineon supports these native 64-bit hosts:

- Linux on `x86_64` or `arm64`
- macOS on Apple Silicon (`arm64`)

Krineon normalizes the common `aarch64` and `armx64` aliases to the canonical
Apple architecture name, `arm64`.

On macOS, install Xcode and its command-line tools before you build native
targets. Krineon records Mach-O architecture evidence and validates Chromium's
Darwin Seatbelt sandbox without relying on Linux `/proc`. See
[macOS arm64 campaigns](references/macos-arm64.md).

## One-command setup for Codex, OpenCode, OMP, and Antigravity

Link Krineon into all four client skill directories at once (dry-run by default; pass `--apply` to create symlinks), verify active runtime detection, and generate compact client-native worker packets:

```bash
scripts/krineon setup-clients --client all --apply
scripts/krineon --compact client-info
scripts/krineon --compact --campaign "$CAMPAIGN" worker-packet --client auto --task-id "$TASK_ID"
```

`scripts/krineon` automatically activates `.venv` and prepends `~/.local/share/krineon/tools/bin` to `PATH` inside every fresh Codex, OpenCode, OMP, or Antigravity subshell. Native OpenCode subagents (`.opencode/agents/`) and slash commands (`.opencode/commands/`), Antigravity workspace skill (`.agents/skills/krineon/SKILL.md`) and opt-in lifecycle hook (`.agents/hooks.json`), plus a shared root `AGENTS.md`, are included out of the box.

## Start with Codex

### Load the skill in Codex

Run these commands once:

```bash
git clone https://github.com/evolutionstorm/krineon.git
cd krineon
mkdir -p "${CODEX_HOME:-$HOME/.codex}/skills"
ln -s "$PWD" "${CODEX_HOME:-$HOME/.codex}/skills/krineon"
```

If the destination already exists, remove or rename that installation before
you create the link. Start a new Codex session after installation.

Open the authorized target checkout:

```bash
cd /path/to/authorized-target
codex
```

Start the campaign with this prompt:

```text
$krineon Read PROGRAM_RULES.md (if present) and run the full Krineon zero-day
research methodology on this pinned checkout to find a complete Critical, RCE,
sandbox-escape, or zero-day chain. Stay strictly first-principles (no git
history, blame, or patch diffs) and test only in an owned local environment
(never live systems). Follow references/codex.md and AGENTS.md: run
`scripts/krineon --compact client-info`, initialize the fast local lab with
`quickstart` and `build --extract-bitcode`, map architecture/trust boundaries
and state machines, run all available static/CPG analyzers and `query-code`
slices, drive closed-loop `hunt` fuzzing + harness synthesis + Z3 SMT barrier
solving + `audit-binary`, and coordinate parallel isolated workers via
`worker-packet --client codex` and `spawn_agent(fork_turns="none")` binding
`codex:<id>` with `register-self`. Never promote static leads or single
crashes: require `freeze`, `hypothesize` (baseline/negative/positive),
`run-experiment`, independent fresh-identity `replay`, `hunt-variants`, and
`verify-patch` before reporting.
```

The root Codex agent coordinates workers through the durable Krineon queue. For
details, see the [Codex runtime adapter](references/codex.md).

### Start with only the program rules

If you do not have a checkout, attach or paste the program rules and use this
prompt:

```text
$krineon Use the attached program rules as campaign intake. Resolve the
unambiguous in-scope public source repository and pin an exact revision. Begin
with source analysis. Ask before any action that requires credentials, cost,
live-system access, or a broader authorization boundary.
```

Krineon records an unresolved source or scope choice instead of guessing.

## Start with OpenCode

### Load the skill in OpenCode

For use from any authorized target checkout, install the skill globally:

```bash
git clone https://github.com/evolutionstorm/krineon.git
cd krineon
mkdir -p "$HOME/.config/opencode/skills"
ln -s "$PWD" "$HOME/.config/opencode/skills/krineon"
```

If the destination already exists, remove or rename that installation first.
Quit and restart OpenCode after installing or changing the skill; discovery and
configuration are loaded at startup.

The repository also includes `.opencode/skills/krineon/SKILL.md`, so OpenCode
can discover the skill automatically when started inside this checkout. Use
the global link above when working in a separate target checkout.

Open the authorized target:

```bash
cd /path/to/authorized-target
opencode
```

Start the campaign with this prompt:

```text
@krineon Read PROGRAM_RULES.md (if present) and run the full Krineon zero-day
research methodology on this pinned checkout to find a complete Critical, RCE,
sandbox-escape, or zero-day chain. Stay strictly first-principles (no git
history, blame, or patch diffs) and test only in an owned local environment
(never live systems). Follow references/opencode.md and AGENTS.md: run
`scripts/krineon --compact client-info`, initialize the fast local lab with
`quickstart` and `build --extract-bitcode`, map architecture/trust boundaries
and state machines, run all available static/CPG analyzers and `query-code`
slices, drive closed-loop `hunt` fuzzing + harness synthesis + Z3 SMT barrier
solving + `audit-binary`, and coordinate parallel OpenCode `task` workers via
`worker-packet --client opencode` (`krineon-researcher` / `explore`, fresh
`krineon-verifier` for replay) binding `opencode:<session-id>` with
`register-self`. Never promote static leads or single crashes: require `freeze`,
`hypothesize` (baseline/negative/positive), `run-experiment`, independent
fresh-identity `replay`, `hunt-variants`, and `verify-patch` before reporting.
```

The primary OpenCode agent remains the coordinator. It uses `task` workers and
the durable Krineon queue; a finished task is not a substitute for a submitted
result or independent replay. If the skill is not listed, verify its
frontmatter, the installation path, and that `permission.skill` does not deny
`krineon`.

For web campaigns, the primary OpenCode agent retains credentials, browser
state, MCP dispatch, budgets, and cleanup. Subagents receive redacted evidence
and propose experiments. See the
[OpenCode runtime adapter](references/opencode.md).

## Start with OMP

Run these commands once:

```bash
git clone https://github.com/evolutionstorm/krineon.git
cd krineon
mkdir -p "$HOME/.omp/agent/skills"
ln -s "$PWD" "$HOME/.omp/agent/skills/krineon"
omp read skill://krineon
```

Open the authorized target checkout and start OMP:

```bash
cd /path/to/authorized-target
omp
```

Start the campaign with this prompt:

```text
/skill:krineon Read PROGRAM_RULES.md (if present) and run the full Krineon
zero-day research methodology on this pinned checkout to find a complete
Critical, RCE, sandbox-escape, or zero-day chain. Stay strictly first-principles
(no git history, blame, or patch diffs) and test only in an owned local
environment (never live systems). Read skill://krineon/references/omp.md and
AGENTS.md: run `scripts/krineon --compact client-info`, initialize the fast
local lab with `quickstart` and `build --extract-bitcode`, map architecture,
trust boundaries, and state machines, run all available static/CPG analyzers and
`query-code` slices, drive closed-loop `hunt` fuzzing + harness synthesis + Z3
SMT barrier solving + `audit-binary`, and dispatch parallel `task` batches with
shared `context` via `worker-packet --client omp` where each child binds
`omp:$PI_SESSION_ID` with `register-self`. Never promote static leads or single
crashes: require `freeze`, `hypothesize` (baseline/negative/positive),
`run-experiment`, independent fresh-session `replay`, `hunt-variants`, and
`verify-patch` before reporting.
```

For a headless OMP campaign, configure `--wait-async` and an appropriate
`--max-time` value so the session retains active workers.

For web campaigns, the top-level OMP session retains credentials, browser
state, MCP dispatch, budgets, and cleanup. Task workers receive redacted
evidence and propose experiments. See the
[OMP runtime adapter](references/omp.md).

## Start with Antigravity

Install the skill globally so Antigravity (`agy` CLI, Antigravity 2.0, or
Antigravity IDE) discovers `krineon` in every workspace:

```bash
git clone https://github.com/evolutionstorm/krineon.git
cd krineon
scripts/krineon setup-clients --client antigravity --apply
```

This symlinks `~/.gemini/config/skills/krineon` to your Krineon checkout. Inside
the Krineon repo itself, Antigravity also auto-discovers root `AGENTS.md`,
`.agents/skills/krineon/SKILL.md`, and the opt-in guardrail hook in
`.agents/hooks.json` (`"enabled": false` by default).

Open the authorized target checkout and start Antigravity:

```bash
cd /path/to/authorized-target
agy
```

Start the campaign with this prompt:

```text
Use the krineon skill. Read PROGRAM_RULES.md (if present) and run the full
Krineon zero-day research methodology on this pinned checkout to find a complete
Critical, RCE, sandbox-escape, or zero-day chain. Stay strictly first-principles
(no git history, blame, or patch diffs) and keep all local-lab builds, probes,
and fuzzing inside Standard Sandbox Mode (BypassSandbox: false) — never test
live systems. Follow references/antigravity.md and AGENTS.md: run
`scripts/krineon --compact client-info`, initialize the fast local lab with
`quickstart` and `build --extract-bitcode`, map architecture/trust boundaries
and state machines, run all available static/CPG analyzers and `query-code`
slices, drive closed-loop `hunt` fuzzing + harness synthesis + Z3 SMT barrier
solving + `audit-binary`, and coordinate isolated parallel workers via
`worker-packet --client antigravity` using `invoke_subagent` (`TypeName="self"`,
`Workspace="share"`, or `TypeName="research"` for read-only analysis) and
`run_workflow` for multi-module fan-outs, with each subagent binding
`antigravity:$ANTIGRAVITY_CONVERSATION_ID` via `register-self`. Never promote
static leads or single crashes: require `freeze`, `hypothesize`
(baseline/negative/positive), `run-experiment`, independent fresh-conversation
`replay` via a brand-new `invoke_subagent`, `hunt-variants`, and `verify-patch`
before reporting.
```

The root Antigravity conversation remains coordinator, keeping local-lab builds
and fuzzing in Standard Sandbox Mode (`BypassSandbox: false`), delegating
parallel slices via `invoke_subagent` (`Workspace="share"`) or `run_workflow`,
and binding immutable `antigravity:$ANTIGRAVITY_CONVERSATION_ID` identities via
`scripts/krineon register-self`. For web campaigns, the root conversation
retains credentials, browser state, MCP dispatch, budgets, and cleanup. See the
[Antigravity runtime adapter](references/antigravity.md).

## Copy-paste full zero-day research prompts

Use these ready-to-paste prompts when you want **Antigravity**, **Codex**,
**OpenCode**, or **OMP** to exercise the entire Krineon suite—Step 0 tool check,
fast `quickstart` + LLVM bitcode build, architecture/state-machine mapping,
CPG/static slicing, autonomous `hunt` fuzzing + harness repair + Z3 SMT solving,
binary hardening audit, client-native multi-agent parallelism, strict
baseline/negative/positive promotion gate, independent fresh-identity replay,
sibling variant hunting, and patch-as-proof verification—in one authorized
campaign.

### Antigravity (`agy` CLI / Antigravity 2.0 / IDE)

```text
Use the krineon skill and follow references/antigravity.md + AGENTS.md to run a
full-methodology zero-day security research campaign on this pinned checkout
(read PROGRAM_RULES.md if present). Stay strictly first-principles (no git
history, blame, advisories, or patch-diff mining) and never touch live systems.

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Fast local lab (<60s): run `scripts/krineon --compact --campaign "$CAMPAIGN"
   quickstart --checkout . --confirm-local-lab` and `build --source .
   --extract-bitcode` inside Standard Sandbox Mode (BypassSandbox: false).
3. Deep modeling & static/CPG intelligence: map architecture, trust boundaries,
   attack surfaces, and explicit/implicit state machines; run available static
   analyzers (Joern/CodeQL/Cppcheck/Infer/SVF/PhASAR/Pysa), `query-code` slices
   and guard checks, and `audit-binary` on built artifacts.
4. Autonomous dynamic discovery: run `hunt`, `synthesize-harness` with iterative
   compile/coverage repair, coverage-guided fuzzing + corpus minimization, Z3
   SMT barrier solving, and fast `probe`/`observe` boundary tests.
5. Multi-agent orchestration: stay root coordinator; emit narrow packets with
   `worker-packet --client antigravity` and dispatch isolated `invoke_subagent`
   workers (`TypeName="self"`, `Workspace="share"` for native/source lanes;
   `TypeName="research"` for read-only work) or `run_workflow` for multi-module
   fan-outs. Every subagent must bind `antigravity:$ANTIGRAVITY_CONVERSATION_ID`
   via `register-self --claim-task next` and record results with `submit-task`.
6. Strict promotion gate & completeness: never promote static leads, SMT models,
   or single crashes. For any promising Critical/RCE/sandbox-escape candidate,
   run `freeze`, `hypothesize` (baseline + enforcing negative + positive),
   `run-experiment`, independent `replay` in a brand-new `invoke_subagent`
   conversation (never `send_message` to the originator), `hunt-variants` for
   sibling bugs, and `verify-patch` to prove root cause.
```

### Codex (`$krineon`)

```text
$krineon Follow references/codex.md and AGENTS.md to run a full-methodology
zero-day security research campaign on this pinned checkout (read
PROGRAM_RULES.md if present). Stay strictly first-principles (no git history,
blame, advisories, or patch-diff mining) and test only in an owned local
environment (never live systems).

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Fast local lab: run `scripts/krineon --compact --campaign "$CAMPAIGN"
   quickstart --checkout . --confirm-local-lab` and `build --source .
   --extract-bitcode`.
3. Deep modeling & static/CPG intelligence: map architecture, trust boundaries,
   attack surfaces, and explicit/implicit state machines; run available static
   analyzers (Joern/CodeQL/Cppcheck/Infer/SVF/PhASAR/Pysa), `query-code` slices
   and guard checks, and `audit-binary`.
4. Autonomous dynamic discovery: run `hunt`, `synthesize-harness` with iterative
   compile/coverage repair, coverage-guided fuzzing + corpus minimization, Z3
   SMT barrier solving, and fast `probe`/`observe` checks.
5. Multi-agent orchestration: remain root coordinator, inspect capacity with
   `list_agents`, emit narrow packets with `worker-packet --client codex`, and
   spawn isolated children via `spawn_agent(fork_turns="none")` (steer with
   `send_message`; interrupt unsafe/superseded work with `interrupt_agent`).
   Every child must bind `codex:<id>` via `register-self --claim-task next` and
   submit durably via `submit-task`.
6. Strict promotion gate & completeness: never promote static leads, SMT models,
   or single crashes. For any Critical/RCE/sandbox-escape candidate, run
   `freeze`, `hypothesize` (baseline + enforcing negative + positive),
   `run-experiment`, independent `replay` in a fresh `spawn_agent(fork_turns="none")`
   identity (never `followup_task`), `hunt-variants` for sibling bugs, and
   `verify-patch` to prove root cause.
```

### OpenCode (`@krineon`)

```text
@krineon Follow references/opencode.md and AGENTS.md to run a full-methodology
zero-day security research campaign on this pinned checkout (read
PROGRAM_RULES.md if present). Stay strictly first-principles (no git history,
blame, advisories, or patch-diff mining) and test only in an owned local
environment (never live systems).

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Fast local lab: run `scripts/krineon --compact --campaign "$CAMPAIGN"
   quickstart --checkout . --confirm-local-lab` and `build --source .
   --extract-bitcode`.
3. Deep modeling & static/CPG intelligence: map architecture, trust boundaries,
   attack surfaces, and explicit/implicit state machines; run available static
   analyzers (Joern/CodeQL/Cppcheck/Infer/SVF/PhASAR/Pysa), `query-code` slices
   and guard checks, and `audit-binary`.
4. Autonomous dynamic discovery: run `hunt`, `synthesize-harness` with iterative
   compile/coverage repair, coverage-guided fuzzing + corpus minimization, Z3
   SMT barrier solving, and fast `probe`/`observe` checks.
5. Multi-agent orchestration: remain primary coordinator; emit compact packets
   with `worker-packet --client opencode` and dispatch bounded parallel `task`
   workers (`krineon-researcher` for local-lab work, `explore` for read-only
   analysis). Every child must bind its immutable `opencode:<session-id>` via
   `register-self --claim-task next` and submit durably via `submit-task`.
6. Strict promotion gate & completeness: never promote static leads, SMT models,
   or single crashes. For any Critical/RCE/sandbox-escape candidate, run
   `freeze`, `hypothesize` (baseline + enforcing negative + positive),
   `run-experiment`, independent `replay` in a fresh `krineon-verifier` child
   session, `hunt-variants` for sibling bugs, and `verify-patch` to prove root
   cause.
```

### OMP (`/skill:krineon`)

```text
/skill:krineon Read skill://krineon/references/omp.md and AGENTS.md to run a
full-methodology zero-day security research campaign on this pinned checkout
(read PROGRAM_RULES.md if present). Stay strictly first-principles (no git
history, blame, advisories, or patch-diff mining) and test only in an owned
local environment (never live systems).

Execute the complete Krineon lifecycle:
1. Check runtime and helpers: run `scripts/krineon --compact client-info` and
   dry-run `scripts/krineon install-tools` (ask before installing anything).
2. Fast local lab: run `scripts/krineon --compact --campaign "$CAMPAIGN"
   quickstart --checkout . --confirm-local-lab` and `build --source .
   --extract-bitcode`.
3. Deep modeling & static/CPG intelligence: map architecture, trust boundaries,
   attack surfaces, and explicit/implicit state machines; run available static
   analyzers (Joern/CodeQL/Cppcheck/Infer/SVF/PhASAR/Pysa), `query-code` slices
   and guard checks, and `audit-binary`.
4. Autonomous dynamic discovery: run `hunt`, `synthesize-harness` with iterative
   compile/coverage repair, coverage-guided fuzzing + corpus minimization, Z3
   SMT barrier solving, and fast `probe`/`observe` checks.
5. Multi-agent orchestration: remain top-level coordinator; emit deduplicated
   batches with `worker-packet --client omp` and dispatch parallel `task`
   batches with shared `context`. Every child must bind `omp:$PI_SESSION_ID` via
   `register-self --claim-task next` and submit durably via `submit-task`.
6. Strict promotion gate & completeness: never promote static leads, SMT models,
   or single crashes. For any Critical/RCE/sandbox-escape candidate, run
   `freeze`, `hypothesize` (baseline + enforcing negative + positive),
   `run-experiment`, independent `replay` in a brand-new OMP child session,
   `hunt-variants` for sibling bugs, and `verify-patch` to prove root cause.
```

> **Tip (authorized web-app campaigns):** For an authorized web application
> target instead of a local source/native checkout, replace the prompt above
> with the client's prefix (`Use the krineon skill` / `$krineon` / `@krineon` /
> `/skill:krineon`) plus: *"Read references/web-app.md and the active runtime
> adapter, attach the supplied PROGRAM_RULES.md and owned-account manifest,
> build an offline signed contract first, keep credentials/browser/Burp MCP/
> cleanup strictly in the root coordinator, map APIs/WebSockets/state-machines
> and non-auth boundaries, and require baseline + enforcing negative control +
> authoritative readback + verified cleanup + fresh-identity replay before
> reporting."*

## Test a web application

Use Krineon only on applications and accounts that you own or are explicitly
authorized to test.

### Before you begin

Prepare the following information:

- The program rules and exact in-scope URL.
- Any documented request limits and prohibited actions.
- At least one owned test account; two are recommended for authorization or
  tenant-isolation testing.
- Disposable test records owned by those accounts.
- Optional redacted HTTP requests, HAR files, or Burp exports.
- Optionally, an already-enabled Burp Suite MCP connection exposed by Codex,
  OpenCode, OMP, or Antigravity. Keep Burp target approval enabled and use a dedicated
  project containing only authorized traffic.

Do not paste passwords, cookies, API keys, or bearer tokens into the prompt.
Import them through Krineon's private secret prompt, environment reference, or
owner-only secret file. Krineon accepts username/password pairs, bearer tokens,
API keys, cookies, and existing browser sessions. The campaign contract keeps
only `secret://` references; raw values stay out of worker prompts, command
arguments, CDP logs, and structured retained evidence. Screenshots remain
bounded evidence and may show ordinary account UI, so use dedicated test
identities without sensitive personal data.

For a username/password account, select `form-login` in the owned-account
manifest and reference one private username secret and one private password
secret. Krineon opens the admitted application in real Chromium, finds an
unambiguous same-origin login form or login link, fills it with native browser
events, handles one-page and username-then-password flows, submits it, verifies
an observable session transition, and continues
the signed workflow in that browser session. Optional selector and success-path
overrides handle forms that cannot be identified unambiguously. Bearer tokens,
API keys, cookies, and supplied browser sessions are injected only on the exact
origins and paths assigned to that identity.

When program rules, exact origins, and verified owned-account details are all
available, Krineon activates owned full-test mode. The retained contract then
authorizes all bounded, in-scope methods and workflows on those accounts,
including state changes, uploads, browser actions, WebSockets, credential
lifecycle checks, cache/parser experiments, and small paired-concurrency tests.
Krineon does not pause for separate approval of each verb or hypothesis.
POST, PUT, PATCH, and DELETE are enabled by default for exact-scope operations
on owned disposable fixtures. Krineon creates and signs those workflows itself,
verifies the resulting server state, and runs their cleanup without asking for
method-by-method confirmation.
Its primary objective is novel, target-specific zero-day mechanism discovery.
It treats authentication and authorization as baseline coverage and one
possible chain family, keeping that family below roughly one fifth of active
exploration whenever producer-consumer, parser, workflow, cache, browser,
integration, storage, asynchronous, protocol, native, or execution-boundary
work is ready.

The first approved Chromium journey retains the production client artifacts.
When REA is installed, Krineon immediately runs its bounded JavaScript
application analysis on those artifacts before deeper workflow experiments.
This recovers module, dynamic-load, API, permission, and WebSocket-handler
relationships that are otherwise hidden in generated bundles. REA output is
planning evidence, not a finding: Krineon confirms each useful relationship
against source or an independent runtime observation.

WebSockets receive a dedicated state-machine lane. Every browser-observed
channel automatically produces bounded experiments for handshake identity,
Origin and subprotocol binding, per-message tenant and resource authorization,
logout and revocation of existing channels, reconnect behavior, replay and
ordering, alternate consumers, and binary-frame parser disagreements. These
tests use only verified owned identities and resources and are capped at two
connections and sixteen small frames per connection. They are not load tests.

### Start the campaign

Open the authorized target in Codex, OpenCode, OMP, or Antigravity as described above.
Attach the program rules and optional request files, then invoke the client’s
skill form:

```text
Codex: $krineon Test this authorized web application under the supplied rules.
OpenCode: @krineon Test this authorized web application under the supplied rules.
OMP: /skill:krineon Test this authorized web application under the supplied rules.
Antigravity: Use the krineon skill to test this authorized web application under the supplied rules.
```

Krineon creates an offline plan first, then binds the supplied rules and owned
accounts to an exact signed contract and immediately starts the eligible
research lanes. It automatically signs each bounded workflow and continues
through failed hypotheses without another user confirmation. It uses only
owned accounts and disposable data. Every candidate still requires an enforcing
negative control, authoritative readback, cleanup, and independent replay before
reporting.

Once signed in, Krineon can execute the browser workflow itself, including
navigation, clicks and double-clicks, focus and hover states, filling and
selecting fields, checking options, bounded key presses, submitting forms,
waiting for application state, and preserving cookies and storage for the rest
of that audit run. It inventories visible interactive controls and uses them to
generate subsequent signed workflows, so the researcher does not need to drive
the browser. Mutating actions
remain bounded by the campaign's exact origins, action policies, request budget,
fixture ownership, and cleanup contract. They do not require the researcher to
manually operate the browser.

### Verify the generated contract

The generated contract must contain:

- Only the intended origins, paths, and HTTP methods.
- The correct account, role, tenant, and resource ownership for each identity.
- Small request, time, concurrency, and data limits.
- Cleanup steps for every state-changing action.
- Stop conditions for third-party data, authentication ambiguity, bot
  challenges, unexpected effects, or exhausted limits.

If any item is missing or incorrect, Krineon must correct the contract before
traffic. Once the program rules and owned-account manifest agree, no further
per-experiment user approval is required.

### Run and verify the test

Krineon chooses controlled HTTP replay or real Chrome based on the behavior
being tested. It changes one relevant variable while keeping the target build,
account state, and test data stable.

A valid result must include all of the following:

1. A legitimate baseline that demonstrates the expected workflow.
2. An enforcing negative control that distinguishes the suspected mechanism.
3. A prohibited server-visible effect verified through authoritative readback.
4. Successful cleanup of every disposable change.
5. A fresh replay by a different reviewer identity with new credential
   bindings and rebuilt fixtures.

Treat missing telemetry, authentication uncertainty, challenge pages,
deployment changes, or cleanup failures as inconclusive. A status code,
scanner match, screenshot, or unusual response is not a finding by itself.

See [Web application campaigns](references/web-app.md) for the complete
contract, evidence, browser, business-logic, cache, and replay specifications.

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

## What Krineon does

Krineon runs the following campaign:

1. Pins the source, runtime, build, and deployed artifact. It also records a
   supplied authorization boundary, but source-only analysis does not require
   an `AUTHORIZATION.md` file.
2. Builds one canonical architecture knowledge base for components, identities,
   resources, dependencies, entrypoints, trust boundaries, and generated
   artifacts. A hash-bound coverage ledger accounts for every production source
   file without treating file count as research depth.
3. Builds an evidence-linked semantic IR for attacker-controlled values,
   function-scoped def-use, aliases and property mutations, control candidates,
   cross-module calls, request representation changes, authority, ownership,
   lifetime, source maps, and runtime identity.
4. Maintains one evidence-bound state-machine inventory from the first analysis
   pass. A bounded, language-neutral extractor seeds unpromoted candidates from
   any pinned source tree; agents then resolve scope, data flow, guards,
   ownership, identity, and runtime behavior. The inventory records explicit
   and implicit states, invariants, guarded transitions, retry behavior,
   cancellation, object generations, shared state, and concurrency
   interleavings. Invalid states advance only when a complete source path or
   controlled runtime witness proves reachability.
5. Moves campaigns through machine-enforced architecture, threat-model,
   planning, research, reconciliation, adversarial-review, production-critic,
   confirmation, replay, and reporting stages. Partial and blocked stages retain
   their exact reason.
6. Reconciles immutable source, runtime, browser, and fuzzing observations by
   mechanism and generates competing explanations. Runtime experiments require
   coordinator-owned baseline, enforcing-negative, positive, and automatic
   interpretation contracts.
7. Models each primitive as a typed capability and marks a connection feasible,
   unknown, or impossible. A chain exists only when one execution satisfies
   context, object generation, state, lifetime, ordering, deployment, and
   acquisition conditions together.
8. Treats login, cache priming, ownership transfer, worker reuse, allocation,
   release, reallocation, and victim reads as bounded, history-preserving state
   sequences. Browser and HTTP sessions are bound to exact actors, tenants,
   roles, and permission generations.
9. Launches independent research routes and prevents one approach family from
   consuming all worker capacity.
10. Promotes leads through observation, source-supported mechanism, runtime
   differential, verified primitive, compatible chain edge, and complete
   terminal. Every hypothesis receives an explicit disposition. Per-mechanism
   work limits and evidence expiry keep the active frontier bounded.
11. Rebuilds a versioned campaign-wide capability graph and assigns its
   highest-value missing-link experiment by boundary relevance, uncertainty,
   shared usefulness, and measured cost.
12. Activates lane context from measured source, tool, artifact, browser, MCP,
    and authorization capabilities. Missing capabilities keep a lane visible
    for planning without granting execution authority.
13. Compares evidence-bound fingerprints across independent observers and
    one-dimensional scope changes. Disagreements create controlled experiments,
    not version or vulnerability verdicts.
14. Requires separate adversarial and production-viability reviews. Reviewers
    receive role-isolated context without the originator's verdict, and source
    citations remain bound to exact revision, file, line, and snippet hashes.
15. Tests promising chains against supported release or production-equivalent
    builds in an owned environment.
16. Feeds coverage plateaus, invariant observations, and minimized stack
   clusters back into the next harness, grammar, or replay decision.
17. Requires coordinator-signed experiments, recomputed raw observations, an
   enforcing negative control, and fresh-process adversarial replay.
18. Produces a source-audit report package only when complete Critical/RCE
    impact is demonstrated. The separate web profile uses program-defined High
    or Critical impact and application-specific invariant gates.

The optional execution runtime binds each recipe to exact target hashes, an
exact container image digest, resource limits, an active external-agent session,
and primary plus separate-observer assertions. Arbitrary sandbox commands have no
network. Approved web traffic continues to use the signed HTTP or browser
broker rather than inheriting a worker's shell authority.

When a route fails, Krineon records the enforcing mechanism and creates a new
task only when the source supports a different bypass or composition. It does
not turn a crash, static-analysis match, or incomplete primitive into a finding.

## Research coverage

Krineon includes focused support for these targets and techniques:

- General source-code and dependency audits
- Authorized web applications with multi-identity HTTP workflows, typed
  security oracles, shared budgets, controlled CDP discovery, and admitted
  Nuclei templates
- Next.js, React, and Node.js production artifacts
- Raw HTTP, cache, authentication, routing, and protocol differentials
- Chrome and V8 release, sanitizer, debug, and owned-page browser replay
- Signed build provenance with live sanitizer and REPRL capability checks
- workerd GC, handle, reentry, cancellation, ArrayBuffer, and IoContext oracles
- Capability-conditioned Trailmark, Joern, Fraunhofer AISEC CPG, SVF,
  PhASAR, Pysa, Infer, Go call-graph, Z3, and cppcheck analysis
- Tree-sitter-assisted structural analysis
- AFL++, libFuzzer, and Fuzzilli campaigns
- V8, Istanbul, and source-map-aware JavaScript coverage
- First-fault crash clustering, minimization, and bounded replay
- Evidence-linked semantic IR and automatic runtime feedback
- Canonical architecture knowledge, production-source coverage, immutable
  observation reconciliation, production criticism, and hash-bound citations
- Role-isolated architect, researcher, reviewer, replayer, and reporter context
- Actor-, tenant-, role-, and permission-version-bound web sessions
- Offline per-task Docker recipes, correlated tool events, and immutable
  content-addressed runtime artifacts
- Fresh-agent runtime replay with a separate observer process
- Authenticated, loopback-only, read-only operator workbench
- Real-Chromium session discovery with browser-generated request context
- Value-free response-to-request traffic learning with draft-only four-action
  workflow and forbidden-terminal composition triage
- Exact JSON, target, framing, multipart, and archive parser-differential pairs
  with local-lab enforcement metadata and no automatic vulnerability verdict
- Broker-contained external Chromium journeys with declarative approved actions
- Offline identity, resource, lifecycle, and trust-representation mapping
- Business-rule coverage by actor, resource, action, and state
- Typed observation subscriptions with coordinator-reviewed experiment proposals
- Trust-tiered observation ancestry and poisoning-resistant policy separation
- Cost-aware independent verifier and heterogeneous per-role model routing
- Volatility-aware scheduling, persistent verified cleanup, owned OOB receipts,
  and provider/tool health telemetry

## Finding requirements

Krineon promotes a finding only when the retained evidence proves all of these
conditions:

- The tested source and runtime artifacts are pinned and hashed.
- An attacker controls the input at the real ingress.
- Every conditional between ingress and impact has a concrete, verified
  outcome.
- The chain runs against a supported release or production-equivalent build.
- The proof uses a harmless real terminal instead of a synthetic callback.
- For source/framework campaigns, the result does not depend on an
  application-authored unsafe sink. In the web profile, the application's own
  broken check or unsafe sink can be the defect.
- The positive case differs from the negative control only in the disputed
  condition.
- A different agent reproduces the result from the retained artifacts.
- The reviewer challenges both a hypothesis assumption and a possible observer
  failure using a different machine-checked assertion.
- The report states every deployment and attacker precondition.

Development servers, debug-only behavior, prose-only reasoning, and manually
asserted success values cannot pass the reportable gate.

State-changing web tasks declare durable resource leases for identity/session
refresh, owned objects, workflow instances, cache namespaces, browser profiles,
and receiver/callback correlation. Shared reads may coexist. Mutations are
serialized. A timeout, lost worker, or unverified cleanup blocks the affected
namespace until a coordinator records authoritative recovery evidence; a new
worker cannot infer recovery from lease expiry alone.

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
- [Orchestration and independent replay](references/orchestration.md)
- [Evidence gates](references/evidence-gates.md)
- [Semantic hypothesis experiments](references/semantic-experiments.md)
- [Semantic intermediate representation](references/semantic-ir.md)
- [Campaign architecture, evidence, review, and session intelligence](references/campaign-intelligence.md)
- [Event-driven swarm control, trust, routing, cleanup, and OOB verification](references/swarm-control.md)
- [REA shipped-artifact reverse-engineering evidence](references/rea.md)
- [Burp Suite MCP integration](references/burp-mcp.md)
- [Runtime fingerprint disagreements](references/fingerprint-disagreement.md)
- [Capability-conditioned lane activation](references/capability-lane-activation.md)
- [Runtime feedback loop](references/runtime-feedback.md)
- [Execution-boundary and typed chain reasoning](references/chain-reasoning.md)
- [Explicit and implicit state-machine analysis](references/state-machine-analysis.md)
- [Held-out multi-stage evaluation](references/multistage-evaluation.md)
- [Chrome and V8 campaigns](references/chrome-v8.md)
- [workerd native lifetime research](references/workerd-native.md)
- [Safety rules](references/safety.md)
