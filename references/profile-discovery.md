# Profile Card: Hunting, Library Harnesses & Semantic Discovery

`K` stands for `scripts/krineon --compact --campaign "$C"`.

## `hunt`: coverage-guided fuzzing

`K hunt --spec-id ID [--oracle ubsan-fault] [--budget-minutes 10] [--max-rounds 5] [--max-len BYTES] [--workers N] [--engine auto|libfuzzer|afl]`

- Runs the target's own `buildCommand` behind compiler shims, so make/CMake builds, several `main()` functions, `exit()` and C++ work. If that fails it compiles all sources, then falls back to a few blind mutations.
- `hunt --source SRC` runs prepass, then fuzzes every registered target that pins `SRC`. With none registered it returns `"fuzzed": false`.
- C and C++ run in libFuzzer and, where AFL++ is installed, also in AFL++, which starts a fresh process per input. Both share one corpus. Krineon seeds round 1 with Tree-sitter AST per-function SMT guard solving (compound byte, switch-case, multi-byte integer/endian, arithmetic, and CRC32/Adler32 checks), preserves both SanCov 8-bit edge counters and `trace-cmp`/`memcmp` TORC value-profile events across `fork()` via shared memory when persistent drift enables fork-isolation (while prioritizing AFL++), builds SymCC and `llvm-cov` frontier profilers through `spec.build_command` compiler shims (supporting base64 `harness` targets and multi-directory CMake/Make builds), and exports exact `llvm-cov` coverage-frontier blockers (`coverage-frontier-blocker`) into the DAG for reasoning subagents. `aflNote` says why AFL++ did not run.
- Go modules run their own `FuzzXxx` functions, generated function targets, and exported struct method-sequence targets (including mutators like `Write`/`Delete`/`Load`, constructor-fed steppers, and `-race` for concurrent code). A panic or failed check becomes a lead under `leads`, not a verdict.
- Rust crates run their `cargo-fuzz` targets and generated ones, built with AddressSanitizer and overflow checks, including cross-file two-slot object harnesses (`deep_methods` and `catch_unwind`-wrapped `deep_methods_panics`), 2-thread `Arc + Barrier` `threaded_methods` targets (preferring `--sanitizer=thread` with ASan fallback), Miri unit & discovered-corpus replay across both raw-slice and `Unstructured` stateful harnesses (`rust-miri-ub` / `rust-miri-corpus-ub`), and durable source-rebuilding (`cargo fuzz build`) `harness-only` ProofKernel verdict specs for post-hunt `verify`/`repair`. This needs `cargo-fuzz`, a nightly toolchain, and `libfuzzer-sys` 0.4 in the local cargo cache. Nothing is downloaded.
- Inputs that take seconds or gigabytes become `fuzz-slow-input` and `fuzz-memory-heavy-input` leads. Each is run again on its own first, with structured scaling for JSON/XML and `-parallel=1` for Go. Check which size limit stands in front of the parser, then prove the effect with `web-dos` or `web-cost-amplification`.
- **Read `degraded` and `warnings` before trusting an empty result.** Rounds also report `buildStrategy`, `executions` and `otherArtifacts` (timeouts, OOMs, faults of another oracle).
- The budget counts input search only, not builds or verification. The corpus is kept for later hunts.
- A crash that does not repeat every time is retried as 2 of 20 runs.
- For C and C++, coverage guidance needs Linux, clang and stdin/file ingress. Boundary oracles and other languages use the mutation fallback.

## `harness`: fuzz a C or C++ library through its public header

`K harness --source SRC --revision REV --header include/foo.h [--function foo_parse] [--prepare "./configure && make libfoo.a" --link-arg=libfoo.a] [--cflag=-DX=1] [--sanitizer address|undefined|memory|thread] [--fault-inject] [--threaded]`

- Registers one `lib-<header>-<function>` target per function whose parameters it understands (supports C headers, C++ `extern "C"`, and public C++ classes—including static `Create()` factories, inherited methods, and returned `std::string_view`/child objects—as `lib-<header>-cpp-<Class>`).
- `lib-<header>-sequence-<type>` targets call functions on live objects in fuzzed order (synthesizing fuzzer-driven re-entrant callbacks for function-pointer parameters), and `lib-<header>-graph-<parent>-to-<child>` targets track 2-tier and 3-tier (`Parent -> Child -> Grandchild`) lifetimes with explicit Tier-2 destroy ops and per-tier callbacks while retiring borrowed children on parent free.
- `--fault-inject` adds `-fault` targets linked with ASan+UBSan, `-Wl,--wrap=malloc/calloc/realloc/posix_memalign/aligned_alloc/valloc`, and C++ `operator new`/`nothrow` (including C++17 `std::align_val_t` over-aligned overloads) with a 16-bit allocation horizon (1..65,535), 8-bit cascading failure masks, and per-call `try/catch (const std::bad_alloc&)` to expose NULL dereferences and rollback UAFs on OOM paths.
- `--threaded` (or `--sanitizer thread`) emits 2-thread TSan barrier harnesses (`threaded-*` / `cpp-threaded-*`, supporting parameterized C++ constructors and factories) that execute concurrent operations on one shared handle/object and confirm data races via out-of-band `TSAN_OPTIONS` ProofKernel logs.
- A `-wide` twin also picks the integers, sends buffers of up to 65,535 bytes and passes one object twice. It breaks more rules of the library, so read its crashes with more doubt.
- Everything else is listed in `skipped` with a reason, including harnesses that already fail on trivial input.
- Proofs are `harness-only`. Check the listed `assumptions` and show that a real caller can pass the input.

## Semantic discovery: leads, never verdicts

| Command | Finds | Limits |
|---|---|---|
| `K mine-invariants --source SRC` | Functions that skip a guard most callers run first, or ignore a result most callers check | Name-based and per function: a check inside a caller or framework looks missing |
| `K variants --source SRC [--pattern P7] [--sink FN] [--like FILE:LINE]` | 15 root-cause patterns, multi-line semantic checks (`semanticChecks`: SQL OR/AND precedence, ORM filter-object injection, SAML XSW, OAuth PKCE downgrade, float ledger rounding, static AEAD nonces / CBC padding oracles), unchecked call paths, and Tree-sitter AST-backed inter-procedural object-hierarchy IDORs (`otherObject`, multi-hop fixpoint return-value taint, keyword/option-bag DTOs, OPA/Cedar/DB-RLS/typestate guards, HOF callbacks, cross-file router mounts, and unified prepass/CPG points-to & dataflow slices) ([guide](variant-patterns.md)) | Static leads: external runtime policy engines still require dynamic confirmation |
| `K differential --spec-id A --spec-id B [--compare status] [--pipeline] [--protocol ws\|h2] [--evolve-seconds S] [--seed-file F]` | Minimized inputs on which stdin/file targets or live `http-server` pairs disagree, `--pipeline` serial `Proxy -> Upstream` auth/normalization/keep-alive framing desyncs, compositional evolutionary `--protocol ws\|h2` frame/HPACK/deflate differentials, or `--spec-id A --opt-diff` (`-O0` vs `-O2`). Peels nested codecs up to depth 3 and binary schemas (Protobuf, ASN.1 DER/BER, CBOR maps/arrays, CRC32-valid PNG/ZIP, GraphQL) | A disagreement matters only if two components in one deployment disagree |
| `K explore-flow --spec-id SHOP [--flow flow.json \| --auto --source SRC]` | Synthesizes Bearer/Cookie flows, destructive/revoke `rivals`, and financial/quota conservation invariants from OpenAPI schemas or routes (`--auto`) or replays `flow.json` (plus async second-order polling, state-hash-guided lifecycle loops, and metamorphic state-drift checks with ProofKernel `web-interference` witnesses) | Needs a `git-build` target with `http-server` ingress ([web](profile-web.md)) |

`flow.json` lists 2 to 10 requests and ends with the goal. Mark harmless steps `"optional": true`.
`"as": "bob"` gives a step to a second user with own cookies and captures. `{phase}` is a fresh name in every replay:

```json
{"steps": [
  {"name": "cart", "method": "POST", "path": "/cart", "json": {}, "capture": {"order": "\"order\": \"(\\w+)\""}},
  {"name": "pay", "method": "POST", "path": "/pay", "json": {"order": "{order}"}},
  {"name": "ship", "method": "POST", "path": "/ship", "json": {"order": "{order}"}}
]}
```

`"rivals"` takes up to 6 more requests that are not part of the normal use, such as a refund or an address change. Each one is
overlapped with every step. A result counts when no order of the same requests, one after another, gives it.

A finding where only numbers differ (`changedValues`) has a lower priority: read whether the number matters.

## Intermittent bugs

`K verify ... --repetitions 20 --min-violations 3` confirms when at least 3 of 20 runs trigger and records the rate. The benign baseline runs equally often and must stay clean, and a patch must survive enough runs to exclude the observed rate with 99% confidence.
