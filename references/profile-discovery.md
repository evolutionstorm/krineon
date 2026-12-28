# Profile Card: Hunting, Library Harnesses & Semantic Discovery

`K` stands for `scripts/krineon --compact --campaign "$C"`.

## `hunt`: coverage-guided fuzzing

`K hunt --spec-id ID [--oracle ubsan-fault] [--budget-minutes 10] [--max-rounds 5] [--max-len BYTES] [--workers N] [--engine auto|libfuzzer|afl]`

- Runs the target's own `buildCommand` behind compiler shims, so make/CMake builds, several `main()` functions, `exit()` and C++ work. If that fails it compiles all sources, then falls back to a few blind mutations.
- `hunt --source SRC` runs prepass, then fuzzes every registered target that pins `SRC`. With none registered it returns `"fuzzed": false`.
- C and C++ run in libFuzzer and, where AFL++ is installed, also in AFL++, which starts a fresh process per input. Both share one corpus. `aflNote` says why AFL++ did not run.
- Go modules run their own `FuzzXxx` functions, generated function targets, and exported struct method-sequence targets (with race detection for concurrent code and package-level state). A panic or failed check becomes a lead under `leads`, not a verdict. Fuzzing goes on behind a known panic.
- Rust crates run their `cargo-fuzz` targets and generated ones, built with AddressSanitizer and overflow checks, including two-slot object harnesses covering `&Self`, consuming `self`, returned child handles, and `# Panics` methods. Panics and memory faults become leads. This needs `cargo-fuzz`, a nightly toolchain, and `libfuzzer-sys` 0.4 in the local cargo cache. Nothing is downloaded.
- Inputs that take seconds or gigabytes become `fuzz-slow-input` and `fuzz-memory-heavy-input` leads. Each is run again on its own first, with structured scaling for JSON/XML and `-parallel=1` for Go. Check which size limit stands in front of the parser, then prove the effect with `web-dos` or `web-cost-amplification`.
- **Read `degraded` and `warnings` before trusting an empty result.** Rounds also report `buildStrategy`, `executions` and `otherArtifacts` (timeouts, OOMs, faults of another oracle).
- The budget counts input search only, not builds or verification. The corpus is kept for later hunts.
- A crash that does not repeat every time is retried as 2 of 20 runs.
- For C and C++, coverage guidance needs Linux, clang and stdin/file ingress. Boundary oracles and other languages use the mutation fallback.

## `harness`: fuzz a C library through its public header

`K harness --source SRC --revision REV --header include/foo.h [--function foo_parse] [--prepare "./configure && make libfoo.a" --link-arg=libfoo.a] [--cflag=-DX=1] [--sanitizer address|undefined|memory|thread]`

- Registers one `lib-<header>-<function>` target per function whose parameters it understands (supports C and C++ headers): input buffers, strings, output buffers, integers (passed as 0), and handles with a constructor or `*_init`. Returned handles are read through `f(const T *)` accessors and then freed.
- `lib-<header>-sequence-<type>` targets call several functions on the same objects in an order the input picks, and `lib-<header>-graph-<parent>-<child>` targets keep parent and child handles live independently to surface dangling views and rollback UAFs.
- A `-wide` twin also picks the integers, sends buffers of up to 65,535 bytes and passes one object twice. It breaks more rules of the library, so read its crashes with more doubt.
- Everything else is listed in `skipped` with a reason, including harnesses that already fail on trivial input.
- Proofs are `harness-only`. Check the listed `assumptions` and show that a real caller can pass the input.

## Semantic discovery: leads, never verdicts

| Command | Finds | Limits |
|---|---|---|
| `K mine-invariants --source SRC` | Functions that skip a guard most callers run first, or ignore a result most callers check | Name-based and per function: a check inside a caller or framework looks missing |
| `K variants --source SRC [--pattern P7] [--sink FN] [--like FILE:LINE]` | Places where one of 15 known root causes could recur, call paths that skip an identity check, checks of one object followed by the use of another, or of a parent followed by a child that nothing ties to it (`otherObject`), siblings of a known bug ([guide](variant-patterns.md)) | Text-based: a renamed helper or a control outside the repository looks missing |
| `K differential --spec-id A --spec-id B [--compare status] [--seed-file F]` | Minimized inputs on which stdin/file targets or live `http-server` pairs disagree (or `--spec-id A --opt-diff` for `-O0` vs `-O2`). Tries repeated JSON keys, unusual numbers, look-alike letters, nested JWT/Base64/gzip/zlib/URL/multipart encodings, paths and line endings | A disagreement matters only if two components in one deployment disagree |
| `K explore-flow --spec-id SHOP --flow flow.json` | HTTP flow steps that can be skipped, reordered, repeated, overlapped (`step-races`, `steps-interfere`) or sent by another user (`actor-not-enforced`), reads showing half-finished state (`dirty-read`), cross-visitor leaks and silent concurrent state corruption (`visitor-data-leak`, `concurrent-visitor-corruption`), and cross-visitor read/write IDORs including header-carried IDs (`foreign-object-read`, `foreign-object-write`) | Needs a `git-build` target with `http-server` ingress ([web](profile-web.md)) |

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
