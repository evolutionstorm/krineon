# Measuring whether the search works

A long list of lanes says nothing about results. Measure how much Krineon finds, and how much it reports that is wrong.

## The built-in suite

`scripts/krineon --compact benchmark [--budget-seconds 8] [--output score.json]` runs seventeen cases. Each has a buggy and a
fixed twin, and one false confirmation fails the suite.

| Case | Bug | What discovery is given |
|---|---|---|
| `native-multifile` | overflow behind a file header | the target |
| `native-call-sequence` | use-after-free that needs three calls in order | the library header |
| `kernel-multifile-microvm` | kernel fault, with a simulated VM | the source tree |
| `web-multitenant` | one tenant reads another's record | declared paths and users |
| `web-race` | a gift card redeemed twice by overlapping requests | one normal use of the shop |
| `parser-disagreement` | two programs read a number differently | the two programs |
| `bug-chain` | a leaked key opens a build endpoint | five single primitives, three of them decoys |
| `deep-object-hierarchy` | 6-file interface-dispatched parent/child IDOR | the source tree |
| `parent-child-uaf` | stale child view after parent arena reset/re-decode | the library header |
| `nested-encoding-differential` | duplicate JSON role inside a base64url JWT payload | the two programs |
| `deep-passed-parent-idor` | parent ID passed through HOF callback (`withTx`) but ignored at leaf repo | the source tree |
| `russian-doll-codec-diff` | duplicate JSON role inside 2-layer `gzip(JSON({token: JWT}))` | the two programs + 1 gzip seed |
| `sql-precedence-and-protobuf-diff` | multi-line SQL `OR`/`AND` tenant bypass + Protobuf duplicate-field wire diff | source tree + two programs |
| `oom-rollback-uaf` | rollback UAF after failed second `malloc` under persistent libFuzzer | the library header (`--fault-inject`) |
| `return-taint-and-protocol-diff` | cross-file router mount + upward return-value IDOR + WebSocket framing diff | source tree + two servers |
| `multihop-return-taint-and-cpp-oom` | 3-hop fixpoint return-taint + option-bag + OPA check & C++ `operator new` OOM rollback UAF | source tree + C++ header (`--fault-inject`) |
| `pipeline-desync-and-tsan-race` | serial `Proxy -> Upstream` path desync + 2-thread native TSan data race | two servers + C header (`--threaded`) |

These are small programs written for this test. Passing shows that the parts work together. It does not predict results on
a real project. `parser-disagreement`, `deep-object-hierarchy`, `nested-encoding-differential`, `deep-passed-parent-idor`, `russian-doll-codec-diff`, `sql-precedence-and-protobuf-diff`, `return-taint-and-protocol-diff`, `multihop-return-taint-and-cpp-oom`, and `pipeline-desync-and-tsan-race` combine leads or `harness-only` proofs; `native-call-sequence`, `parent-child-uaf`, and `oom-rollback-uaf` have tier `harness-only`.

## Your own corpus

1. Pick a project revision with bugs you can state precisely. Take them from its own tests, assertions or fuzz targets.
   Do not take them from advisories, fixes or changelogs if the run should count as blind.
2. Someone other than the searcher writes the list and keeps it outside the workspace. A process that can read the list is not blind.
3. `isolate-checkout` the revision, so history and documentation are gone.
4. Fix the budget before the run. Record the command, revision, machine and time.
5. Compare verdicts with the list: found, missed, and confirmed but wrong. Note the time to the first match.

Report failed runs too. One result holds for that revision, that budget and that machine. To judge a single change, such as
a new seed set, repeat the same run with and without it several times, because fuzzing results vary.
