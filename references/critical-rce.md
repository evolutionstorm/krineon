# First-principles Critical/RCE campaigns

This promotion contract applies to source, native, browser-engine, and sandbox
profiles. The separately authorized `web-app` profile may also promote a
complete, independently reproduced, program-eligible High-severity finding
under the stricter web finding gate described in
[web application campaigns](web-app.md).

## Mission

Krineon exists to assemble and prove a complete Critical/RCE chain from the
code under review. A useful result connects:

```text
attacker-controlled public ingress
  -> violated invariant or memory-safety defect
  -> useful read/write/call/load/authority primitive
  -> attacker acquisition of every required coordinate
  -> stock or supported execution boundary
  -> bounded real command or program-defined Critical impact
```

A parser discrepancy, unique minimized stack, assertion, memory corruption,
module-selection primitive, or command gadget is not a filing by itself. It is
still a first-class internal research result. Retain it in the lead registry,
rank it by reproducible evidence rather than promised impact, and assign the
next falsification or composition experiment. Never require an agent to invent
a complete chain before the queue will preserve or advance its observation.

## First-principles discovery boundary

During discovery and chain construction, analyze only the pinned target tree,
its checked-in generated artifacts, its dependency lock, and behavior produced
by builds of that exact revision. Do not use:

- changelogs, release notes, advisories, CVEs, or issue trackers as lead lists;
- `git log`, `git blame`, historical commits, commit messages, or security PRs;
- source diffs against earlier, later, fixed, canary, or patched revisions;
- internet searches intended to reveal patched code or prior vulnerability
  locations; or
- known PoCs as templates for locating defects in the target.

This restriction applies to vulnerability discovery. Ordinary worktree diffs
used to review Krineon's own files are unrelated. If filing-day scope or
duplicate checks are required after the chain is independently confirmed, keep
them outside discovery, record them separately, and do not let them substitute
for source-derived evidence.

The target revision's own tests, assertions, invariant comments, fuzz targets,
and fixtures are explicitly permitted discovery oracles. They state what the
current code believes should hold. Reading them is not history mining. Using a
later regression test, fix commit, or issue to locate a defect remains
prohibited.

## Aggressive multi-agent operation

Use the runtime's safe concurrency limit continuously after setup. Give every
worker one independent source question and one evidence contract. Keep the
coordinator synthesizing rather than duplicating a worker. As soon as a worker
finishes or blocks, claim the next dependency-ready task or create a focused
task for a missing chain link.

Run complementary agents in parallel for:

- public ingress and attacker authority;
- backward reachability from execution and native sinks;
- memory, ownership, lifetime, and numeric invariants;
- parser, serializer, and representation disagreement;
- capabilities, manifests, module loading, and callback authority;
- compositional control-plane graphs (`krineon compose`: service/systemd/proxy
  authority, list-based subprocess option/destination injection without `--`,
  IPC authority transitions, persistent writer-to-privileged-consumer pairs,
  and lifecycle reload/restart activation — see [profile-control-plane.md](profile-control-plane.md)); and
- deep protocol/logic blindspot & four-lens review ([profile-protocol-audit.md](profile-protocol-audit.md):
  hostile-committer backdoor framing, small-batch aviation readback,
  three-orientation "try to make it worse" review, `krineon blindspots`
  coverage/drift diff, and positive-control calibrated `repair` variant sweeps).

Then rotate agents into composition, acquisition, primitive escalation,
stock-deployment replay, controls, and falsification. Do not assign the
originator to independent replay. Do not spend concurrency on overlapping
keyword searches or on lower-severity report drafting.

## Promotion bar

Promote a chain only when evidence establishes all of these:

1. The input is controlled by the stated attacker through a realistic public
   interface.
2. The defect is in the target or an exact dependency the supported target
   ships or invokes through the demonstrated path, not an application-authored
   unsafe callback or unrelated vulnerable downstream system. Root-cause and
   bounty-scope ownership remain explicit.
3. After ordinary supported setup, untrusted input can establish the hazardous
   state required by the primitive. Application code does not have to detach,
   free, invalidate, corrupt, or misuse an object first, and the operator does
   not have to disable a safety boundary. Control of bytes written after an
   application-created lifetime violation is not trigger sufficiency.
4. The proof's application behavior complies with the combined current API
   contract, including reuse, ownership, lifetime, and sequencing rules, and a
   named target-owned security promise is violated.
5. Every identifier, address, timing fact, build value, and carrier is publicly
   obtainable, deterministic, or measured with a bounded acquisition method.
6. The primary result works in an unmodified stock or supported build without
   debugger mutation, forced sleeps, direct heap edits, hidden harness state,
   or a test-only hook.
7. The terminal is reproduced through a supported production-equivalent or
   release entrypoint. A development server, development build, hot-reload
   path, test server, fixture server, preview-only runtime, or debug-only path
   cannot support a finding, and any finding that impacts only a development
   server or requires a user to clone or download untrusted code/repositories
   is unconditionally rejected.
8. The terminal is bounded real execution such as `id`, `whoami`, `uname`, or a
   timestamp, or another concrete impact the program explicitly rates Critical.
9. Baseline, enforcing negative, and positive cases isolate the root cause.
10. Race, allocator, ASLR, or retry dependence has an `N/M` fresh-process rate.
11. A different worker reproduces the chain from clean source and public inputs
    and resolves the strongest same-process self-harm, intended-behavior, or
    application-created-boundary interpretation.

If any link is missing, record the exact blocker and schedule focused
experiments. If evidence disproves a link, preserve that result and explore a
different source-derived path. If only lower-severity or denial-of-service
impact survives, do not create a bounty report.

This promotion bar applies only to candidate findings and reports. It does not
control whether a minimized stack, invariant break, or verified primitive is
retained or receives another research task.

## Empirical search bar

Do not claim that a profile or lane is effective because its instructions sound
comprehensive. Freeze a local corpus and evaluator-held target-owned oracles,
then measure time to first rediscovery and recall as described in
[rediscovery-benchmark.md](rediscovery-benchmark.md). Until a number exists, new lanes are
unmeasured documentation and must be labelled that way in launch plans.

## Safe terminal

Validate only in a disposable owned environment. Prefer a single bounded
command whose stdout proves execution in the target process. Do not read real
secrets, contact third parties, persist access, move funds, weaken unrelated
controls, or degrade shared services. Stop when the execution boundary and
claimed privileges are demonstrated.
