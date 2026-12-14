# Profile Card: Protocol, Cryptography & Deep Logic Audits

Use this profile alongside Krineon's Proof Kernel when auditing consensus
protocols, cryptographic primitives, proof systems, state machines, parsers, or
high-stakes logic invariants where critical flaws do not manifest as simple
memory crashes.

## Core Principle: Context Transparency

Bugs surface when the **code evidence** and the **violated security property**
are in the same working context. Start from one tightly scoped **Main Security
Property** (what must hold, what is in scope, what is out of scope) and examine
the same target through **four distinct cognitive postures** — interleaving
them rather than exhausting one lens first:

1. **Positive Proof (`sub-property` lens):** Construct a step-by-step argument
   that each sub-property holds; every step that refuses to close is a lead.
2. **Adversarial Hunt (`failure-mode` lens):** Negate every spec rule and code
   guard (*missing / subtly buggy / circumventable*) and apply **hostile
   committer backdoor framing**: *"What minimal malicious patch could break
   this property and survive code review?"*
3. **Design & Spec Soundness (`spec` lens):** Audit normative rules, transcript
   absorption, domain separation, canonicality, and spec-silence drift across
   parallel implementations.
4. **No-Hypothesis Careful Read (`code-location` lens):** Read small, coherent
   code clusters (1–3 functions/primitives sharing context) without a fixed bug
   template to catch novel failure classes nobody enumerated.

## Coordinator & Worker Hygiene

- **Small focused batches (1–3 items, max 4):** Depth per item beats broad
  shallow scans. Never bundle unrelated subsystems just to clear a queue.
- **Aviation-style per-leaf readback:** Label each assigned item (`A`, `B`,
  `C`) with its exact description; require the worker to echo each label +
  description before marking coverage complete. Never allow umbrella ticks.
- **Fresh-context anti-anchoring:** Never dispatch with *"verify and tick"* or
  *"mostly anchored by prior finding X"* framing.
- **Honest deferral over false completion:** Deferring an oversized batch with
  a tighter scope hint is a first-class re-batching signal, never a failure.

## Three-Orientation Adversarial Review & Variant Calibration

When reviewing any lead, conditional finding, or `harness-only` proof, apply
all three orientations in parallel:

1. **Try to invalidate:** Check upstream guards, externally enforced invariants,
   and false-positive patterns (test-only code, already-compromised actor).
2. **Try to make it worse:** Test every stronger in-scope adversary class,
   chase comments calling downstream checks *"redundant because of X"*, and
   escalate `Info`/`conditional` leads if a current attack path exists.
3. **Find related bugs & calibrate sweeps:** Run `krineon repair` or a root-cause
   variant sweep with a blind positive-control check (`calibrationPassed: true`
   on the original bug site) before trusting zero-sibling results.

## Post-Hoc Log Recovery, Blindspot Diff & Proof Kernel Confirmation

1. **Recover buried near-misses:** Walk worker rejection dossiers (`Notes`,
   `Deferred`, `Out-of-scope`) and record fragility hints via `record-lead`
   with `--fact`, `--assumption`, and `--control` so adversarial review can
   escalate any currently exploitable near-miss.
2. **Run mechanical blindspot diff:**
   ```sh
   scripts/krineon --compact --campaign "$C" blindspots --source "$RO_SRC"
   ```
   Review `zeroCoveragePackages`, `asymmetry` (oracle & proof-tier gaps),
   `unverifiedCompleteChains`, and `versionDrift` (multi-version security deps).
3. **Confirm via Proof Kernel:** Never promote prose reasoning alone — confirm
   exploitable violations via `krineon verify` (`native-integrity-bypass`,
   `native-path-escape`, `native-command-exec`, `asan-fault`, etc.) and verify
   fix diffs with `krineon repair`.
