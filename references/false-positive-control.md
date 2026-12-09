# False-positive control

Krineon treats a plausible explanation as a hypothesis, not a vulnerability.
No process can guarantee that a report is absolutely free of error, but Krineon
refuses candidate promotion until the claim survives a mechanical path audit
and independent human review.

## Required proof derivation & verification

Krineon replaced prose checklists and self-attested path-proof scripts with the
hermetic Proof Kernel (`krineon/kernel/`) backed by the single CAS + 4-table
DAG store (`store/krineon.db`):

```bash
scripts/krineon --compact --campaign "$CAMPAIGN" register-target --spec-json target-spec.json --verify-baseline
scripts/krineon --compact --campaign "$CAMPAIGN" verify \
  --spec-id "$SPEC_ID" --oracle "$ORACLE" --witness "$WITNESS" [--patch fix.patch]
```

Every promoted finding must satisfy:

1. An immutable `TargetSpec` pinned inside the Verifier registry with an exact
   revision, stock ingress, and benign baseline.
2. Differential verification: benign baseline PASSES, `WitnessBlob` triggers
   the fixed out-of-band `OracleId` across `N` fresh-nonce isolated runs, and
   any optional `PatchBlob` passes confined diff application, witness
   elimination, and pinned upstream tests.
3. Mechanical exclusions: findings requiring a user to clone/download untrusted
   code or impacting only a development server are unconditionally refuted.
4. Non-waivable `PolicySignOff` confirming scope and severity after
   `VerdictStatus.CONFIRMED`.
5. Structured unverified or conditional findings stay recorded via
   `scripts/krineon record-lead` and are never promoted to confirmed verdicts or
   SARIF findings.

## Reviewer procedure

The reviewer must independently re-derive the claim in this order:

1. Start at the stated public entry point and follow only edges supported by
   the pinned source.
2. At every branch, switch, exception edge, early return, permission check,
   parser state, feature gate, and platform gate, try to force the opposite
   outcome. Record the exact input or state that produces the claimed outcome.
3. Confirm that the value leaving each step is the value consumed by the next;
   reject name similarity, type similarity, or inferred aliasing as proof.
4. Search for sanitization, copying, canonicalization, revalidation, lifetime
   changes, privilege changes, and error handling between steps.
5. Replay the negative controls and look for any observation that contradicts
   attacker control, reachability, deployment feasibility, or impact.
6. Separate control of the final bytes from control of the failure condition.
   Identify who creates every detached, freed, invalidated, stale, corrupted,
   or policy-sensitive state. If application or operator code must create that
   state before ordinary attacker input has an effect, treat the result as a
   correctness lead until a target-owned security promise proves otherwise.
7. Read the current API contract and its examples from the tested revision.
   State the strongest case that the application violated a documented reuse,
   ownership, lifetime, or sequencing rule. Do not treat two individually
   documented API calls as a safe composition without checking their combined
   contract.
8. Resolve every contradiction with retained evidence. If resolution requires
   “likely,” “normally,” “should,” an undocumented configuration, or an
   unobserved state, record a blocker and fail the audit.

Independent replay remains separately required for reportable promotion. The
path proof establishes internal consistency and complete branch reasoning; it
does not replace reproduction on the stock supported target.
