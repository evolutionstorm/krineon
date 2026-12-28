# Experiments for logic bugs

A fuzzer notices crashes. A logic bug needs a rule, and an experiment that shows the rule broken. This guide turns a
suspicion into a small experiment with a clear result.

## Write the rule first

> The check and the action must agree on **who** asks, **which object** is meant and **which state** it is in.

For one boundary, write down:

- what the attacker controls, and where it enters;
- every check, and whether it runs on all paths to the action;
- how the value changes between the check and the action;
- the innocent explanations: a public page, an alias, a cache, a documented exception.

## Three requests

| Role | Expected |
|---|---|
| Baseline: an allowed user does it | works |
| Control: the attacker does it plainly | refused |
| Variant: the attacker changes **one** thing | refused, if the rule holds |

If the control is not refused, there is no boundary here, so find another rule. If the variant works, check that it reached
the same object and not a page that only looks similar.

## Run it

- **Flow with several steps:** describe one normal use and run `explore-flow`. It makes the variants for you: skipped, reordered,
  repeated, overlapping and sent by another user. Each finding contains the replayed requests.
- **Path, encoding or header variants:** write a witness with the three requests and `verify` with the oracle that fits the effect.
- **Two programs that must agree:** `differential`.
- **Limits and single use:** a `limitCheck` witness ([race conditions](bug-classes/race-condition.md)).

## After each result

- Refused: write down which explanation it rules out. Do not retry the same idea with a new name.
- Worked, but harmless alone: record it with `--produces`, and let `chain plan` look for what it opens.
- Unclear: change the observation, not the claim. Read state back as the owner.

Have someone else try to break a confirmed result: how could it be false, and how could the observation mislead? Record
the answer with `review --kind adversarial-falsification`.
