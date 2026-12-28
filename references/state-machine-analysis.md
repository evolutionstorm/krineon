# State-machine analysis

Many logic and lifetime bugs are a state that should be unreachable, or a step that runs in the wrong state. This guide
says how to find them. It applies to web applications, protocols, libraries, compilers and services.

## 1. Write the machine down

Start from `assets/state-machine-inventory.template.json` and add one entry under `machines` per object that has a life:
order, session, upload, invitation, connection, buffer, job. Record for each:

- its states, and what puts it in and out of each one;
- the transitions, who may trigger them, and the check that guards each one;
- what must always hold, and where the source says so;
- what a retry, a timeout or a failure halfway leaves behind;
- shared state and the lock or transaction that protects it;
- what you could not determine.

Look for machines nobody named: ownership and release of memory, start and shutdown, retries, caches, parsers with modes,
login and role changes, queues and callbacks, compiler tiers.

Useful searches: `K search --source "$RO_SRC" --pattern "status|state|phase|step"`, enum definitions, and writes to the same
field in several files. A match is a place to read. It proves no transition.

## 2. Ask the questions that find bugs

- Can a transition run twice? Out of order? After cancel, close or free?
- Does every path to a state run the same check? `K mine-invariants` and `K variants --sink FUNCTION` list paths that do not.
- What if two transitions overlap, or one fails after its first write?
- Is the check about the same object, version and user as the action?

## 3. Test it

| Machine | Command | Proof |
|---|---|---|
| HTTP flow | `K explore-flow`: skips, reorders, repeats, overlaps, adds `rivals`, switches users, and reuses the IDs of another visitor. Capture the IDs and use `{phase}` in the first step of each user | the web oracle that fits the effect |
| A limit or single use | `limitCheck` in a witness | `web-limit-bypass` |
| C library object | `K harness`: the `sequence-` targets call functions in fuzzed order, the `-wide` ones with fuzzed integers too | `asan-fault`, tier `harness-only` |
| Protocol or file parser | `K hunt` with a target that reads a whole session from stdin | the sanitizer oracles |
| Several components | `K chain verify` | every link shown necessary |

A combination that looks possible on paper is not reachable until a run shows it. Keep the history it needs: earlier
steps, retries and timing.

## 4. Record it

Keep the file with the campaign notes. For each machine say what was tested and what is still open. An unknown transition
is an open question for the ledger, not a clean cell.
