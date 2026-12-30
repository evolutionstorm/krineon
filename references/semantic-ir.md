# Reading a security path in source

Six questions to answer for every path from input to effect, and the tools that help. The tools produce facts and guesses
about source. None of them produces a finding.

1. Which value that the attacker controls reaches the effect?
2. What changes that value on the way: decoding, normalizing, casting, copying?
3. Which check is meant to stop it, and does it run on every path?
4. Can the value, the object or an alias change after the check?
5. Do the check and the effect mean the same resource?
6. Are user, process, object and its lifetime still the same at the effect?

"Unknown" is a valid answer. It becomes the next experiment.

| Need | Command | Limit |
|---|---|---|
| Call paths into a function, with their checks | `variants --sink NAME` | by name; `namesNotFollowed` lists names it could not resolve |
| A guard that is there but may not cover the case | `variants`, field `guardedLeads` | text match |
| Writes that another component loads | `compose` | `ingressEvidence` says if a call path was found |
| Callers, slices and guards from a property graph | `scripts/cpg_query_service.py` with a [CPG export](aisec-cpg.md) | dynamic calls missing |
| Pointer, taint and call graphs | `scripts/language_analysis_adapter.py` ([guide](language-analysis.md)) | needs a build or models |
| Values that satisfy a condition | `scripts/z3_boundary_solver.py` | your formula, not the program |

Run a standalone helper script directly, e.g. `python3 scripts/z3_boundary_solver.py --help`.

A static path is worth recording when you can quote each step with file and line. Record it with `record-lead --fact ...
--assumption ...`, and put every unanswered question in an `--assumption`.
