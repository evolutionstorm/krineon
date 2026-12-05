# Compiler-backed extraction and boundary solving

Krineon's primary source extractors use Tree-sitter grammars supplied by
`tree-sitter-language-pack`. The state-machine inventory records an explicit
`degradedLexicalFiles` entry when a grammar is unavailable; lexical output must
not be presented as AST-derived evidence.

`state_machine_inventory.py extract` identifies enum members, assignments,
state-mutating methods, enclosing type ownership, dominating syntax guards,
and switch or match arms. A field does not need to contain `state`, `status`,
or a similar substring. The emitted rows remain source candidates and do not
claim reachability or an invariant failure.

`workerd_lifetime_analysis.py` builds a bounded C++ call and continuation
graph. It follows two through six in-checkout callees to V8 reentry sites,
records `kj::Promise<T>::then()` lambda captures, and distinguishes
`kj::Own<T>`/`jsg::Ref<T>` transfers from raw-reference captures. Virtual
dispatch and unresolved external calls remain explicit unknowns. Confirm or
refute emitted candidates with `workerd_lifetime_oracle.py`.

The framework and web-artifact passes parse JavaScript, TypeScript, and TSX
with Tree-sitter. They resolve static import/export edges across the entire
acquired artifact set before classifying custom API clients, tRPC hooks,
GraphQL hooks, and `$ACTION_` Server Action bindings. Dynamic module identity
still requires a manifest or runtime witness.

## Lift a CPG path into Z3

Export a reviewed slice from `cpg_query_service.py`, then add compiler-visible
variable sorts, the target condition, and the downstream safety invariant. A
minimal witness is:

```json
{
  "variables": [
    {"name": "length", "sort": "(_ BitVec 32)"},
    {"name": "allocated", "sort": "(_ BitVec 32)"}
  ],
  "dominatingGuards": [{"code": "if (length > 0)"}],
  "targetCondition": "length <= 4294967295",
  "safetyInvariant": "allocated >= length",
  "paths": [["decode", "allocate", "copy"]]
}
```

Run:

```bash
python scripts/cpg_to_smt.py path-witness.json --output boundary-queries.json
```

The output contains separate reachability and invariant-break queries. `sat`
is a concrete input candidate only. It is not runtime evidence or a security
finding.

`z3_boundary_solver.py` also accepts `Int`, `String`, bit-vectors of 8, 16, 32,
or 64 bits, and arrays over those sorts in `custom-smt` specifications.

## Read and disclosure primitives

Reality recipes may use `controlled-read` or `pointer-disclosure` positive
assertions. Both require a coordinator challenge planted in an allocation with
full identity and generation metadata. Matched controls use `no-memory-read`
or `no-pointer-disclosure`. `primitive_verifier.py` requires repeated fresh
processes and distinct challenges before producing a verified manifest.

Chrome/V8 build provenance supports `asan`, `ubsan`, `tsan`, and `msan` roles.
Each role checks the corresponding GN setting, effective compiler command,
runtime symbols, and sanitizer runtime probe.
