# Compiler-backed extraction and boundary solving

`scripts/source_ast.py` reads source with Tree-sitter grammars from
`tree-sitter-language-pack`. The discovery commands (`compose`, `variants`,
`mine-invariants`) use a small text-based parser instead, so do not present their
output as compiler-derived evidence.

State machines, workerd lifetimes and framework builds have no extractor of their
own. They are read by hand with help from `variants`, `mine-invariants` and
`compose`: see [state machines](state-machine-analysis.md),
[workerd](workerd-native.md) and [frameworks](framework-analysis.md).

## Lift a CPG path into Z3

Take a reviewed slice from `cpg_query_service.py` and write down the variables, the
guards on the path and the condition that must hold. Then ask the solver for values
that pass the guards and break the condition. For a single operation, here a 32-bit
product that wraps to 16:

```bash
scripts/krineon tool z3_boundary_solver --kind mul-wrap --bits 32 --target 16 \
  --min-x 65536 --max-x 4294967295 --min-y 2 --max-y 65535 --output boundary.json
```

For your own formula, pass `--spec` with a `custom-smt` specification. `sat` means that
such values exist for your formula. Whether the program accepts them is shown only by
running it, so use the values as seeds for `hunt` or as a witness for `verify`.

`z3_boundary_solver.py` also accepts `Int`, `String`, bit-vectors of 8, 16, 32,
or 64 bits, and arrays over those sorts in `custom-smt` specifications.

## Read and disclosure primitives

There is no oracle for a controlled read or a pointer leak alone. In a chain, a step
shows one with `secret-disclosure` or `acquired-value` ([chains.md](chains.md)).
