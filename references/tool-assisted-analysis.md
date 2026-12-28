# Differential, first-principles tool assistance

Tools may nominate boundaries in one pinned tree. They do not create queue
entries merely because source text contains a suspicious name, operator, or
sink. A lead enters the queue only after two real consumers process the same
hashed input and Krineon records a disagreement plus an equal-observation
control.

## Discovery boundary

Do not use patch diffs, Git history, blame, changelogs, advisories, issue
trackers, or another revision to locate defects. Checked-in tests, assertions,
fuzz targets, invariant comments, and fixtures in the pinned revision are
allowed local oracles.

Trailmark, Tree-sitter, Joern, Fraunhofer AISEC CPG, SVF, PhASAR, Pysa, Infer,
Go call graphs, language frontends, and manual source reading may help identify
candidate pairs such as serializer versus decoder, validator versus executor,
interpreter versus optimizing tier,
parser versus re-parser, copy versus zero-copy consumer, synchronous versus
deferred path, or owner versus concurrent consumer.

The static pipeline invokes every installed compatible core analyzer:
Trailmark for structure and entry points, Joern and AISEC CPG for
property-graph construction, SVF and PhASAR for pinned LLVM modules, Pysa for
modelled Python taint, Infer for captured native or JVM builds, Go callgraph
for SSA-backed reachability, cppcheck for C/C++ diagnostics, and Z3 for
supplied source-bound constraints. An installed tool may be marked not
applicable only after the pipeline exercises its capability and records why the
target or current hypothesis does not fit. Missing specifications never permit
a fabricated model.

Their inventories and graphs remain researcher notes. The former syntax census
and bundled Joern queries were removed because they did not produce executable
differentials or improve the measured search vector.

The AISEC adapter retains the exact raw JSON export and a normalized summary of
DFG, EOG, CFG, CDG, AST, and call edges. It labels frontend maturity and records
that unresolved-call data flow may be inferred by default. Maintained frontends
can support a source hypothesis; incubating LLVM and experimental
TypeScript/JavaScript results remain hypothesis-only. Neither class enters the
lead queue without an executable runtime discriminator.

The language-analysis adapter retains the executable hash, source manifest,
exact command, working directory, raw output, generated artifacts, normalized
summary, and coverage gaps for SVF, PhASAR, Pysa, Infer, and Go call graphs.
LLVM results name one exact module and record whether build provenance is
complete. Pysa records model and search-path limitations. Infer requires a
reviewed argv build recipe. Go results preserve the selected approximation
algorithm. None of these artifacts creates a queue lead without an executable
runtime discriminator. Read [language-specific analysis](language-analysis.md).

For Next, React, and Node production builds, read
[framework-analysis.md](framework-analysis.md).

## Freeze one component first

Use `component_freeze.py` to build one bounded component with ASan, UBSan, and
frame pointers. The command records the exact source, compiler, command,
binary, corpus, and hashes:

```bash
python3 scripts/component_freeze.py \
  examples/frozen-component/component.json \
  CAMPAIGN/frozen/row-length
```

When the output is inside a campaign, the binary is added to the
coordinator-owned `frozenTargetArtifacts` set. Worker runtime claims may only
re-execute one of those frozen artifacts.

## Record an executable differential

Register both consumers as `git-build` targets that read stdin or a file, then:

```bash
scripts/krineon --compact --campaign "$C" differential --spec-id gateway --spec-id backend --seed-file sample.bin
```

Each input runs in a fresh process per target. The search keeps inputs that produce a new
combination of outcomes and shrinks every input on which the targets disagree. Use
`--compare status` when the outputs differ by design.

A disagreement is a lead. Explain the rule that is broken, how an attacker reaches it,
and that both components are used together in one deployment.

## Z3

Z3 may generate concrete inputs, but it does not discover target semantics. A
pipeline spec must cite an exact file, line range, expression, and extraction
method from the pinned checkout. `manual-transcription` remains labelled and
sets `implementationMatched: false`. Generic models may be retained with
`--allow-unbound-z3`, but they do not enter the target lead queue. Feed solver
outputs to both real consumers to obtain a differential witness.

## Measure tools

Do not defend a tool by its description. Run the same budget with and without it, several
times, and compare distinct verified results, distinct crashes and new coverage. If nothing
improves, stop using it for this target. `scripts/krineon benchmark` checks the built-in
engines ([rediscovery-benchmark.md](rediscovery-benchmark.md)).
