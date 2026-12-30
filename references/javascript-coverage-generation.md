# Coverage and inputs for JavaScript

`hunt` has no coverage guidance for JavaScript, so it falls back to blind mutation there. Two Node scripts fill part of the gap: one runs
a function on many inputs and reports new coverage, the other maps coverage back to source lines.

## Run one function many times

```bash
node scripts/js_persistent_worker.mjs --module ./dist/parser.js --export fuzz \
  --input-mode buffer [--reset-export reset] < inputs.jsonl > results.jsonl
```

- Each input line is `{"id": 1, "inputBase64": "..."}`. End with `{"id": 2, "command": "shutdown"}`.
- `--input-mode` is `buffer`, `text` or `json`. The module loads once and state stays between inputs unless you name a reset export.
- Each result has `status` (`ok` or `exception`), a hash of the result and `newNativeEdges`, the coverage this input added.
- `KRINEON_NATIVE_EDGE_FILE` stores the edges seen. `KRINEON_COVERAGE_INCLUDE_PREFIX` selects the files that count and defaults
  to the folder of the module.

Keep the inputs that add edges, change them and send them again. Your own short script does that loop, since no command does.
Exceptions are normal in parsers. Look for wrong results, hangs and errors of an unexpected type.

## Map coverage to source

`node scripts/js_coverage_remap.mjs input.json output.json` reads files written by `NODE_V8_COVERAGE`, or Istanbul output, and
applies source maps:

```json
{"projectRoot": "/owned/app", "v8CoverageFiles": ["/tmp/cov/coverage-1.json"], "includePatterns": ["[\\\\/].next[\\\\/]"]}
```

Collect that file in an ordinary run, for example a script that imports the module and replays the kept inputs with
`NODE_V8_COVERAGE=/tmp/cov` set. The worker above does its own profiling, so Node's file from the worker is empty.

The output counts edges for Next.js server, edge and client bundles. Lines never reached on a sensitive route show where the
next inputs should go. Reaching a line does not mean it is safe.

## Inputs that mean the same

Bugs hide where two spellings of one value are treated differently. Write pairs that should give the same result:

- JSON: duplicate keys, `1` and `1.0`, escaped characters, `__proto__`;
- URLs: encoded slashes and dots, casing, a trailing dot in the host, repeated parameters;
- headers: repeated names, casing, spaces;
- multipart: other boundaries, quoted or repeated names, nested parts;
- React Flight and Server Functions: other row IDs, references and encodings of the same value.

Feed each pair to a bespoke differential driver via `scripts/krineon probe --driver diff.py --source "$SRC" --input pair.bin`. To collect
seeds from a project's tests, use `scripts/krineon tool fuzzer_orchestrator seed-harvest --help`.
