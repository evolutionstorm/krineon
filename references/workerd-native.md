# workerd native lifetime research

Where JavaScript and C++ share objects in workerd and V8, and how to test it. Use only a pinned local checkout.

## Six boundaries

| Boundary | What goes wrong | What to look for |
|---|---|---|
| Garbage collection | a JavaScript handle in a C++ object is not visited | a handle member missing from `visitForGc` |
| Moved handles | a traced handle is used after a move | `kj::mv` followed by use |
| Re-entry | a raw pointer or reference survives a call that can run JavaScript | getters, `toString`, `valueOf`, promise callbacks between borrow and use |
| Cancellation | a callback runs after its owner is gone | `[this]` or `&` captures in `.then()` without `kj::addRef` or an attached owner |
| ArrayBuffer | the backing store is detached or resized while C++ holds its pointer | `asArrayPtr()` kept over an await or a JavaScript call |
| IoContext | a callback runs in another request's context | objects kept in globals or passed between requests without `IoOwn` |

`scripts/krineon --compact search --source "$RO_SRC" --pattern "visitForGc|asArrayPtr|\.then\(|IoOwn"` gives places to read.
After recording a `MAP-*` chunk with `map record`, use `scripts/krineon cpg query --from-map "$MAP_ID" --kind callers --target visitForGc --source "$RO_SRC"` to trace callers, and `scripts/krineon probe --exec-bin out/cov/workerd --source "$RO_SRC"` to measure C++ line reach.

## Prove it

1. Build workerd with AddressSanitizer using its own build, plus a normal release build. Register both.
2. Write a worker that forces the bad order: detach in a getter, cancel in a callback, allocate to trigger collection.
3. With `http-server` ingress the witness is the request that triggers it. With `file` ingress it is the script.
4. `verify --oracle asan-fault` on the sanitizer build, then show the effect on the release build.

Timing matters here. Use `--repetitions 20 --min-violations 3` if the fault is not reliable.

## Judge it

- A missing visitor or a raw capture is a question until a run shows the fault.
- In the normal workerd threat model the attacker writes the worker. Say so, and name the boundary that is crossed.
- `--expose-gc` and similar flags lower the tier to `non-default-config`.
- Memory corruption inside one worker is not automatically a sandbox escape. Show what another tenant or the host loses.
