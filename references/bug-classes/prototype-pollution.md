# Prototype Pollution

Client input writes to `Object.prototype`, so unrelated code later reads attacker values as defaults.

## Where to look

- Recursive merge, deep clone, `defaultsDeep`, and helpers that set a value by path (`a.b.c` or `a[b][c]`).
- Query and form parsers that build nested objects, `FormData` to object helpers, and config or i18n loaders.
- Server Functions that spread or merge a client argument into options.

Search: `__proto__|constructor\.prototype|deepmerge|defaultsDeep|mergeWith|setWith|\[[a-z]+\]\s*=\s*[a-z]+\[`

## What to test

1. Keys `__proto__`, `constructor.prototype`, and both of them through arrays and path strings.
2. `JSON.parse` keeps `__proto__` as an own key. It becomes dangerous only when a later copy assigns it.
3. `Object.assign({}, parsed)` replaces the prototype of that one object. That is a local effect, not global pollution.
4. **Find the gadget.** List the options that are read without an own-property check after the pollution:
   child-process options (`shell`, `env`, `execArgv`, `NODE_OPTIONS`), template engine options, role or feature flags,
   HTTP client defaults (`proxy`, `baseURL`), and header maps. Check on the pinned Node version, because several were hardened.

React reads most element props as own properties, so do not assume a rendering gadget without a witness.

## Prove it

Pollution alone is a primitive. The verdict comes from its effect, in the same server process:

```json
{"steps": [{"method": "POST", "path": "/settings", "json": {"__proto__": {"shell": "{krineonCanaryBin}"}}},
           {"method": "GET", "path": "/export"}]}
```

- Command execution: `web-server-rce`.
- A role flag that lets one user change another user's data: `web-authz-mutation`.
- Client-side pollution that runs script: `web-xss`.
- Every later request fails: `web-dos`.

## Clean means

Every merge and path setter reachable from input was listed, and each one blocks both key forms or writes to
null-prototype objects. Give the helper's file and line, plus a refuted witness for each reachable helper.

## Not a finding

Pollution with no gadget (keep it with `record-lead`), pollution of an object that only the sender sees,
or a vulnerable dependency version whose merge function is never reached from input.
