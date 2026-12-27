# Race Conditions

Two operations overlap, and the state checked first is no longer the state used later.

## Where to look

- **Shared module state in server code:** a top-level `let`, singleton client or cache that holds a user, token or tenant.
  One Node process serves many users, so the next request can see the previous user's value.
- **Next.js:** `use cache`, `unstable_cache` and `React.cache` functions that depend on the user while the key does not,
  Server Functions that check and then write, and revalidation that overlaps a write.
- **Check then act:** ownership check followed by an update without the owner in its `WHERE` clause, single-use tokens, invitations, role changes.
- **Files:** `exists` then `open`, extraction into a shared temporary directory, a symlink swapped between check and use.
- **Kernel:** shared state reached without the lock that its other users hold.

Search: `^let |globalThis\.|unstable_cache|use cache|existsSync|mkdtemp|findUnique|SELECT .* FOR UPDATE`

## What to test

1. For each check, find the later use and everything that can change the value in between, especially every `await`.
2. Read as user A, then as user B, on a warm process. Module state and bad cache keys often leak without any overlap.
3. Send the check and the change together, first as a pair and then in larger groups.

## Prove it

A `parallel` group sends its requests at the same time. It works in `steps` and in `actorSteps`, with 2 to 32 requests per group:

```json
{"ownerPrincipal": "alice", "actorPrincipal": "bob",
 "ownerSeedStep": {"method": "POST", "path": "/api/items/alpha", "json": {"note": "initial"}},
 "ownerStateCheckStep": {"path": "/api/items/alpha"},
 "actorSteps": [{"parallel": [{"method": "POST", "path": "/api/team", "json": {"id": "beta"}},
                              {"method": "POST", "path": "/api/items/alpha", "json": {"note": "{verifierCanary}"}}]}]}
```

Races do not win every time, so ask for a rate: `verify ... --repetitions 20 --min-violations 3`.

- Another user's data changes: `web-authz-mutation`. Another user's data is returned: `web-cross-tenant-read`.
- A file race: `native-path-escape` or `native-integrity-bypass`.
- A kernel data race: `kcsan-race` ([profile-kernel.md](../profile-kernel.md)).

**No oracle yet:** one user exceeding their own limit, such as redeeming a coupon twice. Keep it with `record-lead`
and leave the cell open, or waive it with that reason. Do not mark it clean.

## Clean means

Every check-then-act pair and every piece of shared state on this entry point was listed with the lock, transaction or
constraint that protects it, and a `parallel` witness of at least 20 repetitions was refuted.
One refuted run says nothing about a race.

## Not a finding

Overlap that only changes the sender's own data without crossing a limit, or a data race with no security effect.
