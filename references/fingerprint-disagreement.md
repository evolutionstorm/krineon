# When two observations of one component disagree

Two sources report different facts about the same deployment: a header says one version and a bundle another, or a route
answers differently when only the hostname changes. That can mean two backends, two parsers or two policies, and one of
them may lack a check. This is a way to choose experiments. It proves nothing by itself.

## Record

Copy `assets/fingerprint-observations.template.json`. For each observation write down who observed it and how, the exact
origin, route, method and user, the deployment time, one property, and one short value. Use hashes, build IDs and parser
decisions. Never store cookies, tokens or bodies.

## Classify

| What you see | Usual reasons |
|---|---|
| Independent observers disagree in exactly the same scope | observer bug, stale cache, a rolling deployment |
| One observer gets different values in the same scope | several backends, personalization |
| The value changes when only one of origin, host, port, route, method or user changes | a real split between components |

Repeat the observation at one point in time before believing the third row.

## Use a real split

Change only that one dimension and compare something that matters for security:

- who may read or change a resource;
- how a path, host or header is normalized;
- what the cache key contains;
- whether middleware or a policy runs at all.

If you have both components locally, write a small bespoke differential driver and run `scripts/krineon probe --driver diff.c --source "$SRC" --input pair.bin`. For a
deployed target, use a `web-contract` witness with the two users involved ([profile-web.md](profile-web.md)).
A version difference alone is never a vulnerability.
