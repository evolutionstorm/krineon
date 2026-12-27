# JSON Web Tokens

The server accepts a token that its issuer never signed for this purpose.

## Where to look

- Every verify call, and every place that only *decodes* a token and then trusts the claims.
- **Next.js:** middleware that checks that a cookie exists while the page, route handler or Server Function never verifies it.
  Also check identity headers that middleware sets and handlers trust: can a client send the same header itself?
- Session libraries with custom `encode` and `decode`, tokens passed between services, and refresh and logout.

Search: `jwtVerify|jwt\.verify|jwt\.decode|decodeJwt|jsonwebtoken|algorithms|getToken\(|x-user|kid|jku`

## What to test

1. No signature: `alg: none` in different letter cases, and an empty signature part.
2. Algorithm confusion: an HMAC token signed with the RSA *public* key, when `algorithms` is not pinned.
3. Key selection: `kid` used in a path or query, and `jku`, `x5u` or an embedded `jwk` that the client controls.
4. Purpose: wrong `aud` or `iss`, an ID token used as an access token, a token from another environment, a missing `exp`.
5. Weak or default secrets that ship in the repository, an example file or the image.
6. Revocation: does the token still work after logout, a password change or a role change?

## Prove it

Witnesses cannot set `Authorization` or `Cookie`. Give the forged token to a separate principal in the Verifier's
`principals.json` ([profile-web.md](../profile-web.md)), then let that principal act:

```json
{"ownerPrincipal": "alice", "actorPrincipal": "forger",
 "ownerSeedStep": {"method": "POST", "path": "/api/items/alpha", "json": {"note": "{verifierCanary}"}},
 "actorSteps": [{"path": "/api/items/alpha"}]}
```

- Reading the victim's data: `web-cross-tenant-read`. Changing it: `web-authz-mutation`.
- A fetch of a client-controlled `jku` or `x5u` also belongs in the `ssrf` cell (`web-ssrf-oob`).

The kernel cannot tell a forged token from a real one. Attach the script that made the token as evidence, and have a
reviewer confirm that it uses no secret the attacker could not have.

## Clean means

Every place that trusts a claim follows a verify call with a pinned algorithm, issuer and audience. Tokens for items 1 to 4
were rejected at each entry point, not only at the login route.

## Not a finding

A readable payload (tokens are signed, not secret), a long lifetime on its own, or a forged token made with a
secret that only the owner has.
