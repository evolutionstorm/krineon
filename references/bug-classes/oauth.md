# OAuth and OpenID Connect

A login or account link completes for the wrong person, or a code or token reaches the wrong party.

## Where to look

- The authorize, callback, token and link-account routes, and the redirect after login.
- **Auth.js and NextAuth:** the `signIn` and `redirect` callbacks, `allowDangerousEmailAccountLinking`, custom providers, and
  `trustHost` behind a proxy.
- Popup and mobile flows, device flow, and per-tenant identity providers that a customer can configure.

Search: `redirect_uri|callbackUrl|code_verifier|state|nonce|id_token|email_verified|AccountLinking`

## What to test

1. **`state`:** missing, not tied to the browser session, or reusable. The effect is login or link forgery.
2. **`redirect_uri` and the return URL:** prefix or substring matching, extra paths, encoded characters, `//host`, user-info tricks.
3. **Code exchange:** a reused code, a code issued to another client, and PKCE that is dropped when the parameter is absent.
4. **Identity mapping:** accounts matched by email without `email_verified`, or by email and not by issuer plus `sub`.
5. **Issuer mix-up:** a response from provider A processed as provider B, or a tenant provider that asserts another tenant's user.
6. **Callback host:** built from `Host` or `X-Forwarded-Host`.

## Prove it

Run the app against a test identity provider that you own and list only the app in the target's contract. Never test against
a real provider's accounts. Witness steps are fixed text and cannot copy a value from one response into the next
request, so let the test provider accept a code you choose:

```json
{"ownerPrincipal": "alice", "actorPrincipal": "mallory",
 "ownerSeedStep": {"method": "POST", "path": "/api/notes", "json": {"text": "{verifierCanary}"}},
 "actorSteps": [{"path": "/api/auth/callback/test?code=test-code-1"}, {"path": "/api/notes"}]}
```

- The attacker ends up in the victim's account: `web-cross-tenant-read` or `web-authz-mutation`.

**Limits:** a redirect to an origin outside the contract stops the run, so a leaked code is not a verdict by itself. Show what
the leaked code gives the attacker. Flows that need a victim's click have no oracle: use `record-lead`.

## Clean means

Items 1 to 6 were each checked against the code and with a request, for every configured provider and both the
login and the account-link flow.

## Not a finding

A missing `state` when PKCE or `nonce` already ties the flow to the session, an open redirect that carries no code or token,
or a flaw in the provider and not in this app.
