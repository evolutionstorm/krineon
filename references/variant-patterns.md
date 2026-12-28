# Variant Analysis: 15 Root-Cause Patterns

Most new bugs repeat an old root cause in a new place. `variants` looks for those places in the pinned source.

```bash
K="scripts/krineon --compact --campaign $C"
$K variants --source "$RO_SRC"                          # all 15 patterns, then the path comparison
$K variants --source "$RO_SRC" --pattern P7             # one pattern; repeat --pattern for more
$K variants --source "$RO_SRC" --sink deleteInvoice     # every call path into a function, with the checks on each
$K variants --source "$RO_SRC" --like src/a.py:42       # functions like a known bug; also takes a LEAD-... ID
```

- **Signals.** A line is reported only when the usual control is missing from the same function. The lead asks a question. It does not claim a bug.
- **Guarded places.** When something that looks like the control is present, the place moves to `guardedLeads` with the line that
  matched (`controlSeen`). It is not hidden: read whether that control covers this case.
- **Path comparison.** An `unchecked-path` lead is a route into a sensitive function that skips an identity check which another route makes. Large
  frameworks produce many harmless ones, so on those start from a function you care about with `--sink`.
- **Other object.** A `checked-other-object` lead is a function that checks one object and then uses another of the same kind, or checks a parent (`workspaceId`) and then uses a child (`docId`) that nothing ties to it. The second form has a lower priority: the query behind it may still filter by the parent. Example of the first:
  `requireOwner(req.params.id)` before `deleteNote(req.body.id)`.
- **Siblings.** Run `--like` after every confirmed finding, before you write it up.
- **Pattern summary.** `signals`, `no-signal` or `not-applicable` for each pattern. `no-signal` means no text matched. It is not a review, and no scan output can close a ledger cell.

## Method

1. **Take stock.** List entry points, identities (users, API keys, service accounts), trust boundaries, parsers, and old or alternate paths: earlier API versions, debug routes, shims.
2. **Write hypotheses.** "If *signal* exists at *surface* and *control* is missing on *path*, then *security property* may fail." Prefer a check that exists on one path and not another over a generic weakness.
3. **Trace.** For each one: find the security decision, list **every** path to the protected operation, compare the value that was checked with the value that is used, note who controls each input, and name the identity that does the work.
4. **Decide.** It is real only if all four hold: a less trusted actor can reach it in a supported setup, the control is missing or covers only some paths or another form of the value, the result goes beyond what the actor may do, and nothing else fully enforces the rule (gateway, middleware, IAM, framework default).
5. **Prove or record.** Verify with an oracle of the linked bug class. If none fits, use `record-lead` and name the blocker.
6. **Sweep.** Fix at one central point, then rerun `--like` and `--sink` to find what the fix missed.

The scan reads text. It misses renamed helpers, dynamic calls, framework magic and controls outside the repository. It follows a call through imports, `self`, the same file and the object it is made on: `cache.delete()` is not `UserService.delete`. Names it could
not resolve are in `namesNotFollowed`, so a path through one of them may be missing. `.github` stays hidden from `search`. Only workflow and action files are read, and only by this command.

The writeups behind these patterns are listed in `variant-pattern-sources.md`. Discovery workers must not open that file: it names real advisories, which clean-room discovery forbids.

## P1. Missing or inconsistent authorization

**Ledger:** `access-control`

**Root cause.** A handler trusts an object, tenant or role ID from the client, or a rule is enforced on one route, role or feature and not on its sibling.

**Look for** IDs loaded without a comparison to the caller. Roles checked only in the frontend. Actions that check login but not ownership. Internal APIs that accept ordinary credentials. Access that outlives removal from a group. Rules enforced on the form page but not on submit.

**Real when** the backend method itself lacks the check, the ID can be guessed or obtained, and the data is meant to be restricted.

**Fix** in one policy layer shared by every route and version. Check membership on every read. Test each method as each role and as a non-member.

## P2. Exposed management, debug and storage surfaces

**Ledger:** `exposed-management`

**Root cause.** A bucket, dashboard or management port is open, or protected only by an address that is hard to guess.

**Look for** public storage grants, admin or debug routes without authentication, JMX, pprof and debugger ports, server keys shipped in client apps, internal hostnames in redirects.

**Real when** an untrusted network or user can reach it in a supported deployment and the data or action is sensitive.

**Fix** with authentication on every management surface, private networks and regular audits of public grants. Treat any key in a client as public.

## P3. Confused deputy and service identity abuse

**Ledger:** `confused-deputy`

**Root cause.** A privileged component acts for a less privileged caller without checking that the caller may use that identity or that the target belongs to them.

**Look for** callers who pick a service account, role or pipeline identity. Service credentials attached to a destination the caller controls. Tenant data read with first-party credentials from a dataset, bucket or query reference the caller supplies. **Shared links, dashboards and saved queries that run by themselves with the viewer's permissions.**

**Real when** you can name whose credentials do the work, the caller never proved the right to use them, and the result or a side effect reaches the caller.

**Fix** by requiring explicit delegation permission, scoping service identities per tenant, checking who owns every referenced resource and asking before running someone else's content.

## P4. OAuth, session and identity binding

**Ledger:** `oauth`, `jwt`

**Root cause.** A code, token, session or redirect target is not bound to the right client, device or user, or the client influences how it is validated.

**Look for** redirect checks by prefix, substring or regex. Two code paths that parse the same callback. Codes or tokens accepted from the request when the server should create them. Missing state, nonce or PKCE. Device-code logins that can be passed on by link. Sessions that survive a password change. Author fields set by the client.

**Real when** the server accepts the value an attacker influenced and someone other than the intended client ends up with a usable session.

**Fix** with server-made values bound to client, user and session, exact redirect matching, and revocation on password change and recovery. See [oauth](bug-classes/oauth.md) and [jwt](bug-classes/jwt.md).

## P5. Sandbox, container and tenant isolation

**Ledger:** `sandbox-escape`

**Root cause.** Confined code can reach a privileged object, host resource or another tenant.

**Look for** in-process language sandboxes, host objects passed in, callbacks and async work that continue outside the sandbox, old interpreters that skip it, reflection or deserialization, host mounts, privileged containers, node credentials, and agents that fetch keys or configuration without authentication.

**Real when** the confined code reaches the object, path or credential in the deployed configuration, not only in a bare interpreter.

**Fix** by denying by default, applying the same limits to callbacks, and treating the VM or container, not the language, as the boundary.

## P6. Parser differentials and canonicalization

**Ledger:** `parser-differential`, `request-smuggling`, `path-traversal`

**Root cause.** The check reads an input one way and the code that uses it reads it another way.

**Look for** host checks by string matching, path checks before normalization, certificate names or headers split on delimiters, IP ranges that get rounded, duplicate headers where a proxy strips only the first, unescaped names in bucket or object paths, disagreement about request framing, and tokens decoded without verification.

**Real when** one input produces two readings and the difference decides access, routing or identity.

**Fix** by parsing once with a standard parser, comparing canonical forms, passing the parsed value on, and rejecting ambiguous input. `differential` can search two targets for disagreements.

## P7. Server-side request forgery

**Ledger:** `ssrf`

**Root cause.** The server fetches a destination the caller influences, and the check is incomplete.

**Look for** webhooks, previews, imports and proxies. Checks that see only the hostname or the first DNS answer. Redirects followed without a new check. Proxies that take the target from the path. Build jobs that fetch supplied URLs inside a trusted network.

**Real when** the destination can resolve or redirect to an internal address, and a response, credential or side effect comes back.

**Fix** by resolving once, checking every address, connecting to the checked address, repeating this on each redirect, and blocking private and metadata ranges.

## P8. Cross-origin, framing and message trust

**Ledger:** `browser-trust`, `xss`

**Root cause.** Browser code trusts a message, frame, cookie or navigation without checking its origin, or shows untrusted content in a trusted origin.

**Look for** message handlers without an origin check, messages sent to `*`, previews that run content from the URL, state changes that can be framed, reflected `text/html`, sanitizers that parse differently from the browser, predictable sandbox origins, and cookies shared with sibling subdomains.

**Real when** the handler does something sensitive, or content runs in a privileged origin. Check CSP and cookie attributes first.

**Fix** with origin and source checks, `frame-ancestors`, separate origins for untrusted output and `__Host-` cookies. Clickjacking and cross-site leaks have no oracle yet, so record them as leads.

## P9. AI assistant and LLM data flow

**Ledger:** `llm-trust`

**Root cause.** One assistant combines access to private data, exposure to untrusted content, and a way to send data out.

**Look for** documents, email or web pages placed in the prompt. Outside text inside the system instructions. Model output rendered with live images or links. Tools with side effects that run without approval. Assistant paths with weaker permission checks than the product itself.

**Real when** untrusted content reaches the model in a session that holds private data, and data leaves or an action runs without the user choosing it.

**Fix** by keeping instructions apart from retrieved text, asking before actions, limiting where output may load from, and applying the same authorization as the UI. Prove the missing control in code. A model that follows an injected prompt once is not a stable witness.

## P10. Sensitive data exposure and inference

**Ledger:** `data-exposure`

**Root cause.** Restricted data is returned, left behind, or can be worked out from errors, filters, timing or identifiers.

**Look for** debug or trace modes that can name masked fields, filters over secret values with a visible outcome, stack traces in responses, secrets in logs, files rewritten without truncation, deleted data that stays reachable, and anonymous modes that reuse a stable ID.

**Real when** the data is meant to be hidden from this user and the behavior reveals it. Check deletion and retention, not only reads.

**Fix** with generic errors, no conditions over secrets, full rewrites, deletion across every store and unlinkable IDs.

## P11. Injection into commands, templates and files

**Ledger:** `command-injection`, `template-injection`, `path-traversal`

**Root cause.** Untrusted input becomes part of a command, template, path or file operation.

**Look for** shell strings, names that start with `-` passed as arguments, user text compiled as a template, archive entries written without a containment check, links followed during extraction or save, and cleanup that deletes a supplied path.

**Real when** the input reaches the interpreter or path unchanged and the operation has more privilege than the input's author.

**Fix** with argument lists, fixed templates, and a containment check on the resolved path without following links. See [template-injection](bug-classes/template-injection.md).

## P12. CI/CD, build and supply chain

**Ledger:** none, because no oracle can run a CI system. Use `record-lead`.

**Root cause.** Automation handles input from outsiders while it holds secrets or write tokens.

**Look for** `pull_request_target` or `workflow_run` with a checkout of the pull request, issue or branch text pasted into a script, checks on the bot's name, artifacts and caches that cross trust levels, actions pinned to a tag, extra package indexes, and signing secrets inside client artifacts.

**Real when** untrusted code or data runs in a job that has secrets or write access. Read the trigger and `permissions` first: a plain `pull_request` run from a fork normally has neither.

**Fix** by separating untrusted triggers from privileged jobs, passing text through `env`, pinning to a commit, and using short-lived tokens with few rights.

## P13. Mobile, desktop and device boundary

**Ledger:** none, because no oracle drives a phone or desktop. Use `record-lead`.

**Root cause.** A component exposed to other apps, web pages, nearby devices or someone holding the device acts without checking the caller or the lock state.

**Look for** exported components, intents passed on, deep links, assistant and voice actions on a locked device, desktop windows with Node access, external links opened without a check, local pairing without authentication, and fixes that cover only one entry point.

**Real when** an untrusted app, page or person nearby can reach it and it skips a permission, lock or confirmation.

**Fix** with caller permissions, one lock-state check for all entry points, and a review of every equivalent entry point after a patch.

## P14. Memory safety in native parsers

**Ledger:** `memory-safety`

**Root cause.** Native code that parses untrusted data gets a bound, lifetime or type wrong.

**Look for** media, font, image and document parsers, paths that need no user action (messages, previews), sizes multiplied without an overflow check, lengths copied from the input, drivers reachable from a sandbox, and type assumptions in JIT code.

**Real when** untrusted input reaches it in a supported setup and a sanitizer confirms the error. Use `hunt` or `harness` rather than reading alone. See [profile-native.md](profile-native.md).

**Fix** with bounds and lifetime checks, memory-safe parsers, continuous fuzzing, and decoders isolated from drivers.

## P15. Abuse controls and resource exhaustion

**Ledger:** `denial-of-service`

**Root cause.** A limit is tied to something the client can change, or the cost of work has no bound.

**Look for** limits keyed only on IP address for phone, email or recovery lookups, endpoints that skip the limit, bot checks that can be replayed, unbounded decompression, media or query work, and work one tenant can bill to another.

**Real when** changing the key or endpoint avoids the limit and something sensitive can be enumerated or a service exhausted. Check for account-level and global limits.

**Fix** by combining account, device and address limits, applying them to every equivalent endpoint, and bounding time and output size.
