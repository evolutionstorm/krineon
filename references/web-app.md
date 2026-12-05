# Authorized web campaign router

Use this profile only for an application and environment that the researcher is
explicitly authorized to test. A URL, credential, request capture, bounty page,
or scanner configuration does not establish authority.

The primary agent owns web authorization, literal credentials, authenticated
browser profiles, request dispatch, the shared budget, cleanup, signatures,
and replay. Workers receive redacted evidence and propose operations; they do
not send authenticated traffic directly. Every request must pass normalized
origin/path policy, DNS/IP containment, budget admission, and response
redaction. Redirects are fresh requests and require fresh admission.

Start with the narrow lane references selected in `KRINEON_CONTEXT`:

- endpoint and framework extraction: `framework-analysis.md` and
  `framework-adapters.md`;
- HTTP framing and concurrency: `http-protocol-harness.md`;
- fixture-bound SDK testing: `sdk-fixture-broker.md`;
- artifact/runtime differential: `rea.md`;
- evidence and promotion: `evidence-gates.md`, `reality-evidence.md`, and
  `pre-filing.md`.

Promotion requires a reproduced cross-identity, cross-tenant, authorization,
confidentiality, integrity, or code-execution terminal allowed by the program.
Scanner output, a status-code difference, missing headers, self-XSS, generic
rate limiting, and unbounded availability claims are not findings.

When a lane needs the complete contract schema, secret lifecycle, tri-role
workflow, cleanup rules, or broker record formats, read
[`web-app-full.md`](web-app-full.md). Do not preload it into every worker.
