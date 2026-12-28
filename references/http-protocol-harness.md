# HTTP requests, framing and smuggling

How to send exact HTTP requests, keep users apart, and prove a framing bug. Read [profile-web.md](profile-web.md)
first for target registration. `K` stands for `scripts/krineon --compact --campaign "$C"`.

## Request smuggling

Smuggling needs two parsers that disagree about where a request ends. Test the chain that is really deployed: the
proxy, CDN or framework in front, and the server behind it. One server alone proves nothing about the pair.

1. Pin a lab target that starts both parts, with `http-server` ingress. `{port}` belongs to the front end.
2. Look for a disagreement first. Register each parser as its own stdin target that prints how it split the input, then run
   `K differential --spec-id front --spec-id back --seed-file request.bin`.
3. Prove it with `smuggleCheck`. The attacker sends raw bytes. The victim is another client with its own connection:

```json
{"smuggleCheck": {
  "attackRaw": "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 60\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /echo?x={verifierCanary} HTTP/1.1\r\nX: y",
  "victimStep": {"path": "/account"}
}}
```

`K verify --spec-id front-and-back --oracle web-request-smuggling --witness smuggle.json`

It confirms when a victim's reply contains the attacker's canary and later replies do not. A canary that stays is stored
content, not smuggling. It runs only on a lab server, because the attack breaks
connections that other people share.

**Worth trying:** `Content-Length` with `Transfer-Encoding`, repeated or signed lengths, `Transfer-Encoding` with odd
spacing or casing, chunk sizes with extensions or overflow, bare `\n` line ends, HTTP/2 headers copied into HTTP/1.1,
and bodies on `GET` or `HEAD`.

**Clean means** each of these was sent through the deployed pair, the back end's own log shows how it split the bytes,
and a `smuggleCheck` witness was refuted. A `400` from the front end closes only that variant.

**Not a finding:** a parser that is lenient alone, or a delay without a second user affected.

## Several users

- Lab server: a step with `"as": "bob"` in `explore-flow` has its own cookies and captures.
- Deployed target: `ownerPrincipal` and `actorPrincipal` name accounts whose credentials only the Verifier reads.
- Never copy a cookie or token from one user to another unless that copy is the bug.

## Order, repetition and overlap

- `K explore-flow --spec-id SHOP --flow flow.json` skips, reorders, repeats and overlaps steps, and sends each step as the
  other users ([format](profile-discovery.md)).
- `{"parallel": [step, step]}` sends 2 to 32 requests together. See [race conditions](bug-classes/race-condition.md).

## Other checks

Cache poisoning, denial of service, SQL injection and script injection each have a check object with an attack step and
a victim or control step. The table is in [profile-web.md](profile-web.md).

For WebSocket, gRPC-web, GraphQL and React Flight bytes, `scripts/web_protocol_codecs.py` has functions to build and parse
frames. Import it from your own script. No oracle speaks WebSocket yet, so record such bugs with `record-lead`.
