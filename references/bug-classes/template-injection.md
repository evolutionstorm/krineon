# Template Injection

Input becomes part of the template source, not just a value passed to it.

## Where to look

- **MDX on the server:** `compileMDX`, `evaluate`, `serialize` and similar calls on content from a CMS, a comment or a repository.
  MDX expressions are JavaScript, so compiling untrusted MDX on the server runs it.
- **Node engines:** EJS, Pug, Handlebars, Nunjucks, Eta, Liquid, and `_.template`. Also check engine *options* taken from input.
- **Other uses:** email and PDF templates, notification text, report builders, admin-editable themes.
- **Other languages:** Jinja2 `from_string`, Twig, FreeMarker, Velocity, Thymeleaf, ERB.

Plain JSX is not a template language: `{value}` is escaped. Look at `dangerouslySetInnerHTML` under `xss` instead.

Search: `compileMDX|@mdx-js|\.compile\(|renderString|from_string|_\.template|new Function|render_template_string`

## What to test

1. Which part is the template source, and can input reach it directly, through storage, or through a file name?
2. A harmless arithmetic expression in the engine's syntax. If the result is rendered, the source is evaluated.
3. The path from an expression to the host: `constructor.constructor` in JavaScript, the object graph in Python, `Execute` helpers in Java.
4. Sandbox settings: helper allowlists, `allowProtoPropertiesByDefault`, blocked MDX expressions.
5. Options objects: `res.render(view, req.query)` lets a client set engine options as well as values.

## Prove it

```json
{"steps": [{"method": "POST", "path": "/preview", "json": {"mdx": "{(await import('node:child_process')).execFileSync('{krineonCanaryBin}')}"}}]}
```

- Server-side execution: `web-server-rce` on an `http-server` target.
- A client-side template that runs script in a victim's browser: `web-xss`.

Rendered arithmetic shows evaluation but is not a verdict. Continue until one of the oracles confirms it.

## Clean means

Every compile or render call was listed with the origin of its *source* argument and its options, and none
is reachable from input. Otherwise, a refuted witness exists for each reachable call.

## Not a finding

An administrator who may already run code editing a template, an expression evaluated only in the sender's own
browser, or arithmetic that the client computes.
