# Deserialization

The server rebuilds objects, references or code from bytes the client controls.

## Where to look

- **React Server Functions:** the reply decoder behind `decodeReply` and `decodeAction`. Clients choose
  the action id, every argument, the `$`-prefixed references between chunks, and the bound arguments.
- **Next.js:** requests carrying a `Next-Action` header, multipart and plain text bodies, encrypted bound
  closures, and cache entries read back from a shared store.
- **Node:** `v8.deserialize`, `structuredClone` input, custom JSON revivers, `node-serialize` style helpers, YAML with custom types.
- **Elsewhere:** Python `pickle`, `yaml.load`, `torch.load`; Java `ObjectInputStream`; PHP `unserialize`; Ruby `Marshal`.

Search: `decodeReply|decodeAction|createFromReadableStream|v8\.deserialize|unserialize|yaml\.load|pickle\.loads|readObject`

## What to test

1. **Inherited names.** Can a reference path walk to `constructor`, `__proto__` or `then`? Look for `obj[key]`
   with a client key and no own-property check at every step of the path.
2. **Awaited client objects.** If the decoder awaits or resolves a client-built object with a callable `then`, the client picks what gets called.
3. **Module references.** Can the client name a module or export that no manifest entry allows? Check how the id is split and looked up.
4. **Type confusion.** Send a chunk as a string, array, Map, stream or Blob where the code expects another type.
5. **State left behind.** Fields such as `status`, `value` or `_response` set by the client and later trusted by the decoder.
6. **Cost.** Cyclic or deeply nested references, and small inputs that expand into large ones.

Work out the grammar from the pinned decoder, then use `krineon differential` or `explore-flow` on mutated references.

## Prove it

Use an `http-server` target built for production ([profile-web.md](../profile-web.md)), with the framework's default configuration.

```json
{"steps": [{"method": "POST", "path": "/", "headers": {"Next-Action": "<id>", "Content-Type": "multipart/form-data; boundary=k"},
            "body": "--k\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n<payload running {krineonCanaryBin}>\r\n--k--\r\n"}]}
```

- Command execution: `web-server-rce` (`native-command-exec` for a command-line consumer).
- File write: `native-path-escape` with `{krineonProtectedDir}` and `{krineonNonce}`.
- Crash or hang: `web-dos` with at most 10 requests.

## Clean means

Every reference type in the decoder was listed, each property lookup is own-property or allowlisted, client objects
are never awaited or called, and witnesses for items 1 to 3 were refuted on the production build.

## Not a finding

A caught decode error, a 500 that affects only the sender, a payload that needs a non-default flag or
an app that passes input to `eval` itself, or anything reproduced only on `next dev`.
