"""Pure-data captures: values one step obtains and a later step uses (Proof Kernel).

A rule names where a value comes from. A string is a regular expression over the response
body, an object is ``{"from": "json", "pointer": "/token"}`` and so on::

    body | stdout | stderr    whole text, narrowed by "regex"
    json                      "pointer" (RFC 6901) into the body or stdout
    header | cookie           "name"
    file                      "path" inside the shared workspace of a chain

Later steps of the same HTTP plan use ``{name}``; later steps of a chain use
``{stepId.name}``, optionally with an offset and a format: ``{leak.ptr+0x40:p64}``.
Captured values come from the target, so they never replace a Verifier-owned token and
are never written to a receipt. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import json
import os
import re
import select
import signal
import urllib.parse
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from krineon.kernel.spec import KernelError

MAX_CAPTURE_BYTES = 4096
_MAX_SOURCE_BYTES = 1024 * 1024
_REGEX_SECONDS = 3
HTTP_SOURCES = frozenset({"body", "json", "header", "cookie"})
NATIVE_SOURCES = frozenset({"stdout", "stderr", "json", "file"})
_FIELDS = frozenset({"from", "regex", "pointer", "name", "path", "reply"})
_NAME_RE = re.compile(r"[A-Za-z_]\w{0,31}")
_RESERVED = frozenset({"nonce", "verifierCanary", "oobUrl", "peerUrl", "sqlCond", "xssPayload", "baseUrl"})
CHAIN_TOKEN_RE = re.compile(
    rb"\{([A-Za-z][\w-]{0,31})\.([A-Za-z_]\w{0,31})([+-](?:0x[0-9a-fA-F]{1,16}|\d{1,19}))?(?::(raw|hex|p32x|p64x|p32|p64))?\}"
)
_BASE64_BODY_RE = re.compile(rb'"(?:bodyBase64|sendBase64)"\s*:\s*"([A-Za-z0-9+/=]+)"')

@dataclass(frozen=True)
class CaptureRule:
    """One named value to take from a step's output."""

    name: str
    source: str
    regex: str = ""
    pointer: str = ""
    key: str = ""
    path: str = ""
    reply: int = -1

    def to_dict(self) -> dict[str, Any]:
        fields = {"regex": self.regex, "pointer": self.pointer, "name": self.key, "path": self.path}
        return {"from": self.source, "reply": self.reply, **{k: v for k, v in fields.items() if v}}


def parse_captures(raw: Any, *, allowed: frozenset[str]) -> tuple[CaptureRule, ...]:
    """Validate ``{"name": rule}``."""
    if raw is None:
        return ()
    if not isinstance(raw, dict) or len(raw) > 16:
        raise KernelError("captures must be an object with at most 16 names")
    rules: list[CaptureRule] = []
    for name, value in raw.items():
        if not _NAME_RE.fullmatch(str(name)) or name in _RESERVED or str(name).startswith("krineon"):
            raise KernelError(f"invalid or reserved capture name: {name!r}")
        item = {"from": "body", "regex": value} if isinstance(value, str) else value
        if not isinstance(item, dict) or set(item) - _FIELDS:
            raise KernelError(f"capture {name!r} must be a regex or an object with {', '.join(sorted(_FIELDS))}")
        rule = CaptureRule(
            name=str(name),
            source=str(item.get("from") or ""),
            regex=str(item.get("regex") or ""),
            pointer=str(item.get("pointer") or ""),
            key=str(item.get("name") or ""),
            path=str(item.get("path") or ""),
            reply=int(item.get("reply", -1)),
        )
        if rule.source not in allowed:
            raise KernelError(f"capture {name!r} must come from one of: {', '.join(sorted(allowed))}")
        if rule.source in {"header", "cookie"} and not rule.key:
            raise KernelError(f"capture {name!r} needs the {rule.source} name")
        if rule.source == "json" and not rule.pointer.startswith("/"):
            raise KernelError(f"capture {name!r} needs a JSON pointer such as /token")
        if rule.source == "file" and (not rule.path or Path(rule.path).is_absolute() or ".." in Path(rule.path).parts):
            raise KernelError(f"capture {name!r} needs a relative path inside the workspace")
        if len(rule.regex) > 256:
            raise KernelError(f"capture {name!r}: regex exceeds 256 characters")
        try:
            re.compile(rule.regex.encode("utf-8"))
        except re.error as exc:
            raise KernelError(f"capture {name!r}: invalid regex: {exc}") from exc
        rules.append(rule)
    return tuple(rules)


def _search(pattern: str, data: bytes) -> bytes | None:
    """Match in a forked child, because a hostile pattern can backtrack forever and must be killable."""
    compiled = re.compile(pattern.encode("utf-8"))
    reader, writer = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # the child only matches, writes and exits
        pid = os.fork()
    if pid == 0:
        try:
            match = compiled.search(data)
            value = (match[1] if compiled.groups else match[0]) if match else None
            os.write(writer, value[: MAX_CAPTURE_BYTES + 1] if value else b"\0")
        finally:
            os._exit(0)
    try:
        os.close(writer)
        if not select.select([reader], [], [], _REGEX_SECONDS)[0]:
            raise KernelError(f"a capture regex did not finish within {_REGEX_SECONDS} seconds")
        value = os.read(reader, MAX_CAPTURE_BYTES + 1)
        return None if value in {b"", b"\0"} else value
    finally:
        os.close(reader)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)


def _json_value(data: bytes, pointer: str) -> bytes | None:
    try:
        value = json.loads(data.decode("utf-8"))
        for part in pointer.split("/")[1:]:
            key = part.replace("~1", "/").replace("~0", "~")
            value = value[int(key)] if isinstance(value, list) else value[key]
    except (ValueError, KeyError, IndexError, TypeError):
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    return str(value).encode("utf-8")


def _cookie(headers: Iterable[tuple[str, str]], name: str) -> str | None:
    found = None
    for key, value in headers:
        cookie, sep, rest = value.partition("=")
        if key.lower() == "set-cookie" and sep and cookie.strip() == name:
            found = rest.split(";", 1)[0].strip()
    return found


def _workspace_file(root: Path | None, rel: str) -> bytes | None:
    if root is None:
        return None
    base = root.resolve()
    path = (base / rel).resolve()  # the target owns this directory: never follow a link out of it
    if not path.is_relative_to(base) or not path.is_file():
        return None
    with path.open("rb") as handle:
        return handle.read(_MAX_SOURCE_BYTES)


def capture_value(
    rule: CaptureRule,
    *,
    body: bytes = b"",
    headers: Iterable[tuple[str, str]] = (),
    stderr: bytes = b"",
    workspace: Path | None = None,
) -> bytes | None:
    """Return the value a rule selects, or None. ``body`` is the response body or stdout."""
    if rule.source == "header":
        text = next((v for k, v in headers if k.lower() == rule.key.lower()), None)
        data = None if text is None else text.encode("utf-8", "surrogateescape")
    elif rule.source == "cookie":
        text = _cookie(headers, rule.key)
        data = None if text is None else text.encode("utf-8", "surrogateescape")
    elif rule.source == "file":
        data = _workspace_file(workspace, rule.path)
    elif rule.source == "json":
        data = _json_value(body[:_MAX_SOURCE_BYTES], rule.pointer)
    else:
        data = (stderr if rule.source == "stderr" else body)[:_MAX_SOURCE_BYTES]
    if data and rule.regex:
        data = _search(rule.regex, data)
    return data if data and len(data) <= MAX_CAPTURE_BYTES else None


def capture_from_replies(rules: Iterable[CaptureRule], replies: list[Any]) -> dict[str, bytes]:
    """Apply HTTP rules to a step's replies (objects with ``headers`` and ``body``)."""
    out: dict[str, bytes] = {}
    for rule in rules:
        if not -len(replies) <= rule.reply < len(replies):
            continue
        reply = replies[rule.reply]
        value = capture_value(rule, body=reply.body.encode("utf-8", "surrogateescape"), headers=reply.headers)
        if value is not None:
            out[rule.name] = value
    return out


def plan_captures(step: dict[str, Any]) -> tuple[CaptureRule, ...]:
    """Rules of one plan step. A parallel group has no single reply to capture from."""
    if any("capture" in member for member in step.get("parallel") or []):
        raise KernelError("requests of a parallel group cannot capture values")
    return parse_captures(step.get("capture"), allowed=HTTP_SOURCES)


def plan_tokens(captured: Mapping[str, bytes]) -> dict[str, str]:
    """Tokens for later steps of the same plan: ``{name}`` and the unencoded ``{name:raw}``."""
    text = {name: value.decode("utf-8", "surrogateescape") for name, value in captured.items()}
    return {token: value for name, value in text.items() for token in (f"{{{name}}}", f"{{{name}:raw}}")}


def _render(token: str, value: bytes, offset: str, fmt: str) -> bytes:
    if offset or fmt.startswith("p"):
        text = value.decode("ascii", "replace").strip()
        try:
            # 0x7f.. is hexadecimal and 1234 decimal; p32x and p64x read a bare 7f.. as hexadecimal.
            number = int(text, 16 if fmt.endswith("x") else 0) + int(offset or "0", 0)
            if fmt.startswith("p"):
                return number.to_bytes(4 if "32" in fmt else 8, "little")
        except (ValueError, OverflowError):
            raise KernelError(f"{token}: the captured value is not a number that fits") from None
        return hex(number).encode("ascii")
    return value.hex().encode("ascii") if fmt == "hex" else value


def chain_references(data: bytes) -> list[tuple[str, str, str]]:
    """``(stepId, name, format)`` for every chain token in a witness, including base64 request bodies."""
    return [(m[1].decode(), m[2].decode(), (m[4] or b"").decode()) for m in CHAIN_TOKEN_RE.finditer(_searchable(data))]


def _searchable(data: bytes) -> bytes:
    bodies = [base64.b64decode(m[1] + b"=" * (-len(m[1]) % 4)) for m in _BASE64_BODY_RE.finditer(data)]
    return b"\n".join([data, *bodies])


def resolve_tokens(data: bytes, bindings: Mapping[tuple[str, str], bytes]) -> dict[str, bytes]:
    """Map every chain token that occurs in ``data`` and has a binding to its value."""
    out: dict[str, bytes] = {}
    for match in CHAIN_TOKEN_RE.finditer(_searchable(data)):
        value = bindings.get((match[1].decode(), match[2].decode()))
        if value is not None:
            token = match[0].decode("ascii")
            out[token] = _render(token, value, (match[3] or b"").decode(), (match[4] or b"").decode())
    return out


def expand_bytes(data: bytes, tokens: Mapping[str, bytes], *, in_json: bool = False) -> bytes:
    """Replace chain tokens once, so that a captured value is never expanded again."""

    def _value(match: re.Match[bytes]) -> bytes:
        value = tokens.get(match[0].decode("ascii"))
        if value is None:
            return match[0]
        return json.dumps(value.decode("utf-8", "replace"))[1:-1].encode("ascii") if in_json else value

    return CHAIN_TOKEN_RE.sub(_value, data)


def encode_captured(tokens: Mapping[str, str], *, form: bool = False) -> dict[str, str]:
    """Percent-encode captured values for a path or form body, except ``:raw`` ones."""
    quote = urllib.parse.quote_plus if form else urllib.parse.quote
    return {
        token: value if token.endswith(":raw}") else quote(value, safe="", errors="surrogateescape")
        for token, value in tokens.items()
    }
