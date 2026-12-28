"""Inputs that are valid enough to be read, and odd enough for two parsers to read them differently.

Random byte changes rarely turn ``{"role":"user"}`` into a document with two roles. These rules do so
on purpose: they change one key, number, letter, path or line ending at a time. Every rule yields
nothing for data it does not apply to. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import gzip
import json
import re
import unicodedata
import urllib.parse
import zlib
from collections import deque
from typing import Callable, Iterator

_PAIR_RE = re.compile(
    r'"((?:\\.|[^"\\])*)"(\s*:\s*)("(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)'
)
_NUMBER_RE = re.compile(r"(?<![\w.])-?\d{1,40}(?:\.\d{1,40})?(?![\w.])")
_LETTER_RE = re.compile(r"[A-Za-z]")
_MAX_SITES = 6  # places per rule: the first ones say as much as the rest

# Characters that some step (lower case, NFKC, a path or host rule) turns into a plain one.
_LOOKALIKES = {
    "i": "\u0130\u0131\uff49", "I": "\u0130\u2160", "k": "\u212a", "K": "\u212a", "s": "\u017f\uff53", "S": "\u017f", "a": "\u0430\uff41",
    "e": "\u0435\u24d4", "o": "\u043e\u00ba", "/": "\u2215\uff0f", ".": "\u3002\uff0e\u2024", "-": "\u2010\ufe63", "@": "\uff20",
    "<": "\uff1c", "'": "\u2019\uff07", ":": "\uff1a", "\\": "\uff3c",
}  # fmt: skip
_INVISIBLE = ("\u200b", "\u00ad", "\u2060", "\ufeff", "\u202e", "\u0301")


def _numbers(text: str) -> Iterator[str]:
    for match in list(_NUMBER_RE.finditer(text))[:_MAX_SITES]:
        value = match[0]
        digits = value.lstrip("-")
        whole = digits.split(".")[0]
        near = str(int(whole) + 2**32), str(int(whole) + 2**64)
        wide = "".join(chr(0xFF10 + int(c)) if c.isdigit() else c for c in digits)
        for other in (
            "9007199254740993", "-0", "0" + digits, "1e999", "NaN", "-1", "+" + digits, value + ".0", value + "e0", value + ".", "." + whole, whole + "_0", "0x" + whole, "0o17", "1e2",
            "-1e999", "Infinity", "9223372036854775808", "18446744073709551616", "1.0000000000000001",
            *near, wide, "\u0661", value + " ", "\u00a0" + value, value + "\0", value + "abc", "",
        ):  # fmt: skip
            yield text[: match.start()] + other + text[match.end() :]


def _other_value(value: str) -> str:
    if value.startswith('"'):
        return '"krineon"'
    return {"true": "false", "false": "true", "null": "1"}.get(value) or ("0" if value != "0" else "1")


def _json(text: str) -> Iterator[str]:
    if "{" not in text:
        return
    for match in list(_PAIR_RE.finditer(text))[:_MAX_SITES]:
        key, colon, value = match.groups()
        before, after, pair, other = text[: match.start()], text[match.end() :], match[0], _other_value(value)
        names = [key, key.swapcase(), key + " ", key + "\\u0000", "".join(f"\\u{ord(c):04x}" for c in key[:1]) + key[1:]]
        for name in names:  # the same key twice, or twice for a parser that folds, trims or unescapes it
            yield f'{before}{pair},"{name}"{colon}{other}{after}'
            yield f'{before}"{name}"{colon}{other},{pair}{after}'
        yield f"{before}{pair},{after}"  # a trailing comma where this pair is the last one
        yield f"{before}{pair}/*,*/{after}"
        yield f"{before}'{key}'{colon}{value}{after}"
        yield f"{before}{key}{colon}{value}{after}"
        yield f'{before}"{key}"{colon}[{value}]{after}'
        if value.startswith('"'):
            yield f'{before}"{key}"{colon}"\\ud800"{after}'
            yield f'{before}"{key}"{colon}"{value[1:-1]}\\u0000x"{after}'
        else:
            yield f'{before}"{key}"{colon}"{value}"{after}'
    yield "\ufeff" + text
    yield text + text
    yield text + "\0"


def _unicode(text: str) -> Iterator[str]:
    for char, similar in _LOOKALIKES.items():
        at = text.find(char)
        for other in similar if at >= 0 else "":
            yield text[:at] + other + text[at + 1 :]
    if match := _LETTER_RE.search(text):
        for mark in _INVISIBLE:
            yield text[: match.end()] + mark + text[match.end() :]
        yield text.swapcase()
        yield text[: match.start()] + chr(ord(match[0]) + 0xFEE0) + text[match.end() :]
    if "ss" in text:
        yield text.replace("ss", "\u00df", 1)
    for form in ("NFD", "NFKC"):
        yield unicodedata.normalize(form, text)


def _paths(text: str) -> Iterator[str]:
    for at in [m.start() for m in re.finditer("/", text)][:_MAX_SITES]:
        for other in ("//", "/./", "/x/../", "\\", "%2f", "%252f", "/%2e/", "/;/", "/\t", "/%00/", "/..;/"):
            yield text[:at] + other + text[at + 1 :]
    if match := re.search(r"://([^/?#\s]*)", text):
        host, start, end = match[1], match.start(1), match.end(1)
        for other in (f"{host}@krineon.test", f"krineon.test@{host}", f"{host}\\@krineon.test", f"{host}.", f"{host}:", f"{host}#@krineon.test", host.upper()):
            yield text[:start] + other + text[end:]
    if "/" in text:
        yield from (text.rstrip("\n") + tail for tail in ("/", "/.", "?", "#", "%00", "%0a", "."))


def _lines(text: str) -> Iterator[str]:
    if "\n" in text.rstrip("\n"):
        yield text.replace("\r\n", "\n")
        yield text.replace("\r\n", "\n").replace("\n", "\r\n")
        yield text.replace("\r\n", "\n").replace("\n", "\r")
        yield re.sub(r"\n", "\n ", text, count=1)  # a folded line
        first, _, rest = text.partition("\n")
        yield f"{first}\n{first}\n{rest}"
        yield f"{first} \n{rest}"
        yield f"{first}\n\n{rest}"
        if ":" in rest:
            line = next(line for line in rest.split("\n") if ":" in line)
            name, _, _ = line.partition(":")
            yield text.replace(line, f"{line}\n{name}: krineon", 1)
            yield text.replace(line, line.replace(":", " :", 1), 1)


_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,})\.(eyJ[A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-])")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{8,4096}={0,2})(?![A-Za-z0-9+/=_-])")
_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_BOUNDARY_RE = re.compile(r"(?m)^--([^\r\n]{2,70})\r?$")
_STRUCT_CHARS = frozenset("{}=/:< ")


def _b64url_decode(segment: str) -> bytes | None:
    try:
        padded = segment + "=" * ((4 - len(segment) % 4) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _take(gen: Iterator[str], limit: int) -> list[str]:
    out: list[str] = []
    for item in gen:
        out.append(item)
        if len(out) >= limit:
            break
    return out


def _nested(text: str) -> Iterator[str]:
    """Peel and re-wrap nested encodings (JWT, Base64/Base64url, percent-encoding, HTTP multipart)."""
    jwt_spans: list[tuple[int, int]] = []
    for match in list(_JWT_RE.finditer(text))[:3]:
        jwt_spans.append(match.span())
        h_seg, p_seg, sig = match.groups()
        before, after = text[: match.start()], text[match.end() :]
        h_raw, p_raw = _b64url_decode(h_seg), _b64url_decode(p_seg)
        if not h_raw or not p_raw:
            continue
        try:
            h_txt, p_txt = h_raw.decode("utf-8"), p_raw.decode("utf-8")
            h_obj = json.loads(h_txt)
        except (UnicodeDecodeError, ValueError):
            continue
        # Interleave payload duplicate-key mutations first (high-value JWT parser differentials),
        # followed by header algorithm/kid/jku confusion mutations.
        p_muts = _take(_json(p_txt), 12)
        h_patches: list[str] = []
        if isinstance(h_obj, dict):
            for patch in (
                {"alg": "none"},
                {"alg": "None"},
                {"alg": "HS256"},
                {"kid": "../../etc/passwd"},
                {"jku": "http://127.0.0.1/jwks.json"},
            ):
                h_patches.append(_b64url_encode(json.dumps({**h_obj, **patch}, separators=(",", ":")).encode("utf-8")))
        for idx in range(max(len(p_muts), len(h_patches))):
            if idx < len(p_muts):
                mut_p = _b64url_encode(p_muts[idx].encode("utf-8", "surrogatepass"))
                yield f"{before}{h_seg}.{mut_p}.{sig}{after}"
                yield f"{before}{h_seg}.{mut_p}.{after}"
            if idx < len(h_patches):
                mut_h = h_patches[idx]
                yield f"{before}{mut_h}.{p_seg}.{sig}{after}"
                yield f"{before}{mut_h}.{p_seg}.{after}"
        for mut_h_txt in _take(_json(h_txt), 4):
            mut_h = _b64url_encode(mut_h_txt.encode("utf-8", "surrogatepass"))
            yield f"{before}{mut_h}.{p_seg}.{sig}{after}"

    b64_sites = 0
    for match in _B64_RE.finditer(text):
        if b64_sites >= 3:
            break
        start, end = match.span()
        if any(s <= start and end <= e for s, e in jwt_spans):
            continue
        tok = match[1]
        urlsafe = "-" in tok or "_" in tok
        if not (tok.endswith("=") or len(tok) % 4 == 0 or tok.startswith("eyJ")):
            continue
        raw = _b64url_decode(tok) if urlsafe else None
        if raw is None and not urlsafe:
            try:
                padded = tok + "=" * ((4 - len(tok) % 4) % 4)
                raw = base64.b64decode(padded.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                raw = None
        if not raw or len(raw) < 4:
            continue
        enc_fn = base64.urlsafe_b64encode if urlsafe else base64.b64encode
        if enc_fn(raw).decode("ascii").rstrip("=") != tok.rstrip("="):
            continue
        try:
            inner = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not any(ch in _STRUCT_CHARS for ch in inner) or any(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in inner):
            continue
        b64_sites += 1
        before, after = text[:start], text[end:]
        had_pad = tok.endswith("=")
        # Toggle padding on the outer token itself
        toggled = enc_fn(raw).decode("ascii")
        toggled = toggled.rstrip("=") if had_pad else toggled
        if toggled != tok:
            yield f"{before}{toggled}{after}"
        inner_gens = [_json(inner), _paths(inner), _numbers(inner), _unicode(inner)]
        emitted = 0
        while inner_gens and emitted < 16:
            for gen in list(inner_gens):
                mut = next(gen, None)
                if mut is None:
                    inner_gens.remove(gen)
                    continue
                re_enc = enc_fn(mut.encode("utf-8", "surrogatepass")).decode("ascii")
                if not had_pad:
                    re_enc = re_enc.rstrip("=")
                yield f"{before}{re_enc}{after}"
                emitted += 1
                if emitted >= 16:
                    break

    if _PCT_RE.search(text):
        decoded = urllib.parse.unquote(text)
        if decoded != text:
            yield text.replace("%", "%25")
            for mut in _take(_paths(decoded), 4) + _take(_json(decoded), 4):
                yield urllib.parse.quote(mut, safe="/:?&=+#;,@$-_.!~*'()")

    if "Content-Disposition:" in text and (bm := _BOUNDARY_RE.search(text)):
        boundary = bm[1]
        marker = f"--{boundary}"
        parts = text.split(marker)
        if len(parts) >= 3:
            first_part = parts[1]
            # Duplicate first multipart field with a conflicting value
            head, sep, body = first_part.partition("\r\n\r\n")
            if not sep:
                head, sep, body = first_part.partition("\n\n")
            if sep:
                dup = f"{head}{sep}krineon\r\n"
                yield marker.join([parts[0], first_part, dup, *parts[2:]])
            # Path traversal and NUL injection in multipart filename
            if 'filename="' in text:
                yield re.sub(r'filename="([^"]*)"', 'filename="../../krineon"', text, count=1)
                yield re.sub(r'filename="([^"]*)"', lambda m: f'filename="{m[1]}\x00.txt"', text, count=1)


_RULES: dict[str, Callable[[str], Iterator[str]]] = {
    "number": _numbers, "json": _json, "unicode": _unicode, "path": _paths, "lines": _lines, "nested": _nested,
}  # fmt: skip


def _compressed_variants(data: bytes) -> Iterator[bytes]:
    """Decompress gzip or zlib streams, mutate inner bytes, and re-wrap."""
    is_gzip = data.startswith(b"\x1f\x8b")
    is_zlib = not is_gzip and len(data) >= 2 and data[0] == 0x78 and data[1] in {0x01, 0x5E, 0x9C, 0xDA}
    if not (is_gzip or is_zlib):
        return
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS if is_gzip else zlib.MAX_WBITS)
        inner = dec.decompress(data, 16384)
        if not inner or dec.unconsumed_tail:
            return
    except zlib.error:
        return
    seen = {data}
    # Trailing garbage after a valid compressed stream often splits strict vs streaming decoders.
    trailing = data + b"\x00"
    seen.add(trailing)
    yield trailing
    count = 0
    for variant in odd_variants(inner, _depth=1):
        wrapped = gzip.compress(variant, mtime=0) if is_gzip else zlib.compress(variant)
        if wrapped not in seen:
            seen.add(wrapped)
            yield wrapped
            count += 1
            if count >= 24:
                break


def odd_variants(data: bytes, *, _depth: int = 0) -> Iterator[bytes]:
    """Every odd form of one input (including nested/compressed codecs), a rule at a time."""
    if _depth == 0 and (
        data.startswith(b"\x1f\x8b") or (len(data) >= 2 and data[0] == 0x78 and data[1] in {0x01, 0x5E, 0x9C, 0xDA})
    ):
        yield from _compressed_variants(data)
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    if len(text) > 16384:
        return
    seen = {data}
    active_rules = [rule for name, rule in _RULES.items() if _depth == 0 or name != "nested"]
    running = [rule(text) for rule in active_rules]
    while running:
        for rule in list(running):
            variant = next(rule, None)
            if variant is None:
                running.remove(rule)
                continue
            raw = variant.encode("utf-8", "surrogatepass")
            if raw not in seen:
                seen.add(raw)
                yield raw


class OddForms:
    """Odd forms of a list of inputs that may grow, a few inputs at a time and each in turn."""

    def __init__(self, inputs: list[bytes], *, together: int = 4) -> None:
        self.inputs, self.together, self._next = inputs, together, 0
        self._running: deque[Iterator[bytes]] = deque()

    def take(self, count: int) -> list[bytes]:
        """Up to ``count`` forms, fewer when the inputs seen so far have no more."""
        taken: list[bytes] = []
        while len(taken) < count:
            while len(self._running) < self.together and self._next < len(self.inputs):
                self._running.append(odd_variants(self.inputs[self._next]))
                self._next += 1
            if not self._running:
                break
            forms = self._running.popleft()
            if (form := next(forms, None)) is not None:
                taken.append(form)
                self._running.append(forms)
        return taken
