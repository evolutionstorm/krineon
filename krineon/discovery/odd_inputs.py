"""Inputs that are valid enough to be read, and odd enough for two parsers to read them differently.

Random byte changes rarely turn ``{"role":"user"}`` into a document with two roles. These rules do so
on purpose: they change one key, number, letter, path or line ending at a time. Every rule yields
nothing for data it does not apply to. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import re
import struct
import unicodedata
import urllib.parse
import warnings
import zipfile
import zlib
from collections import deque
from typing import Callable, Iterator

_MAX_DEPTH = 3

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
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{8,4096}={0,2})(?![A-Za-z0-9+/=_-])")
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


def _graphql(text: str) -> Iterator[str]:
    """GraphQL parser & authorization-boundary mutations (aliased duplication, fragment cycles, array batching)."""
    stripped = text.strip()
    is_gql_text = bool(re.search(r"\b(?:query|mutation|fragment)\b", stripped)) and "{" in stripped
    is_gql_json = stripped.startswith("{") and bool(re.search(r'"query"\s*:\s*"', stripped))
    if not (is_gql_text or is_gql_json):
        return
    if is_gql_json:
        # JSON array batching often bypasses single-operation rate limits or authz hooks.
        yield f"[{stripped},{stripped}]"
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("query"), str):
            q = obj["query"]
            for mut_q in _take(_graphql(q), 6):
                yield json.dumps({**obj, "query": mut_q}, separators=(",", ":"))
        return
    # Duplicate first selected field under two aliases (batched single-request execution)
    m = re.search(r"\{\s*([A-Za-z_]\w*)\b", stripped)
    if m:
        field = m.group(1)
        yield stripped[: m.start(1)] + f"kr_a: {field} kr_b: {field}" + stripped[m.end(1) :]
        yield stripped[: m.start(1)] + f"__typename {field}" + stripped[m.end(1) :]
    yield stripped + " fragment KrA on Query { ...KrB } fragment KrB on Query { ...KrA }"
    yield "{ __schema { types { name } } }"


def _nested(text: str, *, _depth: int = 0) -> Iterator[str]:
    """Peel and re-wrap nested encodings up to ``_MAX_DEPTH`` (JWT, Base64/url, percent-encoding, multipart)."""
    if _depth >= _MAX_DEPTH:
        return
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
        # Allow padded base64, multiple-of-4 tokens, AND unpadded base64url tokens (length % 4 in {0, 2, 3}).
        if len(tok) % 4 == 1:
            continue
        if not (tok.endswith("=") or len(tok) % 4 == 0 or urlsafe or tok.startswith(("eyJ", "H4sI", "eJx"))):
            continue
        raw = _b64url_decode(tok) if (urlsafe or len(tok) % 4 in {2, 3}) else None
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
        before, after = text[:start], text[end:]
        had_pad = tok.endswith("=")

        # Binary or compressed payload carried inside Base64 (e.g. Base64(gzip(JSON)), Base64(protobuf/DER))
        is_bin_codec = _is_compressed(raw) or _looks_binary_schema(raw)
        if is_bin_codec:
            b64_sites += 1
            emitted_bin = 0
            for mut_raw in _binary_variants(raw, _depth=_depth + 1):
                re_enc = enc_fn(mut_raw).decode("ascii")
                if not had_pad:
                    re_enc = re_enc.rstrip("=")
                yield f"{before}{re_enc}{after}"
                emitted_bin += 1
                if emitted_bin >= 12:
                    break
            continue

        try:
            inner = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not any(ch in _STRUCT_CHARS for ch in inner) or any(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in inner):
            continue
        b64_sites += 1
        # Toggle padding on the outer token itself
        toggled = enc_fn(raw).decode("ascii")
        toggled = toggled.rstrip("=") if had_pad else toggled
        if toggled != tok:
            yield f"{before}{toggled}{after}"
        inner_gens: list[Iterator[str]] = [_json(inner), _paths(inner), _numbers(inner), _unicode(inner)]
        if _depth + 1 < _MAX_DEPTH:
            inner_gens.insert(0, _nested(inner, _depth=_depth + 1))
        emitted = 0
        limit = 16 if _depth == 0 else 8
        while inner_gens and emitted < limit:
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
                if emitted >= limit:
                    break

    if _PCT_RE.search(text):
        decoded = urllib.parse.unquote(text)
        if decoded != text:
            yield text.replace("%", "%25")
            inner_pct = _take(_paths(decoded), 4) + _take(_json(decoded), 4)
            if _depth + 1 < _MAX_DEPTH:
                inner_pct = _take(_nested(decoded, _depth=_depth + 1), 6) + inner_pct
            for mut in inner_pct:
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
    "number": _numbers, "json": _json, "unicode": _unicode, "path": _paths, "lines": _lines, "graphql": _graphql, "nested": _nested,
}  # fmt: skip


def _is_compressed(data: bytes) -> bool:
    return data.startswith(b"\x1f\x8b") or (len(data) >= 2 and data[0] == 0x78 and data[1] in {0x01, 0x5E, 0x9C, 0xDA})


def _compressed_variants(data: bytes, *, _depth: int = 0) -> Iterator[bytes]:
    """Decompress gzip or zlib streams, mutate inner bytes recursively up to ``_MAX_DEPTH``, and re-wrap."""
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
    if _depth >= _MAX_DEPTH:
        return
    count = 0
    limit = 36 if _depth == 0 else 12
    for variant in odd_variants(inner, _depth=_depth + 1):
        wrapped = gzip.compress(variant, mtime=0) if is_gzip else zlib.compress(variant)
        if wrapped not in seen:
            seen.add(wrapped)
            yield wrapped
            count += 1
            if count >= limit:
                break


# --- Binary schema grammars & checksum-preserving mutators (PNG, ZIP, ASN.1 DER/BER, CBOR, Protobuf) ---


def _encode_varint(value: int, *, overlong: bool = False) -> bytes:
    out = bytearray()
    v = value & ((1 << 64) - 1)
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            if overlong:
                out.append(byte | 0x80)
                out.append(0x00)
            else:
                out.append(byte)
            break
    return bytes(out)


def _decode_varint(data: bytes, pos: int) -> tuple[int, int] | None:
    result = shift = 0
    for _ in range(10):
        if pos >= len(data):
            return None
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    return None


def _parse_protobuf(data: bytes) -> list[tuple[int, int, int, int, bytes]] | None:
    """Strictly parse a protobuf wire message into ``(field_num, wire_type, start, end, value_bytes)``."""
    if not data or len(data) > 16384:
        return None
    pos = 0
    fields: list[tuple[int, int, int, int, bytes]] = []
    while pos < len(data):
        start = pos
        tag_res = _decode_varint(data, pos)
        if tag_res is None:
            return None
        tag, pos = tag_res
        field_num, wire_type = tag >> 3, tag & 0x07
        if field_num <= 0 or field_num > 536870911 or wire_type not in {0, 1, 2, 5}:
            return None
        if wire_type == 0:
            v_res = _decode_varint(data, pos)
            if v_res is None:
                return None
            _, pos = v_res
            fields.append((field_num, 0, start, pos, data[start:pos]))
        elif wire_type == 1:
            if pos + 8 > len(data):
                return None
            pos += 8
            fields.append((field_num, 1, start, pos, data[pos - 8 : pos]))
        elif wire_type == 2:
            l_res = _decode_varint(data, pos)
            if l_res is None:
                return None
            length, pos = l_res
            if length > len(data) - pos:
                return None
            payload = data[pos : pos + length]
            pos += length
            fields.append((field_num, 2, start, pos, payload))
        elif wire_type == 5:
            if pos + 4 > len(data):
                return None
            pos += 4
            fields.append((field_num, 5, start, pos, data[pos - 4 : pos]))
    return fields if fields else None


def _protobuf_variants(data: bytes, *, _depth: int = 0) -> Iterator[bytes]:
    fields = _parse_protobuf(data)
    if not fields:
        return
    seen = {data}
    for field_num, wire_type, start, end, val in fields[:6]:
        tag_bytes = _encode_varint((field_num << 3) | wire_type)
        if wire_type == 0:
            v_res = _decode_varint(data, start + len(tag_bytes))
            if v_res is not None:
                orig_val = v_res[0]
                alt = tag_bytes + _encode_varint(orig_val ^ 1)
                for cand in (data + alt, alt + data, data[:start] + tag_bytes + _encode_varint(orig_val, overlong=True) + data[end:]):
                    if cand not in seen:
                        seen.add(cand)
                        yield cand
        elif wire_type == 2:
            alt_payload = b"krineon"
            alt_field = tag_bytes + _encode_varint(len(alt_payload)) + alt_payload
            overlong_len = tag_bytes + _encode_varint(len(val), overlong=True) + val
            neg_len = tag_bytes + b"\xff\xff\xff\xff\x0f"
            for cand in (data + alt_field, alt_field + data, data[:start] + overlong_len + data[end:], data[:start] + neg_len + data[end:]):
                if cand not in seen:
                    seen.add(cand)
                    yield cand
            if _depth + 1 < _MAX_DEPTH and val:
                inner_count = 0
                for mut_val in odd_variants(val, _depth=_depth + 1):
                    cand = data[:start] + tag_bytes + _encode_varint(len(mut_val)) + mut_val + data[end:]
                    if cand not in seen:
                        seen.add(cand)
                        yield cand
                        inner_count += 1
                        if inner_count >= 6:
                            break


def _parse_der_length(data: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(data):
        return None
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    nbytes = first & 0x7F
    if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
        return None
    length = int.from_bytes(data[pos : pos + nbytes], "big")
    return length, pos + nbytes


def _encode_der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _asn1_variants(data: bytes) -> Iterator[bytes]:
    if len(data) < 4 or data[0] != 0x30:
        return
    parsed = _parse_der_length(data, 1)
    if parsed is None:
        return
    body_len, body_off = parsed
    if body_off + body_len != len(data):
        return
    body = data[body_off:]
    # 1. BER indefinite length encoding
    yield b"\x30\x80" + body + b"\x00\x00"
    # 2. Non-minimal long-form length encoding
    if body_len < 65536:
        yield b"\x30\x82" + struct.pack(">H", body_len) + body
    # 3. Trailing garbage after valid DER structure
    yield data + b"\x00"
    # 4. Duplicate first inner TLV element inside SEQUENCE (first-vs-last attribute confusion)
    if len(body) >= 2:
        inner_len_res = _parse_der_length(body, 1)
        if inner_len_res is not None:
            ilen, ioff = inner_len_res
            if ioff + ilen <= len(body):
                first_tlv = body[: ioff + ilen]
                new_body = body + first_tlv
                yield b"\x30" + _encode_der_length(len(new_body)) + new_body


def _cbor_skip(data: bytes, pos: int) -> int | None:
    if pos >= len(data):
        return None
    ib = data[pos]
    major, ai = ib >> 5, ib & 0x1F
    pos += 1
    if ai < 24:
        val = ai
    elif ai == 24:
        if pos + 1 > len(data):
            return None
        val, pos = data[pos], pos + 1
    elif ai == 25:
        if pos + 2 > len(data):
            return None
        val, pos = struct.unpack(">H", data[pos : pos + 2])[0], pos + 2
    elif ai == 26:
        if pos + 4 > len(data):
            return None
        val, pos = struct.unpack(">I", data[pos : pos + 4])[0], pos + 4
    elif ai == 27:
        if pos + 8 > len(data):
            return None
        val, pos = struct.unpack(">Q", data[pos : pos + 8])[0], pos + 8
    else:
        return None
    if major in {0, 1, 7}:
        return pos
    if major in {2, 3}:
        return pos + val if pos + val <= len(data) else None
    if major == 4:
        for _ in range(val):
            nxt = _cbor_skip(data, pos)
            if nxt is None:
                return None
            pos = nxt
        return pos
    if major == 5:
        for _ in range(val * 2):
            nxt = _cbor_skip(data, pos)
            if nxt is None:
                return None
            pos = nxt
        return pos
    if major == 6:
        return _cbor_skip(data, pos)
    return None


def _cbor_variants(data: bytes) -> Iterator[bytes]:
    if len(data) < 3 or _cbor_skip(data, 0) != len(data):
        return
    major, ai = data[0] >> 5, data[0] & 0x1F
    # CBOR maps: small (0xA1..0xB7) AND 1-byte length maps (0xB8 <count> for >=24 keys)
    if major == 5 and (1 <= ai <= 23 or ai == 24):
        if ai <= 23:
            count, hdr_len = ai, 1
        else:
            count, hdr_len = data[1], 2
        if count < 1 or hdr_len >= len(data):
            return
        body = data[hdr_len:]
        k_end = _cbor_skip(data, hdr_len)
        if k_end is None:
            return
        first_key = data[hdr_len:k_end]
        alt_val = b"\x67krineon"
        # 1. Duplicate first key with conflicting value (COSE / WebAuthn duplicate-key differential)
        if count < 23:
            yield bytes([0xA0 | (count + 1)]) + body + first_key + alt_val
        elif count < 255:
            yield bytes([0xB8, count + 1]) + body + first_key + alt_val
        # 2. Indefinite-length CBOR map
        yield b"\xbf" + body + b"\xff"
        # 3. Non-canonical 1-byte length header for small map
        if count <= 23:
            yield bytes([0xB8, count]) + body
    # CBOR arrays: small (0x81..0x97) AND 1-byte length arrays (0x98 <count>)
    elif major == 4 and (1 <= ai <= 23 or ai == 24):
        if ai <= 23:
            count, hdr_len = ai, 1
        else:
            count, hdr_len = data[1], 2
        if count < 1 or hdr_len >= len(data):
            return
        body = data[hdr_len:]
        el_end = _cbor_skip(data, hdr_len)
        if el_end is None:
            return
        first_el = data[hdr_len:el_end]
        if count < 23:
            yield bytes([0x80 | (count + 1)]) + body + first_el
        elif count < 255:
            yield bytes([0x98, count + 1]) + body + first_el
        yield b"\x9f" + body + b"\xff"
        if count <= 23:
            yield bytes([0x98, count]) + body


def _png_variants(data: bytes) -> Iterator[bytes]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 20:
        return
    pos = 8
    chunks: list[tuple[bytes, bytes]] = []
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        if pos + 12 + length > len(data):
            return
        payload = data[pos + 8 : pos + 8 + length]
        chunks.append((ctype, payload))
        pos += 12 + length
    if not chunks:
        return

    def _pack_png(items: list[tuple[bytes, bytes]]) -> bytes:
        out = bytearray(b"\x89PNG\r\n\x1a\n")
        for ct, pl in items:
            crc = zlib.crc32(ct + pl) & 0xFFFFFFFF
            out.extend(struct.pack(">I", len(pl)) + ct + pl + struct.pack(">I", crc))
        return bytes(out)

    # 1. Mutate first non-IEND chunk payload with repaired length + CRC32
    for idx, (ct, pl) in enumerate(chunks):
        if ct != b"IEND" and pl:
            mut = bytearray(pl)
            mut[0] ^= 0x01
            mod = list(chunks)
            mod[idx] = (ct, bytes(mut))
            yield _pack_png(mod)
            break
    # 2. Insert valid tEXt chunk with exact CRC32 before IEND
    text_chunk = (b"tEXt", b"Comment\x00krineon")
    if chunks[-1][0] == b"IEND":
        yield _pack_png([*chunks[:-1], text_chunk, chunks[-1]])
    # 3. Duplicate first chunk (valid CRC32) to trigger first-vs-last chunk parser divergence
    yield _pack_png([chunks[0], chunks[0], *chunks[1:]])
    # 4. Trailing bytes after IEND
    yield data + b"\x00krineon"


def _zip_variants(data: bytes, *, _depth: int = 0) -> Iterator[bytes]:
    if not data.startswith(b"PK\x03\x04") or len(data) < 30:
        return
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            members = [(info.filename, zf.read(info.filename)) for info in zf.infolist()[:8]]
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return
    if not members:
        return

    def _pack_zip(entries: list[tuple[str, bytes]]) -> bytes:
        buf = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
                for name, content in entries:
                    out_zf.writestr(name, content)
        return buf.getvalue()

    # 1. Zip-Slip path traversal entry with valid CRC32 & central directory
    yield _pack_zip([*members, ("../../krineon.txt", b"krineon")])
    # 2. Duplicate entry filename (classic signature verifier vs extractor differential)
    first_name, _ = members[0]
    yield _pack_zip([*members, (first_name, b"krineon-shadow")])
    # 3. Prepended polyglot prefix before PK\x03\x04
    yield b"KRINEON!" + data
    # 4. Recursively mutate first member's content with recomputed ZIP CRC32
    if _depth + 1 < _MAX_DEPTH:
        first_body = members[0][1]
        for idx, mut_body in enumerate(odd_variants(first_body, _depth=_depth + 1)):
            yield _pack_zip([(first_name, mut_body), *members[1:]])
            if idx >= 4:
                break


def _looks_binary_schema(data: bytes) -> bool:
    if data.startswith((b"\x89PNG\r\n\x1a\n", b"PK\x03\x04")):
        return True
    if len(data) >= 4 and data[0] == 0x30:
        parsed = _parse_der_length(data, 1)
        if parsed and parsed[1] + parsed[0] == len(data):
            return True
    if len(data) >= 3 and ((0xA1 <= data[0] <= 0xB8) or (0x81 <= data[0] <= 0x98)) and _cbor_skip(data, 0) == len(data):
        return True
    # Only treat as Protobuf when strict wire parse succeeds AND it has non-printable tag/wire bytes
    if any(b < 0x20 and b not in (9, 10, 13) for b in data) and _parse_protobuf(data) is not None:
        return True
    return False


def _binary_variants(data: bytes, *, _depth: int = 0) -> Iterator[bytes]:
    if _is_compressed(data):
        yield from _compressed_variants(data, _depth=_depth)
        return
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        yield from _png_variants(data)
        return
    if data.startswith(b"PK\x03\x04"):
        yield from _zip_variants(data, _depth=_depth)
        return
    if len(data) >= 4 and data[0] == 0x30:
        parsed = _parse_der_length(data, 1)
        if parsed and parsed[1] + parsed[0] == len(data):
            yield from _asn1_variants(data)
            return
    if len(data) >= 3 and ((0xA1 <= data[0] <= 0xB8) or (0x81 <= data[0] <= 0x98)) and _cbor_skip(data, 0) == len(data):
        yield from _cbor_variants(data)
        return
    if _parse_protobuf(data) is not None:
        yield from _protobuf_variants(data, _depth=_depth)


def odd_variants(data: bytes, *, _depth: int = 0) -> Iterator[bytes]:
    """Every odd form of one input (including multi-depth nested codecs and binary schemas), a rule at a time."""
    if _depth < _MAX_DEPTH and (_is_compressed(data) or _looks_binary_schema(data)):
        yield from _binary_variants(data, _depth=_depth)
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if _depth < _MAX_DEPTH:
            yield from _binary_variants(data, _depth=_depth)
        return
    if len(text) > 16384:
        return
    seen = {data}
    running: list[Iterator[str]] = []
    for name, rule in _RULES.items():
        if name == "nested":
            if _depth < _MAX_DEPTH:
                running.append(_nested(text, _depth=_depth))
        else:
            running.append(rule(text))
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
