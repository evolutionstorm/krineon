"""Inputs that are valid enough to be read, and odd enough for two parsers to read them differently.

Random byte changes rarely turn ``{"role":"user"}`` into a document with two roles. These rules do so
on purpose: they change one key, number, letter, path or line ending at a time. Every rule yields
nothing for data it does not apply to. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import re
import unicodedata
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


_RULES: dict[str, Callable[[str], Iterator[str]]] = {
    "number": _numbers, "json": _json, "unicode": _unicode, "path": _paths, "lines": _lines,
}  # fmt: skip


def odd_variants(data: bytes) -> Iterator[bytes]:
    """Every odd form of one text input, a rule at a time so that no rule waits for another to finish."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    if len(text) > 16384:
        return
    seen = {data}
    running = [rule(text) for rule in _RULES.values()]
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
