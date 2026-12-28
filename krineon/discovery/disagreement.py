"""Name what differs between two outputs, so that one cause gets one name and two causes never share one.

``{"role": "a", "id": 1}`` against ``{"role": "b", "id": 1}`` is ``role:text``. The same pair with
other names in it has the same name, but a different ``id`` is ``id:number``. Zero imports from legacy
``scripts/``.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from typing import Any, Callable

_TOKEN_RE = re.compile(r"[^\W\d][\w\u0300-\u036f]*|[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|\S")
_NAME_RE = re.compile(r"[^\W\d]\w*")
_MAX_TOKENS = 4000
_MAX_PARTS = 8
_MISSING = object()


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        return float(value)
    except (ValueError, OverflowError):
        return None


def kind(one: Any, two: Any) -> str:
    """How two values differ, whichever of them comes first."""
    if one is _MISSING or two is _MISSING:
        return "missing"
    if isinstance(one, bool) and isinstance(two, bool):
        return "yes-no"
    a, b = _number(one), _number(two)
    if isinstance(one, str) != isinstance(two, str) or (one is None) != (two is None):
        return "type"
    if a is not None and b is not None:
        if a == b or math.isclose(a, b, rel_tol=1e-9) or (math.isnan(a) and math.isnan(b)):
            return "precision"
        return "number"
    if isinstance(one, str) and isinstance(two, str):
        if {one.lower(), two.lower()} == {"true", "false"}:
            return "yes-no"
        if "".join(one.split()) == "".join(two.split()):
            return "space"
        if one.casefold() == two.casefold():
            return "case"
        folded = [unicodedata.normalize("NFKC", v).casefold() for v in (one, two)]
        return "unicode" if folded[0] == folded[1] else "text"
    return "type"


def _json_parts(one: Any, two: Any, named: Callable[[str], bool], path: str, out: set[str]) -> None:
    if isinstance(one, dict) and isinstance(two, dict):
        for key in one.keys() | two.keys():
            name = key if named(key) else "*"
            _json_parts(one.get(key, _MISSING), two.get(key, _MISSING), named, f"{path}.{name}" if path else name, out)
    elif isinstance(one, list) and isinstance(two, list):
        for a, b in zip(one, two):
            _json_parts(a, b, named, path + "[]", out)
        if len(one) != len(two):
            out.add(f"{path or 'list'}:length")
    elif type(one) is not type(two) or one != two:
        out.add(f"{path or 'value'}:{kind(one, two)}")


def _text_parts(one: str, two: str, named: Callable[[str], bool], out: set[str]) -> None:
    a, b = (_TOKEN_RE.findall(text)[:_MAX_TOKENS] for text in (one, two))
    if len(a) != len(b):  # compare what is left between the equal start and the equal end
        start = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        tails = zip(reversed(a[start:]), reversed(b[start:]))
        end = next((i for i, (x, y) in enumerate(tails) if x != y), min(len(a), len(b)) - start)
        rest = [" ".join(tokens[start : len(tokens) - end]) for tokens in (a, b)]
        a, b = [*a[:start], rest[0]], [*b[:start], rest[1]]
    before = ""
    for x, y in zip(a, b):
        if x != y:
            out.add(f"{before or 'value'}:{kind(x, y) if x and y else 'missing'}")
        elif _NAME_RE.fullmatch(x):
            before = x if named(x) else "*"


def differing_parts(one: str, two: str, named: Callable[[str], bool]) -> frozenset[str]:
    """The fields in which two outputs differ, each with the kind of difference.

    ``named`` says whether a field name belongs to the program. Other names were chosen by the input.
    """
    out: set[str] = set()
    try:
        first, second = json.loads(one), json.loads(two)
    except (ValueError, RecursionError):
        first = second = None
    if isinstance(first, (dict, list)) and isinstance(second, (dict, list)):
        _json_parts(first, second, named, "", out)
    else:
        _text_parts(one, two, named, out)
    if not out and one != two:
        out.add("value:format")
    return frozenset(sorted(out)[:_MAX_PARTS])
