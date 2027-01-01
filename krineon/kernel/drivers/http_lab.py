"""Verifier-owned HTTP client, server sessions and web checks (Proof Kernel).

``ingress.kind == "http-server"`` targets are started by the Kernel, attacked with a
pure-data JSON plan, and torn down after every run, so server-side effects (command
execution, file writes, sanitizer faults, loss of service) are observed on a
disposable instance instead of being inferred from responses.

Plan format::

    {"steps": [{"method": "POST", "path": "/run", "headers": {}, "json": {}}],
     "dosCheck": {...}, "cacheCheck": {...}, "smuggleCheck": {...},
     "sqlCheck": {...}, "xssCheck": {...}, "limitCheck": {...}}

A step with ``"capture": {"csrf": "name=.csrf. value=.([^\"]+)"}`` makes ``{csrf}`` available to later
steps (rules: ``krineon/kernel/captures.py``).
``{"parallel": [step, ...]}`` inside ``steps`` sends 2 to 32 requests at the same time.
A step body is one of ``json``, ``body`` or ``bodyBase64``. Tokens such as ``{nonce}``,
``{verifierCanary}`` and ``{krineonCanaryBin}`` are replaced per run, percent-encoded
inside paths and form bodies. Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import itertools
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar

from krineon.kernel.captures import CaptureRule, capture_from_replies, plan_captures, plan_tokens
from krineon.kernel.drivers.base import SandboxUnavailableError
from krineon.kernel.spec import KernelError

Connector = Callable[[float], socket.socket]
_T = TypeVar("_T")
CHECK_KEYS = (
    "dosCheck",
    "cacheCheck",
    "smuggleCheck",
    "sqlCheck",
    "xssCheck",
    "limitCheck",
    "leakCheck",
    "interferenceCheck",
    "costCheck",
    "browserCheck",
    "browserSteps",
    "tokenLeakCheck",
)
_BODY_LIMIT = 256 * 1024
_HOP_HEADERS = frozenset(
    {"connection", "keep-alive", "transfer-encoding", "content-length", "content-encoding", "te", "upgrade"}
)
_XSS_MARK_RE = re.compile(r'<html\b[^>]*\bdata-krineon="(\d+)"', re.IGNORECASE)


@dataclass(frozen=True)
class HttpReply:
    """One response, or the transport error that replaced it (status 0)."""

    status: int = 0
    headers: tuple[tuple[str, str], ...] = ()
    body: str = ""
    error: str = ""

    def contains(self, needle: str) -> bool:
        return needle in self.body or any(needle in value for _, value in self.headers)


Send = Callable[[dict[str, Any], str], HttpReply]


def tcp_connector(host: str, port: int, *, tls: bool = False) -> Connector:
    def _connect(timeout: float) -> socket.socket:
        sock = socket.create_connection((host, port), timeout=timeout)
        return ssl.create_default_context().wrap_socket(sock, server_hostname=host) if tls else sock

    return _connect


def unix_connector(path: Path) -> Connector:
    def _connect(timeout: float) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(path))
        except OSError:
            sock.close()
            raise
        return sock

    return _connect


def substitute(value: Any, tokens: dict[str, str], *, encode: Callable[[str], str] | None = None) -> Any:
    """Replace tokens in strings nested anywhere inside ``value``.

    Every token is replaced once: a value the target sent is never expanded again.
    """
    if isinstance(value, str):
        if not tokens or "{" not in value:
            return value

        def _value(match: re.Match[str]) -> str:
            raw = tokens[match[0]]
            return encode(raw) if encode and not match[0].endswith(":raw}") else raw

        return re.sub("|".join(re.escape(k) for k in sorted(tokens, key=len, reverse=True)), _value, value)
    if isinstance(value, dict):
        return {str(k): substitute(v, tokens, encode=encode) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, tokens, encode=encode) for v in value]
    return value


def expand_step(step: Any) -> list[dict[str, Any]]:
    """Return the requests of one step: itself, or the members of its ``parallel`` group."""
    if not isinstance(step, dict):
        raise KernelError("http step must be a JSON object")
    if "parallel" not in step:
        return [step]
    group = step["parallel"]
    if len(step) != 1 or not isinstance(group, list) or not 2 <= len(group) <= 32:
        raise KernelError("a parallel step holds only a list of 2 to 32 requests")
    if any(not isinstance(item, dict) or "parallel" in item for item in group):
        raise KernelError("parallel requests must be JSON objects and cannot be nested")
    return group


def send_group(group: list[dict[str, Any]], send: Callable[[dict[str, Any]], _T]) -> list[_T]:
    """Send requests together, so that they overlap inside the target, and keep their order."""
    if len(group) == 1:
        return [send(group[0])]
    barrier = threading.Barrier(len(group))

    def _released(step: dict[str, Any]) -> _T:
        barrier.wait(timeout=10)
        return send(step)

    with ThreadPoolExecutor(max_workers=len(group)) as pool:
        return list(pool.map(_released, group))


def quote_path(value: str) -> str:
    return urllib.parse.quote(value, safe="", errors="surrogateescape")


def _quote_form(value: str) -> str:
    return urllib.parse.quote_plus(value, errors="surrogateescape")


def build_request(
    step: dict[str, Any], tokens: dict[str, str], *, host: str, extra_headers: dict[str, str] | None = None
) -> tuple[str, str, bytes]:
    """Serialize one declarative step into ``(method, path, raw HTTP/1.1 request)``."""
    if not isinstance(step, dict):
        raise KernelError("http step must be a JSON object")
    if "parallel" in step:
        raise KernelError("parallel groups are only allowed in steps and actorSteps")
    method = str(step.get("method") or "GET").upper()
    path = substitute(str(step.get("path") or "/"), tokens, encode=quote_path)
    if not method.isalpha() or not path.startswith("/") or re.search(r"[\s\x00-\x1f]", path):
        raise KernelError(f"invalid http step request line: {method} {path!r}")
    headers = {"Host": host, "Connection": "close", "Accept-Encoding": "identity"}
    raw_headers = step.get("headers") if isinstance(step.get("headers"), dict) else {}
    headers.update({str(k): str(v) for k, v in substitute(raw_headers, tokens).items()})
    headers.update(extra_headers or {})
    body = b""
    if step.get("json") is not None:
        body = json.dumps(substitute(step["json"], tokens), separators=(",", ":")).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    elif step.get("body") is not None:
        form = "x-www-form-urlencoded" in " ".join(headers.values()).lower()
        text = substitute(str(step["body"]), tokens, encode=_quote_form if form else None)
        body = text.encode("utf-8", "surrogateescape")
    elif step.get("bodyBase64") is not None:
        try:
            body = base64.b64decode(str(step["bodyBase64"]), validate=True)
        except ValueError as exc:
            raise KernelError(f"invalid bodyBase64 in http step: {exc}") from exc
        for key, raw in tokens.items():
            body = body.replace(key.encode(), raw.encode("utf-8", "surrogateescape"))
    if body or method in {"POST", "PUT", "PATCH"}:
        headers["Content-Length"] = str(len(body))
    for name, value in headers.items():
        if re.search(r"[\r\n]", name + value):
            raise KernelError("http step headers may not contain CR or LF")
    head = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    return method, path, f"{method} {path} HTTP/1.1\r\n{head}\r\n".encode("utf-8", "surrogateescape") + body


def exchange(connect: Connector, raw: bytes, *, method: str, timeout: float) -> HttpReply:
    """Send raw bytes on a fresh connection and parse one response without following redirects."""
    try:
        sock = connect(timeout)
    except OSError as exc:
        return HttpReply(error=f"connect: {type(exc).__name__}")
    try:
        sock.settimeout(timeout)
        try:
            sock.sendall(raw)
        except OSError:
            pass  # an early error response may still be readable
        response = http.client.HTTPResponse(sock, method=method)
        response.begin()
        body = response.read(_BODY_LIMIT)
        return HttpReply(response.status, tuple(response.getheaders()), body.decode("utf-8", "replace"))
    except (OSError, http.client.HTTPException) as exc:
        return HttpReply(error=f"response: {type(exc).__name__}")
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Web checks. Each returns plain observations; the predicates live in oracles.py
# ---------------------------------------------------------------------------


def _section(plan: dict[str, Any], key: str, *fields: str) -> dict[str, Any]:
    section = plan[key]
    if not isinstance(section, dict) or any(not section.get(f) for f in fields):
        raise KernelError(f"{key} requires {', '.join(fields)}")
    return section


def _carries_canary(step: Any) -> bool:
    return "{verifierCanary}" in json.dumps(step)


def _cache_check(plan: dict[str, Any], send: Send, canary: str, *, lab: bool) -> dict[str, Any]:
    cfg = _section(plan, "cacheCheck", "poisonStep", "victimStep")
    poison, victim = cfg["poisonStep"], cfg["victimStep"]
    if _carries_canary(victim) or not _carries_canary(poison):
        raise KernelError("cacheCheck: only poisonStep may carry {verifierCanary}")
    paths = [str(s.get("path") or "/") for s in (poison, victim)]
    methods = {str(s.get("method") or "GET").upper() for s in (poison, victim)}
    if methods != {"GET"} or paths[0].split("?")[0] != paths[1].split("?")[0]:
        raise KernelError("cacheCheck: poisonStep and victimStep must be GET requests for the same path")
    if not lab and any("{nonce}" not in p for p in paths):
        # Never poison an entry that a real visitor of a shared deployment could receive.
        raise KernelError("cacheCheck on a web-contract requires {nonce} in both paths to isolate the cache key")
    send(poison, "")
    seen = [send(victim, "") for _ in range(3)]
    other_key = dict(victim, path=f"{paths[1]}{'&' if '?' in paths[1] else '?'}krineon-key={secrets.token_hex(6)}")
    return {
        "victimHits": sum(r.contains(canary) for r in seen),
        "victimRequests": len(seen),
        "victimStatus": seen[-1].status,
        "otherKeyHit": send(other_key, "").contains(canary),
    }


def _smuggle_check(
    plan: dict[str, Any], send: Send, canary: str, *, tokens: dict[str, str], connect: Connector | None
) -> dict[str, Any]:
    cfg = _section(plan, "smuggleCheck", "attackRaw", "victimStep")
    if connect is None:
        raise KernelError("smuggleCheck desynchronizes shared connections: it only runs on an http-server lab target")
    if _carries_canary(cfg["victimStep"]) or not _carries_canary(cfg["attackRaw"]):
        raise KernelError("smuggleCheck: only attackRaw may carry {verifierCanary}")
    raw = substitute(str(cfg["attackRaw"]), tokens).encode("utf-8")
    hits = attempts = 0
    while attempts < 8 and not hits:
        attempts += 1
        try:
            attacker = connect(2.0)
        except OSError:
            break
        try:
            attacker.settimeout(1.0)
            attacker.sendall(raw)
            try:
                attacker.recv(65536)
            except OSError:
                pass
            hits = sum(send(cfg["victimStep"], "").contains(canary) for _ in range(2))
        except OSError:
            pass
        finally:
            attacker.close()
    # A smuggled prefix is consumed once. A canary that stays visible is stored content.
    later = [send(cfg["victimStep"], "") for _ in range(4)] if hits else []
    return {
        "victimHits": hits,
        "attempts": attempts,
        "transient": bool(later) and all(r.status and not r.contains(canary) for r in later[-2:]),
    }


def _sql_check(plan: dict[str, Any], send: Send) -> dict[str, Any]:
    """Boolean inference on conditions that only an SQL engine can evaluate."""
    cfg = _section(plan, "sqlCheck", "step", "trueMarker")
    if "{sqlCond}" not in json.dumps(cfg["step"]):
        raise KernelError("sqlCheck.step must contain {sqlCond}")
    marker, principal = str(cfg["trueMarker"]), str(cfg.get("principal") or "")
    truths = [True] * 5 + [False] * 5
    random.SystemRandom().shuffle(truths)
    observed: list[bool] = []
    answered = 0
    for truth in truths:
        rows = secrets.randbelow(5) + 2
        union = " UNION ALL ".join(f"SELECT {secrets.randbelow(9000) + 1000} AS k" for _ in range(rows))
        claimed = rows if truth else rows + secrets.randbelow(3) + 1
        condition = f"(SELECT COUNT(*) FROM ({union}) krq)={claimed}"
        if marker in condition:
            raise KernelError("sqlCheck.trueMarker must not occur inside the generated condition")
        reply = send({**cfg["step"], "__tokens__": {"{sqlCond}": condition}}, principal)
        answered += bool(reply.status)
        observed.append(reply.contains(marker))
    return {"trials": len(truths), "answered": answered, "matched": sum(a == b for a, b in zip(truths, observed))}


def _xss_check(plan: dict[str, Any], send: Send, render: Callable[[str, str], str] | None) -> dict[str, Any]:
    """Prove script execution: only running JavaScript can compute the product of two run-time numbers."""
    cfg = _section(plan, "xssCheck", "visitPath")
    if render is None:
        raise SandboxUnavailableError("xssCheck requires a headless Chromium (set KRINEON_CHROME)")
    if "{xssPayload}" not in json.dumps(cfg):
        raise KernelError("xssCheck must place {xssPayload} in visitPath or storeSteps")
    actor, victim = str(cfg.get("actorPrincipal") or ""), str(cfg.get("victimPrincipal") or "")
    if cfg.get("storeSteps") and actor and actor == victim:
        raise KernelError("xssCheck: storing and visiting as the same principal is self-XSS")
    left, right = secrets.randbelow(90000) + 10000, secrets.randbelow(90000) + 10000
    tokens = {"{xssPayload}": f"document.documentElement.dataset.krineon={left}*{right}"}
    for step in cfg.get("storeSteps") or []:
        send({**step, "__tokens__": tokens}, actor)
    path = substitute(str(cfg["visitPath"]), tokens, encode=quote_path)
    mark = _XSS_MARK_RE.search(render(path, victim))
    return {"executed": bool(mark) and int(mark.group(1)) == left * right, "victimPrincipal": victim}


def _dos_check(plan: dict[str, Any], send: Send, alive: Callable[[], bool] | None, health: str) -> dict[str, Any]:
    cfg = _section(plan, "dosCheck", "attackSteps")
    if alive is None:
        raise KernelError("dosCheck only runs on a disposable http-server lab target")
    attack = cfg["attackSteps"]
    if not isinstance(attack, list) or len(attack) > 10:
        raise KernelError("dosCheck.attackSteps must hold 1 to 10 requests: volume floods are not findings")

    def healthy() -> bool:
        return 0 < send({"method": "GET", "path": health, "__timeout__": 1.0}, "").status < 500

    before = all(healthy() for _ in range(3))
    for step in attack:
        send({**step, "__timeout__": 2.0}, "")
    window = 6.0
    deadline = time.monotonic() + window
    recovered = False
    while time.monotonic() < deadline and alive() and not recovered:
        recovered = healthy()
        if not recovered:
            time.sleep(0.25)
    return {
        "healthyBefore": before,
        "recovered": recovered,
        "processExited": not alive(),
        "attackRequests": len(attack),
        "windowSeconds": window,
    }


def _limit_check(plan: dict[str, Any], send: Send, *, tokens: dict[str, str], lab: bool) -> dict[str, Any]:
    """Send one request N times in sequence and N times at once, and compare what each did to a number.

    Every phase gets its own ``{phase}`` value, so that ``setupSteps`` can create a fresh account or
    coupon. Cookies set by ``setupSteps`` are kept, apart for every ``as`` name. ``{attempt}`` differs for every request, for servers that want an idempotency key.
    """
    cfg = _section(plan, "limitCheck", "step", "stateStep")
    if not lab:
        raise KernelError("limitCheck spends the state it tests: it only runs on an http-server lab target")
    setup, count = cfg.get("setupSteps") or [], cfg.get("requests", 10)
    if not isinstance(setup, list) or len(setup) > 10 or not isinstance(count, int) or not 4 <= count <= 32:
        raise KernelError("limitCheck takes at most 10 setupSteps and 4 to 32 requests")
    rules = plan_captures(cfg["stateStep"])
    if len(rules) != 1:
        raise KernelError("limitCheck.stateStep needs exactly one capture: the number that the limit protects")
    if "{phase}" not in json.dumps([setup, cfg["step"]]):
        raise KernelError("limitCheck needs {phase} in setupSteps or step, so that every phase starts fresh")

    def _phase(together: bool) -> dict[str, Any]:
        known = {**tokens, "{phase}": secrets.token_hex(6)}
        jars: dict[str, dict[str, str]] = {}

        def _one(step: dict[str, Any]) -> HttpReply:
            headers = dict(step.get("headers") or {})
            if cookies := jars.get(str(step.get("as") or "")):
                headers.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
            return send({**step, "headers": headers, "__tokens__": {**known, "{attempt}": secrets.token_hex(8)}}, "")

        def _state() -> float:
            value = capture_from_replies(rules, [_one(cfg["stateStep"])]).get(rules[0].name, b"").decode("utf-8", "replace")
            if not re.fullmatch(r"-?\d{1,15}(?:\.\d{1,6})?", value):
                raise KernelError(f"limitCheck: the state is not a number: {value[:40]!r}")
            return float(value)

        for step in setup:
            reply = _one(step)
            for name, value in reply.headers:
                if name.lower() == "set-cookie" and "=" in value:
                    jars.setdefault(str(step.get("as") or ""), {}).update([value.split(";", 1)[0].strip().split("=", 1)])
            known.update(plan_tokens(capture_from_replies(plan_captures(step), [reply])))
        before = _state()
        if together:
            replies = send_group([cfg["step"]] * count, _one)
        else:
            replies = [_one(cfg["step"]) for _ in range(count)]
        after = _state()
        _one(cfg["step"])  # one more: a limit that was reached lets nothing else through
        return {
            "effect": round(after - before, 6),
            "accepted": sum(200 <= reply.status < 400 for reply in replies),
            "limitReached": _state() == after,
        }

    sequential = [_phase(False)]
    races: list[dict[str, Any]] = []
    while len(races) < 5 and not any(abs(r["effect"]) > abs(sequential[0]["effect"]) for r in races):
        races.append(_phase(True))
    sequential.append(_phase(False))
    return {"requests": count, "sequential": sequential, "race": max(races, key=lambda r: abs(r["effect"])), "races": len(races)}


def _run_visitor_steps(
    steps: list[dict[str, Any]],
    send: Send,
    known: dict[str, str],
    jars: dict[str, dict[str, str]],
    *,
    protected_tokens: set[str] | None = None,
) -> list[HttpReply]:
    replies: list[HttpReply] = []
    for step in steps:
        actor = str(step.get("as") or "")
        headers = dict(step.get("headers") or {})
        if cookies := jars.get(actor):
            headers.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
        reply = send({**step, "headers": headers, "__tokens__": {**known, "{attempt}": secrets.token_hex(8)}}, "")
        replies.append(reply)
        for name, value in reply.headers:
            if name.lower() == "set-cookie" and "=" in value:
                jars.setdefault(actor, {}).update([value.split(";", 1)[0].strip().split("=", 1)])
        captured = plan_tokens(capture_from_replies(plan_captures(step), [reply]))
        for tk, tv in captured.items():
            if not protected_tokens or tk not in protected_tokens:
                known[tk] = tv
    return replies


def _leak_check(plan: dict[str, Any], send: Send, canary: str, *, tokens: dict[str, str], lab: bool) -> dict[str, Any]:
    """Prove cross-visitor data disclosure or unauthorized cross-visitor state mutation on an http-server lab."""
    cfg = _section(plan, "leakCheck", "attackerSteps")
    if not lab:
        raise KernelError("leakCheck only runs on a disposable http-server lab target")
    victim_steps = cfg.get("victimSteps") if cfg.get("victimSteps") is not None else []
    attacker_steps = cfg["attackerSteps"]
    control_steps = cfg.get("controlSteps") or []
    verify_step = cfg.get("verifyStep")
    trigger_step = cfg.get("triggerStep")
    mode = str(cfg.get("mode") or ("write" if verify_step else "read"))
    concurrent = bool(cfg.get("concurrent", False))
    poll_attempts = max(1, min(6, int(cfg.get("pollAttempts") or 1)))
    if mode == "cross-step":
        if not isinstance(victim_steps, list) or len(victim_steps) > 10:
            raise KernelError("leakCheck.victimSteps must be a list of at most 10 requests")
    else:
        if not isinstance(victim_steps, list) or not 1 <= len(victim_steps) <= 10:
            raise KernelError("leakCheck.victimSteps must list 1 to 10 requests")
        if not _carries_canary(victim_steps):
            raise KernelError("leakCheck: victimSteps must place {verifierCanary}")
    if not isinstance(attacker_steps, list) or not 1 <= len(attacker_steps) <= 10:
        raise KernelError("leakCheck.attackerSteps must list 1 to 10 requests")
    if _carries_canary(attacker_steps) or _carries_canary(control_steps):
        raise KernelError("leakCheck: attackerSteps/controlSteps may not carry {verifierCanary}")

    attacker_mark = f"KRINEON-ATK-{secrets.token_hex(8)}"
    victim_phase = secrets.token_hex(6)
    attacker_phase = secrets.token_hex(6)
    v_tokens = {**tokens, "{phase}": victim_phase, "{victimPhase}": victim_phase}
    v_jars: dict[str, dict[str, str]] = {}

    if concurrent and mode == "read":
        leaked = False
        atk_status = 0
        attempts = 0
        for _ in range(4):
            attempts += 1
            vp, ap = secrets.token_hex(6), secrets.token_hex(6)
            vt = {**tokens, "{phase}": vp, "{victimPhase}": vp}
            at = {**tokens, "{phase}": ap, "{attackerPhase}": ap, "{attackerCanary}": attacker_mark}
            vj, aj = {}, {}
            with ThreadPoolExecutor(max_workers=2) as pool:
                barrier = threading.Barrier(2)

                def _run_v() -> list[HttpReply]:
                    barrier.wait(timeout=5)
                    return _run_visitor_steps(victim_steps, send, vt, vj)

                def _run_a() -> list[HttpReply]:
                    barrier.wait(timeout=5)
                    return _run_visitor_steps(attacker_steps, send, at, aj)

                fv = pool.submit(_run_v)
                fa = pool.submit(_run_a)
                fv.result()
                a_replies = fa.result()
            hit = next((r for r in a_replies if r.contains(canary)), None)
            if hit is not None:
                leaked = True
                atk_status = hit.status
                break
            if a_replies:
                atk_status = a_replies[-1].status
        return {
            "mode": "read",
            "concurrent": True,
            "attempts": attempts,
            "canaryLeaked": leaked,
            "attackerStatus": atk_status,
            "controlLeaked": False,
        }

    _run_visitor_steps(victim_steps, send, v_tokens, v_jars)
    shared_from_victim = {k: v for k, v in v_tokens.items() if k not in tokens and k not in {"{phase}", "{victimPhase}"}}
    victim_prefixed = {
        (f"{{victim.{k[1:-1]}}}" if not k.endswith(":raw}") else f"{{victim.{k[1:-5]}:raw}}"): v
        for k, v in shared_from_victim.items()
    }
    protected = set(shared_from_victim) | set(victim_prefixed)
    a_tokens = {
        **tokens,
        **shared_from_victim,
        **victim_prefixed,
        "{phase}": attacker_phase,
        "{attackerPhase}": attacker_phase,
        "{attackerCanary}": attacker_mark,
    }
    a_jars: dict[str, dict[str, str]] = {}

    if mode == "write":
        if not isinstance(verify_step, dict):
            raise KernelError("leakCheck in write mode requires verifyStep")
        before = _run_visitor_steps([verify_step], send, v_tokens, v_jars)[-1]
        had_before = before.contains(canary)
        control_mutated = False
        if control_steps:
            c_tokens = {
                **tokens,
                **{k: f"other-{secrets.token_hex(6)}" for k in (*shared_from_victim, *victim_prefixed)},
                "{phase}": secrets.token_hex(6),
                "{attackerCanary}": attacker_mark,
            }
            _run_visitor_steps(control_steps, send, c_tokens, {}, protected_tokens=protected)
            mid = _run_visitor_steps([verify_step], send, v_tokens, v_jars)[-1]
            control_mutated = (not mid.contains(canary)) or mid.contains(attacker_mark)
        a_replies = _run_visitor_steps(attacker_steps, send, a_tokens, a_jars, protected_tokens=protected)
        after = _run_visitor_steps([verify_step], send, v_tokens, v_jars)[-1]
        mutated = after.contains(attacker_mark) or (had_before and not after.contains(canary))
        return {
            "mode": "write",
            "concurrent": False,
            "victimHadCanaryBefore": had_before,
            "victimMutated": mutated,
            "controlMutated": control_mutated,
            "attackerStatus": a_replies[-1].status if a_replies else 0,
        }

    control_leaked = False
    if control_steps:
        c_tokens = {
            **tokens,
            **{k: f"other-{secrets.token_hex(6)}" for k in (*shared_from_victim, *victim_prefixed)},
            "{phase}": secrets.token_hex(6),
        }
        c_replies = _run_visitor_steps(control_steps, send, c_tokens, {}, protected_tokens=protected)
        control_leaked = any(r.contains(canary) for r in c_replies)
    if isinstance(trigger_step, dict):
        _run_visitor_steps([trigger_step], send, v_tokens, v_jars)
    a_replies: list[HttpReply] = []
    hit: HttpReply | None = None
    poll_delays = (0.05, 0.1, 0.2, 0.3, 0.4)
    for attempt in range(poll_attempts):
        if attempt > 0:
            time.sleep(poll_delays[min(attempt - 1, len(poll_delays) - 1)])
        a_replies = _run_visitor_steps(attacker_steps, send, a_tokens, a_jars, protected_tokens=protected)
        hit = next((r for r in a_replies if r.contains(canary)), None)
        if hit is not None:
            break
    return {
        "mode": "read",
        "concurrent": False,
        "canaryLeaked": hit is not None,
        "attackerStatus": hit.status if hit is not None else (a_replies[-1].status if a_replies else 0),
        "controlLeaked": control_leaked,
    }


_INTERF_VAR_RE = re.compile(
    r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|"
    r"\b[0-9a-fA-F]{8,}\b|\d+"
)


def _json_leaves(value: Any, path: str = "") -> dict[str, str]:
    if isinstance(value, dict):
        return {k: v for key, item in value.items() for k, v in _json_leaves(item, f"{path}/{key}").items()}
    if isinstance(value, list):
        return {k: v for idx, item in enumerate(value) for k, v in _json_leaves(item, f"{path}/{idx}").items()}
    return {path or "/": json.dumps(value) if not isinstance(value, str) else value}


def _obs_signature(reply: HttpReply, phase: str) -> tuple[int, str, dict[str, str]]:
    clean = reply.body.replace(phase, "<PHASE>")
    shape = hashlib.sha256(_INTERF_VAR_RE.sub("0", clean).encode("utf-8")).hexdigest()[:16]
    try:
        leaves = _json_leaves(json.loads(clean))
    except ValueError:
        leaves = {"/": clean}
    return reply.status, shape, leaves


def _typed_json_leaves(value: Any, path: str = "") -> dict[str, Any]:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            out.update(_typed_json_leaves(v, f"{path}/{k}"))
        return out
    if isinstance(value, list):
        out = {}
        for idx, v in enumerate(value[:16]):
            out.update(_typed_json_leaves(v, f"{path}/{idx}"))
        return out
    return {path or "/": value}


def _interference_check(plan: dict[str, Any], send: Send, *, tokens: dict[str, str], lab: bool) -> dict[str, Any]:
    """Compare serial permutations vs overlapped execution, or verify lifecycle-bypass / metamorphic state-drift."""
    raw_cfg = plan.get("interferenceCheck")
    if not isinstance(raw_cfg, dict):
        raise KernelError("interferenceCheck must be a JSON object")
    if not lab:
        raise KernelError("interferenceCheck only runs on a disposable http-server lab target")
    mode = str(raw_cfg.get("mode") or "serializability")
    if mode == "lifecycle":
        cfg = _section(plan, "interferenceCheck", "revokeStep", "goalStep")
        setup = cfg.get("setupSteps") if cfg.get("setupSteps") is not None else []
        revoke_step, goal_step = cfg["revokeStep"], cfg["goalStep"]
        skip_pre = bool(cfg.get("skipPreRead", False))
        if not isinstance(setup, list) or len(setup) > 10 or not isinstance(revoke_step, dict) or not isinstance(goal_step, dict):
            raise KernelError("interferenceCheck(lifecycle) requires setupSteps, revokeStep, and goalStep")
        phase = secrets.token_hex(6)
        known = {**tokens, "{phase}": phase}
        jars: dict[str, dict[str, str]] = {}
        _run_visitor_steps(setup, send, known, jars)
        if skip_pre:
            base_r = HttpReply()
            base_ok = True
        else:
            base_r = _run_visitor_steps([goal_step], send, known, jars)[0]
            base_ok = 200 <= base_r.status < 400
        rev_r = _run_visitor_steps([revoke_step], send, known, jars)[0]
        after_r = _run_visitor_steps([goal_step], send, known, jars)[0]
        rev_ok = 200 <= rev_r.status < 400
        after_ok = 200 <= after_r.status < 400
        return {
            "mode": "lifecycle",
            "serialStable": base_ok and rev_ok,
            "interferenceObserved": base_ok and rev_ok and after_ok,
            "baselineStatus": base_r.status,
            "revokeStatus": rev_r.status,
            "afterRevokeStatus": after_r.status,
        }
    if mode == "drift":
        cfg = _section(plan, "interferenceCheck", "baselineSteps", "driftedSteps", "observeStep")
        base_steps, drift_steps, obs_step = cfg["baselineSteps"], cfg["driftedSteps"], cfg["observeStep"]
        if not isinstance(base_steps, list) or not isinstance(drift_steps, list) or not isinstance(obs_step, dict):
            raise KernelError("interferenceCheck(drift) requires baselineSteps, driftedSteps, and observeStep")
        watch = frozenset(
            cfg.get("watchFields")
            or (
                "role",
                "admin",
                "is_admin",
                "isAdmin",
                "permissions",
                "scope",
                "tier",
                "balance",
                "credits",
                "quota",
                "flags",
                "mask",
            )
        )

        def _run_seq(seq: list[dict[str, Any]]) -> tuple[HttpReply, dict[str, Any]]:
            phase = secrets.token_hex(6)
            known = {**tokens, "{phase}": phase}
            jars: dict[str, dict[str, str]] = {}
            _run_visitor_steps(seq, send, known, jars)
            rep = _run_visitor_steps([obs_step], send, known, jars)[0]
            try:
                leaves = _typed_json_leaves(json.loads(rep.body))
            except ValueError:
                leaves = {}
            return rep, leaves

        b1_rep, b1 = _run_seq(base_steps)
        b2_rep, b2 = _run_seq(base_steps)
        volatile = {k for k in b1.keys() | b2.keys() if b1.get(k) != b2.get(k)}
        stable = (200 <= b1_rep.status < 400) and (b1_rep.status == b2_rep.status)
        d_rep, dm = _run_seq(drift_steps)
        drifts: list[str] = []
        if stable and 200 <= d_rep.status < 400:
            for k, v in dm.items():
                if k in volatile:
                    continue
                leaf = k.rsplit("/", 1)[-1].rsplit(".", 1)[-1]
                if leaf not in watch:
                    continue
                bv = b1.get(k)
                if leaf in {"admin", "is_admin", "isAdmin"} and bv is False and v is True:
                    drifts.append(f"{k}: False -> True")
                elif leaf in {"role", "tier"} and isinstance(v, str) and isinstance(bv, str) and v != bv and any(w in v.lower() for w in ("admin", "owner", "super", "pro", "enterprise")):
                    drifts.append(f"{k}: {bv!r} -> {v!r}")
                elif leaf in {"balance", "credits", "quota"} and isinstance(v, (int, float)) and not isinstance(v, bool) and v < 0:
                    drifts.append(f"{k}: negative value {v}")
                elif leaf in {"mask", "flags", "permissions"} and isinstance(v, int) and isinstance(bv, int) and not isinstance(v, bool) and (v & ~bv) != 0:
                    drifts.append(f"{k}: bitmask expanded {bv} -> {v}")
        return {
            "mode": "drift",
            "serialStable": stable,
            "interferenceObserved": bool(drifts),
            "drifts": drifts[:10],
            "baselineStatus": b1_rep.status,
            "driftedStatus": d_rep.status,
        }

    cfg = _section(plan, "interferenceCheck", "concurrentSteps", "observeSteps")
    setup = cfg.get("setupSteps") or []
    group = cfg["concurrentSteps"]
    observe = cfg["observeSteps"]
    if not isinstance(setup, list) or len(setup) > 10:
        raise KernelError("interferenceCheck.setupSteps must list at most 10 requests")
    if not isinstance(group, list) or not 2 <= len(group) <= 16:
        raise KernelError("interferenceCheck.concurrentSteps must list 2 to 16 requests")
    if not isinstance(observe, list) or not 1 <= len(observe) <= 6:
        raise KernelError("interferenceCheck.observeSteps must list 1 to 6 requests")
    if "{phase}" not in json.dumps([setup, group, observe]):
        raise KernelError("interferenceCheck needs {phase} so every trial starts on fresh state")

    def _trial(order: list[int] | None) -> tuple[list[int], list[tuple[int, str, dict[str, str]]]]:
        phase = secrets.token_hex(6)
        known = {**tokens, "{phase}": phase}
        jars: dict[str, dict[str, str]] = {}
        _run_visitor_steps(setup, send, known, jars)

        def _one(step: dict[str, Any]) -> HttpReply:
            actor = str(step.get("as") or "")
            headers = dict(step.get("headers") or {})
            if cookies := jars.get(actor):
                headers.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
            return send({**step, "headers": headers, "__tokens__": {**known, "{attempt}": secrets.token_hex(8)}}, "")

        if order is None:
            raced = send_group(group, _one)
        else:
            raced = [_one(group[i]) for i in order]
        obs_replies = _run_visitor_steps(observe, send, known, jars)
        return [r.status for r in raced], [_obs_signature(r, phase) for r in obs_replies]

    step_keys = [json.dumps(s, sort_keys=True) for s in group]
    orders: list[list[int]] = []
    seen_orders: set[tuple[str, ...]] = set()
    if len(group) <= 4:
        for perm in itertools.permutations(range(len(group))):
            sig = tuple(step_keys[i] for i in perm)
            if sig not in seen_orders:
                seen_orders.add(sig)
                orders.append(list(perm))
    else:
        for cand in (list(range(len(group))), list(reversed(range(len(group))))):
            sig = tuple(step_keys[i] for i in cand)
            if sig not in seen_orders:
                seen_orders.add(sig)
                orders.append(cand)

    serial_a = [_trial(o)[1] for o in orders]
    serial_b = [_trial(o)[1] for o in orders]
    # Fields whose value changes between identical serial runs (timestamps, request IDs, counters) are volatile.
    volatile: list[set[str]] = [set() for _ in range(len(observe))]
    stable = True
    for run_a, run_b in zip(serial_a, serial_b):
        for pos, ((st_a, sh_a, lv_a), (st_b, sh_b, lv_b)) in enumerate(zip(run_a, run_b)):
            if (st_a, sh_a) != (st_b, sh_b):
                stable = False
            for k in lv_a.keys() | lv_b.keys():
                if lv_a.get(k) != lv_b.get(k):
                    volatile[pos].add(k)

    def _project(obs: list[tuple[int, str, dict[str, str]]]) -> tuple[tuple[int, str, tuple[tuple[str, str], ...]], ...]:
        return tuple(
            (st, sh, tuple(sorted((k, v) for k, v in lv.items() if k not in volatile[pos])))
            for pos, (st, sh, lv) in enumerate(obs)
        )

    allowed = {_project(state) for state in serial_a}
    interference = False
    diff = ""
    attempts = 0
    if stable:
        for _ in range(5):
            attempts += 1
            raced_statuses, state = _trial(None)
            if any(st in {0, 429, 503} for st in raced_statuses) or any(st in {0, 429, 503} for st, _, _ in state):
                continue
            projected = _project(state)
            if projected not in allowed:
                interference = True
                diff = f"concurrent={projected} not in serial={sorted(allowed)}"[:240]
                break
    return {
        "serialStable": stable,
        "serialOrders": len(orders),
        "volatileFields": sorted({k for s in volatile for k in s}),
        "interferenceObserved": interference,
        "concurrentAttempts": attempts,
        "difference": diff,
    }


def _cost_check(plan: dict[str, Any], send: Send, *, tokens: dict[str, str], lab: bool) -> dict[str, Any]:
    """Measure server latency amplification between a benign control request and a small attack request."""
    cfg = _section(plan, "costCheck", "benignStep", "attackStep")
    if not lab:
        raise KernelError("costCheck only runs on a disposable http-server lab target")
    benign = cfg["benignStep"]
    attack = cfg["attackStep"]
    min_ratio = float(cfg.get("minRatio") or 8.0)
    min_attack = float(cfg.get("minAttackSeconds") or 0.3)
    _, _, benign_raw = build_request(benign, tokens, host="127.0.0.1")
    _, _, attack_raw = build_request(attack, tokens, host="127.0.0.1")
    if len(attack_raw) > 8192:
        raise KernelError("costCheck.attackStep exceeds 8192 bytes: large floods are not algorithmic amplification")

    # Warm up once
    send({**benign, "__timeout__": 5.0}, "")
    benign_times: list[float] = []
    benign_status = 0
    for _ in range(3):
        t0 = time.monotonic()
        rep = send({**benign, "__timeout__": 5.0}, "")
        benign_times.append(time.monotonic() - t0)
        benign_status = rep.status
    benign_med = sorted(benign_times)[1]

    t0 = time.monotonic()
    atk_rep = send({**attack, "__timeout__": 10.0}, "")
    attack_s = time.monotonic() - t0

    t0 = time.monotonic()
    after_rep = send({**benign, "__timeout__": 5.0}, "")
    after_s = time.monotonic() - t0

    ratio = attack_s / max(benign_med, 0.001)
    return {
        "benignSeconds": round(benign_med, 4),
        "attackSeconds": round(attack_s, 4),
        "benignAfterSeconds": round(after_s, 4),
        "ratio": round(ratio, 2),
        "benignBytes": len(benign_raw),
        "attackBytes": len(attack_raw),
        "benignStatus": benign_status,
        "attackStatus": atk_rep.status,
        "benignAfterStatus": after_rep.status,
        "minRatio": min_ratio,
        "minAttackSeconds": min_attack,
    }


BrowserExecutor = Callable[[str, list[dict[str, Any]], dict[str, str]], dict[str, Any]]


def _cdp_ws_handshake(sock: socket.socket, host: str, port: int, ws_path: str) -> None:
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req = (
        f"GET {ws_path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    sock.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    if b"101 " not in buf.split(b"\r\n", 1)[0]:
        raise SandboxUnavailableError(f"CDP websocket handshake failed: {buf[:120]!r}")


def _cdp_ws_send_text(sock: socket.socket, text: str) -> None:
    data = text.encode("utf-8")
    mask = secrets.token_bytes(4)
    n = len(data)
    if n < 126:
        hdr = bytes([0x81, 0x80 | n])
    elif n < 65536:
        hdr = bytes([0x81, 0x80 | 126]) + n.to_bytes(2, "big")
    else:
        hdr = bytes([0x81, 0x80 | 127]) + n.to_bytes(8, "big")
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    sock.sendall(hdr + mask + masked)


def _cdp_ws_recv_text(sock: socket.socket) -> str:
    def _exact(n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = sock.recv(n - len(out))
            if not chunk:
                raise EOFError("CDP socket closed")
            out.extend(chunk)
        return bytes(out)

    while True:
        hdr = _exact(2)
        op = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        length = hdr[1] & 0x7F
        if length == 126:
            length = int.from_bytes(_exact(2), "big")
        elif length == 127:
            length = int.from_bytes(_exact(8), "big")
        mask = _exact(4) if masked else b""
        payload = _exact(length)
        if masked:
            payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        if op == 0x8:
            raise EOFError("CDP close frame")
        if op == 0x9:
            continue
        if op in (0x1, 0x0):
            return payload.decode("utf-8", "replace")


def _eval_visible_assertions(visible_text: str, checks: list[dict[str, Any]]) -> tuple[bool, list[dict[str, Any]]]:
    results: list[dict[str, Any]] = []
    all_ok = True
    for chk in checks:
        contains = chk.get("contains")
        not_contains = chk.get("notContains")
        must_have = [str(contains)] if isinstance(contains, str) else [str(x) for x in (contains or ())]
        must_not = [str(not_contains)] if isinstance(not_contains, str) else [str(x) for x in (not_contains or ())]
        missing = [s for s in must_have if s and s not in visible_text]
        forbidden = [s for s in must_not if s and s in visible_text]
        ok = not missing and not forbidden
        if not ok:
            all_ok = False
        results.append({"ok": ok, "missing": missing, "forbiddenFound": forbidden})
    return all_ok, results


def _run_browser_session_cdp(
    chromium: str,
    base_url: str,
    steps: list[dict[str, Any]],
    *,
    profile_dir: Path,
    timeout: float = 25.0,
) -> dict[str, Any]:
    cdp_port = free_port()
    cmd = [
        chromium,
        "--headless",
        "--disable-gpu",
        "--no-first-run",
        "--disable-extensions",
        "--disable-background-networking",
        f"--user-data-dir={profile_dir}",
        f"--remote-debugging-port={cdp_port}",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "about:blank",
    ]
    if os.environ.get("KRINEON_CHROME_NO_SANDBOX") == "1":
        cmd.insert(1, "--no-sandbox")
    env = {"PATH": os.defpath, "HOME": str(profile_dir), "TMPDIR": str(profile_dir), "LANG": "C.UTF-8"}
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    visible_text = ""
    assertion_specs: list[dict[str, Any]] = []
    executed = 0
    try:
        ws_url = ""
        deadline = time.monotonic() + min(10.0, timeout)
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                conn = http.client.HTTPConnection("127.0.0.1", cdp_port, timeout=1.0)
                conn.request("GET", "/json")
                resp = conn.getresponse()
                targets = json.loads(resp.read().decode("utf-8", "replace"))
                conn.close()
                for t in targets:
                    if isinstance(t, dict) and t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        ws_url = str(t["webSocketDebuggerUrl"])
                        break
                if ws_url:
                    break
            except Exception:
                time.sleep(0.05)
        if not ws_url:
            raise SandboxUnavailableError("headless Chromium CDP did not become ready")
        parsed = urllib.parse.urlsplit(ws_url)
        ws_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        with socket.create_connection(("127.0.0.1", cdp_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            _cdp_ws_handshake(sock, "127.0.0.1", cdp_port, ws_path)
            msg_id = 1

            def _cdp(method: str, params: dict[str, Any]) -> dict[str, Any]:
                nonlocal msg_id
                cid = msg_id
                msg_id += 1
                _cdp_ws_send_text(sock, json.dumps({"id": cid, "method": method, "params": params}))
                end = time.monotonic() + min(6.0, timeout)
                while time.monotonic() < end:
                    obj = json.loads(_cdp_ws_recv_text(sock))
                    if obj.get("id") == cid:
                        return obj
                return {}

            _cdp("Page.enable", {})
            for step in steps:
                action = str(step.get("action") or "goto").strip().lower()
                if action == "goto":
                    rel = str(step.get("path") or step.get("url") or "/")
                    target_url = rel if rel.startswith("http://127.0.0.1:") else f"{base_url.rstrip('/')}/{rel.lstrip('/')}"
                    _cdp("Page.navigate", {"url": target_url})
                    time.sleep(float(step.get("waitSeconds") or 0.35))
                    executed += 1
                elif action == "click":
                    sel = json.dumps(str(step.get("selector") or ""))
                    _cdp(
                        "Runtime.evaluate",
                        {
                            "expression": f"(() => {{ const el = document.querySelector({sel}); if (el) el.click(); return !!el; }})()",
                            "awaitPromise": True,
                            "returnByValue": True,
                        },
                    )
                    time.sleep(float(step.get("waitSeconds") or 0.35))
                    executed += 1
                elif action == "fill":
                    sel = json.dumps(str(step.get("selector") or ""))
                    val = json.dumps(str(step.get("value") or ""))
                    _cdp(
                        "Runtime.evaluate",
                        {
                            "expression": f"(() => {{ const el = document.querySelector({sel}); if (el) {{ el.value = {val}; el.dispatchEvent(new Event('input', {{bubbles:true}})); }} return !!el; }})()",
                            "returnByValue": True,
                        },
                    )
                    executed += 1
                elif action == "wait":
                    time.sleep(min(5.0, float(step.get("seconds") or 0.25)))
                    executed += 1
                elif action == "assertvisible":
                    assertion_specs.append(step)
                    executed += 1
            rep = _cdp(
                "Runtime.evaluate",
                {
                    "expression": "(document.body && (document.body.innerText || document.body.textContent)) || ''",
                    "returnByValue": True,
                },
            )
            visible_text = str(((rep.get("result") or {}).get("result") or {}).get("value") or "")
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except Exception:
            proc.kill()
            proc.wait()
    ok, chk_results = _eval_visible_assertions(visible_text, assertion_specs)
    return {
        "ran": True,
        "isolatedProfile": True,
        "stepsExecuted": executed,
        "visibleText": visible_text[:16384],
        "visibleAssertionsPassed": ok,
        "visibleChecks": chk_results,
    }


def _run_browser_session_playwright(
    base_url: str,
    steps: list[dict[str, Any]],
    *,
    profile_dir: Path,
    timeout: float = 25.0,
) -> dict[str, Any] | None:
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except Exception:
        return None
    visible_text = ""
    assertion_specs: list[dict[str, Any]] = []
    executed = 0
    args = ["--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"]
    if os.environ.get("KRINEON_CHROME_NO_SANDBOX") == "1":
        args.append("--no-sandbox")
    with sync_playwright() as pw:
        ctx = pw.chromium.launch_persistent_context(
            str(profile_dir),
            headless=True,
            args=args,
        )
        try:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.set_default_timeout(int(timeout * 1000))
            for step in steps:
                action = str(step.get("action") or "goto").strip().lower()
                if action == "goto":
                    rel = str(step.get("path") or step.get("url") or "/")
                    target_url = rel if rel.startswith("http://127.0.0.1:") else f"{base_url.rstrip('/')}/{rel.lstrip('/')}"
                    page.goto(target_url, wait_until="domcontentloaded")
                    if step.get("waitSeconds"):
                        time.sleep(min(5.0, float(step["waitSeconds"])))
                    executed += 1
                elif action == "click":
                    page.click(str(step.get("selector") or ""))
                    time.sleep(min(5.0, float(step.get("waitSeconds") or 0.25)))
                    executed += 1
                elif action == "fill":
                    page.fill(str(step.get("selector") or ""), str(step.get("value") or ""))
                    executed += 1
                elif action == "wait":
                    time.sleep(min(5.0, float(step.get("seconds") or 0.25)))
                    executed += 1
                elif action == "assertvisible":
                    assertion_specs.append(step)
                    executed += 1
            visible_text = page.inner_text("body")
        finally:
            ctx.close()
    ok, chk_results = _eval_visible_assertions(visible_text, assertion_specs)
    return {
        "ran": True,
        "isolatedProfile": True,
        "stepsExecuted": executed,
        "visibleText": visible_text[:16384],
        "visibleAssertionsPassed": ok,
        "visibleChecks": chk_results,
    }


def dual_browser_executor(send: Send) -> BrowserExecutor:
    """Return a dual-profile isolated browser runner backed by Playwright or headless Chromium CDP."""

    def _run_principal(principal: str, steps: list[dict[str, Any]], tokens: dict[str, str]) -> dict[str, Any]:
        substituted = [substitute(dict(s), tokens) for s in steps]
        chromium = find_chromium()

        class _Proxy(http.server.BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(min(length, _BODY_LIMIT)) if length > 0 else b""
                forwarded = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower() not in _HOP_HEADERS and k.lower() != "host"
                }
                step_doc: dict[str, Any] = {"method": self.command, "path": self.path, "headers": forwarded}
                if raw_body:
                    step_doc["bodyBase64"] = base64.b64encode(raw_body).decode("ascii")
                try:
                    reply = send(step_doc, principal)
                except KernelError:
                    reply = HttpReply(403)
                body = reply.body.encode("utf-8", "surrogateescape")
                self.send_response(reply.status or 502)
                for name, value in reply.headers:
                    if name.lower() not in _HOP_HEADERS:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_PATCH = _handle
            do_DELETE = _handle
            do_HEAD = _handle
            do_OPTIONS = _handle

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base_url = f"http://127.0.0.1:{server.server_port}"
            with tempfile.TemporaryDirectory(prefix=f"krineon-browser-{principal}-", ignore_cleanup_errors=True) as prof:
                prof_dir = Path(prof)
                pw_res = _run_browser_session_playwright(base_url, substituted, profile_dir=prof_dir)
                if pw_res is not None:
                    return pw_res
                if chromium is None:
                    raise SandboxUnavailableError(
                        "dual-browser verification requires Playwright or headless Chromium (set KRINEON_CHROME)"
                    )
                return _run_browser_session_cdp(chromium, base_url, substituted, profile_dir=prof_dir)
        finally:
            server.shutdown()
            server.server_close()

    return _run_principal


def _browser_check(
    plan: dict[str, Any],
    send: Send,
    canary: str,
    *,
    tokens: dict[str, str],
    run_browser: BrowserExecutor | None = None,
) -> dict[str, Any]:
    """Execute a 2-principal isolated-browser confused-deputy / authz / cross-tenant check."""
    cfg = plan.get("browserCheck")
    if cfg is None and isinstance(plan.get("browserSteps"), list):
        raw_steps = [s for s in plan["browserSteps"] if isinstance(s, dict)]
        cfg = {
            "ownerPrincipal": plan.get("ownerPrincipal") or "victim",
            "actorPrincipal": plan.get("actorPrincipal") or "attacker",
            "attackerBeforeStep": plan.get("attackerBeforeStep"),
            "attackerAfterStep": plan.get("attackerAfterStep"),
            "ownerSeedStep": plan.get("ownerSeedStep"),
            "ownerStateCheckStep": plan.get("ownerStateCheckStep"),
            "attackerBrowserSteps": [s for s in raw_steps if str(s.get("principal") or "").lower() in {"attacker", "actor"}],
            "victimBrowserSteps": [s for s in raw_steps if str(s.get("principal") or "").lower() in {"victim", "owner"}],
        }
    if not isinstance(cfg, dict):
        raise KernelError("browserCheck must be a JSON object")

    owner = str(cfg.get("ownerPrincipal") or plan.get("ownerPrincipal") or "victim").strip()
    actor = str(cfg.get("actorPrincipal") or plan.get("actorPrincipal") or "attacker").strip()
    if not owner or not actor or owner == actor:
        raise KernelError("browserCheck requires distinct ownerPrincipal and actorPrincipal")

    attacker_steps = [s for s in (cfg.get("attackerBrowserSteps") or ()) if isinstance(s, dict)]
    victim_steps = [s for s in (cfg.get("victimBrowserSteps") or ()) if isinstance(s, dict)]
    if not victim_steps:
        raise KernelError("browserCheck requires non-empty victimBrowserSteps")

    executor = run_browser if run_browser is not None else dual_browser_executor(send)
    denied_codes = {int(c) for c in (cfg.get("attackerExpectedDeniedStatuses") or (401, 403, 404))}

    # Per-principal cookie jars for http-server mode when login steps are declared
    principal_jars: dict[str, dict[str, str]] = {owner: {}, actor: {}}

    def _send_with_jar(step: dict[str, Any], principal: str) -> HttpReply:
        jar = principal_jars[principal]
        merged = dict(step)
        if jar:
            hdrs = dict(merged.get("headers") or {})
            if not any(k.lower() == "cookie" for k in hdrs):
                hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
            merged["headers"] = hdrs
        rep = send({**merged, "__tokens__": tokens}, principal)
        for hk, hv in rep.headers:
            if hk.lower() == "set-cookie":
                pair = hv.split(";", 1)[0].strip()
                if "=" in pair:
                    ck, cv = pair.split("=", 1)
                    jar[ck.strip()] = cv.strip()
        return rep

    if isinstance(cfg.get("victimLoginStep"), dict):
        _send_with_jar(cfg["victimLoginStep"], owner)
    if isinstance(cfg.get("attackerLoginStep"), dict):
        _send_with_jar(cfg["attackerLoginStep"], actor)
    if isinstance(cfg.get("ownerSeedStep"), dict):
        _send_with_jar(cfg["ownerSeedStep"], owner)

    owner_before = ""
    if isinstance(cfg.get("ownerStateCheckStep"), dict):
        owner_before = _send_with_jar(cfg["ownerStateCheckStep"], owner).body

    # 1. Confirm Attacker B is denied on Alpha's canary BEFORE the run
    before_status = 0
    before_denied = True
    if isinstance(cfg.get("attackerBeforeStep"), dict):
        before_rep = _send_with_jar(cfg["attackerBeforeStep"], actor)
        before_status = before_rep.status
        before_denied = (before_rep.status in denied_codes) and (canary not in before_rep.body)

    # 2. Attacker B performs ordinary setup in isolated Browser #1 and exits
    attacker_browser = (
        executor(actor, attacker_steps, tokens)
        if attacker_steps
        else {"ran": False, "isolatedProfile": True, "stepsExecuted": 0, "visibleAssertionsPassed": True, "visibleText": ""}
    )

    # 3. Victim A performs real SPA navigation & action in isolated Browser #2 while Verifier checks visible DOM
    victim_browser = executor(owner, victim_steps, tokens)

    # 4. Confirm Attacker B now gets 200 on Alpha's canary and/or Alpha's state mutated
    after_status = 0
    after_body = ""
    after_allowed = False
    canary_disclosed = False
    if isinstance(cfg.get("attackerAfterStep"), dict):
        after_rep = _send_with_jar(cfg["attackerAfterStep"], actor)
        after_status = after_rep.status
        after_body = after_rep.body[:16384]
        after_allowed = 200 <= after_rep.status < 300
        canary_disclosed = after_allowed and (canary in after_rep.body)

    owner_after = ""
    owner_mutated = False
    if isinstance(cfg.get("ownerStateCheckStep"), dict):
        owner_after = _send_with_jar(cfg["ownerStateCheckStep"], owner).body
        owner_mutated = owner_after != owner_before

    return {
        "isolatedProfiles": bool(attacker_browser.get("isolatedProfile", True) and victim_browser.get("isolatedProfile", False)),
        "distinctPrincipals": owner != actor,
        "ownerPrincipal": owner,
        "actorPrincipal": actor,
        "verifierCanary": canary,
        "attackerBeforeStatus": before_status,
        "attackerBeforeDenied": before_denied,
        "attackerBrowserRan": bool(attacker_browser.get("ran")),
        "attackerStepsExecuted": int(attacker_browser.get("stepsExecuted") or 0),
        "victimBrowserRan": bool(victim_browser.get("ran")),
        "victimStepsExecuted": int(victim_browser.get("stepsExecuted") or 0),
        "visibleDomAssertionsPassed": bool(victim_browser.get("visibleAssertionsPassed", True)),
        "visibleDomChecks": victim_browser.get("visibleChecks") or [],
        "visibleDomText": str(victim_browser.get("visibleText") or "")[:4096],
        "attackerAfterStatus": after_status,
        "attackerAfterAllowed": after_allowed,
        "canaryDisclosed": canary_disclosed,
        "ownerStateBefore": owner_before[:4096],
        "ownerStateAfter": owner_after[:4096],
        "ownerStateMutated": owner_mutated,
        "actorResponseBody": after_body[:4096],
    }


def _token_leak_check(
    plan: dict[str, Any],
    send: Send,
    canary: str,
    *,
    tokens: dict[str, str],
    oob_url: str = "",
    oob_fragments: Callable[[], list[dict[str, str]]] | None = None,
    reset_oob_fragments: Callable[[], None] | None = None,
    run_browser: BrowserExecutor | None = None,
) -> dict[str, Any]:
    """v2.9 Upgrade #4: Run Victim A's headless browser and check if a verifier-planted secret leaks via #hash/?search/Referer."""
    cfg = plan.get("tokenLeakCheck")
    if not isinstance(cfg, dict):
        raise KernelError("tokenLeakCheck must be a JSON object")
    owner = str(cfg.get("ownerPrincipal") or plan.get("ownerPrincipal") or "victim").strip()
    victim_steps = [s for s in (cfg.get("victimBrowserSteps") or ()) if isinstance(s, dict)]
    if not victim_steps:
        raise KernelError("tokenLeakCheck requires non-empty victimBrowserSteps")

    nonce = str(tokens.get("{nonce}") or "")
    if not nonce:
        raise KernelError("tokenLeakCheck requires a fresh verifier run nonce")
    verifier_token = f"KRINEON-TOK-{nonce}-{secrets.token_hex(6)}"

    # If no external OOB listener was provided (e.g. http-server mode), spin up an ephemeral loopback HTML fragment collector
    ephemeral_srv: http.server.ThreadingHTTPServer | None = None
    ephemeral_thread: threading.Thread | None = None
    ephemeral_frags: list[dict[str, str]] = []
    ephemeral_lock = threading.Lock()
    effective_oob = oob_url
    if not effective_oob:
        class _FragHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                html = (
                    "<!doctype html><html><body><script>"
                    f"fetch('/collect/{nonce}',{{method:'POST',headers:{{'Content-Type':'application/json'}},"
                    "body:JSON.stringify({hash:location.hash,search:location.search,href:location.href,referrer:document.referrer})});"
                    "</script></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(min(n, 16384)).decode("utf-8", "replace") if n else "{}"
                try:
                    doc = json.loads(raw)
                except ValueError:
                    doc = {"raw": raw}
                if isinstance(doc, dict):
                    with ephemeral_lock:
                        ephemeral_frags.append({str(k): str(v) for k, v in doc.items()})
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: Any) -> None:
                return

        ephemeral_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FragHandler)
        ephemeral_thread = threading.Thread(target=ephemeral_srv.serve_forever, daemon=True)
        ephemeral_thread.start()
        effective_oob = f"http://127.0.0.1:{ephemeral_srv.server_address[1]}/oob/{nonce}"

        def _get_ephemeral() -> list[dict[str, str]]:
            with ephemeral_lock:
                return list(ephemeral_frags)

        def _reset_ephemeral() -> None:
            with ephemeral_lock:
                ephemeral_frags.clear()

        oob_fragments = _get_ephemeral
        reset_oob_fragments = _reset_ephemeral

    run_tokens = {**tokens, "{verifierToken}": verifier_token, "{oobUrl}": effective_oob}
    executor = run_browser if run_browser is not None else dual_browser_executor(send)

    def _collect_leaks(browser_res: dict[str, Any]) -> tuple[bool, list[str], int]:
        frags: list[dict[str, str]] = []
        if oob_fragments is not None:
            frags.extend(oob_fragments())
        for item in browser_res.get("oobFragments") or ():
            if isinstance(item, dict):
                frags.append({str(k): str(v) for k, v in item.items()})
        channels: list[str] = []
        for rec in frags:
            for ch in ("hash", "search", "referrer"):
                val = str(rec.get(ch) or "")
                if (verifier_token in val or canary in val) and ch not in channels:
                    channels.append(ch)
            if not channels:
                href = str(rec.get("href") or "")
                if verifier_token in href or canary in href:
                    channels.append("hash" if "#" in href and (verifier_token in href.split("#", 1)[1] or canary in href.split("#", 1)[1]) else "search")
        return bool(channels), channels, len(frags)

    try:
        if isinstance(cfg.get("ownerSeedStep"), dict):
            send({**cfg["ownerSeedStep"], "__tokens__": run_tokens}, owner)

        if reset_oob_fragments is not None:
            reset_oob_fragments()
        victim_res = executor(owner, victim_steps, run_tokens)
        token_leaked, leaked_via, receipt_count = _collect_leaks(victim_res)

        control_checked = False
        control_leaked = False
        ctrl_steps = [s for s in (cfg.get("controlBrowserSteps") or ()) if isinstance(s, dict)]
        if ctrl_steps:
            control_checked = True
            if reset_oob_fragments is not None:
                reset_oob_fragments()
            ctrl_res = executor(owner, ctrl_steps, run_tokens)
            control_leaked, _, _ = _collect_leaks(ctrl_res)
    finally:
        if ephemeral_srv is not None:
            ephemeral_srv.shutdown()
            ephemeral_srv.server_close()
        if ephemeral_thread is not None:
            ephemeral_thread.join(timeout=2.0)

    return {
        "ownerPrincipal": owner,
        "verifierTokenBoundToNonce": nonce in verifier_token,
        "victimBrowserRan": bool(victim_res.get("ran")),
        "tokenLeaked": token_leaked,
        "leakedVia": leaked_via,
        "receiptCount": receipt_count,
        "controlChecked": control_checked,
        "controlLeaked": control_leaked,
    }


def run_checks(
    plan: dict[str, Any],
    send: Send,
    *,
    canary: str,
    tokens: dict[str, str],
    lab_connect: Connector | None = None,
    alive: Callable[[], bool] | None = None,
    render: Callable[[str, str], str] | None = None,
    run_browser: BrowserExecutor | None = None,
    oob_url: str = "",
    oob_fragments: Callable[[], list[dict[str, str]]] | None = None,
    reset_oob_fragments: Callable[[], None] | None = None,
    health_path: str = "/",
) -> dict[str, Any]:
    """Run every check named by the plan and return its observations."""
    out: dict[str, Any] = {}
    if plan.get("cacheCheck"):
        out["cacheCheck"] = _cache_check(plan, send, canary, lab=lab_connect is not None)
    if plan.get("smuggleCheck"):
        out["smuggleCheck"] = _smuggle_check(plan, send, canary, tokens=tokens, connect=lab_connect)
    if plan.get("sqlCheck"):
        out["sqlCheck"] = _sql_check(plan, send)
    if plan.get("xssCheck"):
        out["xssCheck"] = _xss_check(plan, send, render)
    if plan.get("limitCheck"):
        out["limitCheck"] = _limit_check(plan, send, tokens=tokens, lab=lab_connect is not None)
    if plan.get("leakCheck"):
        out["leakCheck"] = _leak_check(plan, send, canary, tokens=tokens, lab=lab_connect is not None)
    if plan.get("interferenceCheck"):
        out["interferenceCheck"] = _interference_check(plan, send, tokens=tokens, lab=lab_connect is not None)
    if plan.get("costCheck"):
        out["costCheck"] = _cost_check(plan, send, tokens=tokens, lab=lab_connect is not None)
    if plan.get("browserCheck") or plan.get("browserSteps"):
        out["browserCheck"] = _browser_check(plan, send, canary, tokens=tokens, run_browser=run_browser)
    if plan.get("tokenLeakCheck"):
        out["tokenLeakCheck"] = _token_leak_check(
            plan,
            send,
            canary,
            tokens=tokens,
            oob_url=oob_url,
            oob_fragments=oob_fragments,
            reset_oob_fragments=reset_oob_fragments,
            run_browser=run_browser,
        )
    if plan.get("dosCheck"):
        out["dosCheck"] = _dos_check(plan, send, alive, health_path)
    return out


# ---------------------------------------------------------------------------
# Headless browser behind a loopback proxy
# ---------------------------------------------------------------------------


def find_chromium() -> str | None:
    configured = os.environ.get("KRINEON_CHROME")
    if configured:
        return configured if Path(configured).is_file() else None
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome-headless-shell"):
        found = shutil.which(name)
        if found:
            return found
    cache = Path.home() / ".cache" / "ms-playwright"
    names = ("chrome-headless-shell", "headless_shell", "chrome")
    builds = [p for name in names for p in cache.glob(f"chromium*/*/{name}") if os.access(p, os.X_OK)]
    return str(builds[0]) if builds else None


def browser_renderer(send: Send) -> Callable[[str, str], str] | None:
    """Return ``render(path, principal) -> DOM`` or None when no Chromium is installed.

    Chromium only ever talks to a loopback proxy; ``send`` adds the victim's credentials
    and enforces scope, and every other host name fails to resolve.
    """
    chromium = find_chromium()
    if chromium is None:
        return None

    def _render(path: str, principal: str) -> str:
        class _Proxy(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                forwarded = {k: v for k, v in self.headers.items() if k.lower() in {"accept", "user-agent"}}
                try:
                    reply = send({"method": "GET", "path": self.path, "headers": forwarded}, principal)
                except KernelError:
                    reply = HttpReply(403)
                body = reply.body.encode("utf-8")
                self.send_response(reply.status or 502)
                for name, value in reply.headers:
                    if name.lower() not in _HOP_HEADERS:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix="krineon-chrome-", ignore_cleanup_errors=True) as profile:
                cmd = [
                    chromium,
                    "--headless",
                    "--disable-gpu",
                    "--no-first-run",
                    "--disable-extensions",
                    "--disable-background-networking",
                    f"--user-data-dir={profile}",
                    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                    "--virtual-time-budget=4000",
                    "--timeout=10000",
                    "--dump-dom",
                    f"http://127.0.0.1:{server.server_port}{path}",
                ]
                if os.environ.get("KRINEON_CHROME_NO_SANDBOX") == "1":
                    cmd.insert(1, "--no-sandbox")
                env = {"PATH": os.defpath, "HOME": profile, "TMPDIR": profile, "LANG": "C.UTF-8"}
                try:
                    proc = subprocess.run(cmd, capture_output=True, check=False, timeout=40, env=env)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise SandboxUnavailableError(f"headless Chromium failed: {type(exc).__name__}") from exc
        finally:
            server.shutdown()
            server.server_close()
        if proc.returncode != 0 or not proc.stdout.strip():
            detail = " ".join(proc.stderr.decode("utf-8", "replace").split())[-300:]
            raise SandboxUnavailableError(f"headless Chromium failed (rc={proc.returncode}): {detail}")
        return proc.stdout.decode("utf-8", "replace")

    return _render


# ---------------------------------------------------------------------------
# Disposable server sessions
# ---------------------------------------------------------------------------


def parse_plan(witness: bytes) -> dict[str, Any]:
    try:
        plan = json.loads(witness.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KernelError(f"http witness must be a UTF-8 JSON plan: {exc}") from exc
    if not isinstance(plan, dict) or not (plan.get("steps") or any(plan.get(k) for k in CHECK_KEYS)):
        raise KernelError(f"http witness requires steps or one of {', '.join(CHECK_KEYS)}")
    steps = plan.get("steps") or []
    if not isinstance(steps, list) or sum(len(expand_step(step)) for step in steps) > 64:
        raise KernelError("http witness steps must be a list of at most 64 requests")
    return plan


_PORT_LOCK = threading.Lock()
_RECENT_PORTS: dict[int, float] = {}
_PORT_COOLDOWN = 15.0


def free_port() -> int:
    """Allocate a local TCP port, avoiding re-issuing recently handed-out ports across threads."""
    now = time.monotonic()
    with _PORT_LOCK:
        for stale in [p for p, ts in _RECENT_PORTS.items() if now - ts > _PORT_COOLDOWN]:
            del _RECENT_PORTS[stale]
        held: list[socket.socket] = []
        try:
            for _ in range(64):
                sock = socket.socket()
                sock.bind(("127.0.0.1", 0))
                port = int(sock.getsockname()[1])
                if port not in _RECENT_PORTS:
                    _RECENT_PORTS[port] = now
                    sock.close()
                    return port
                held.append(sock)
            # Fallback if all ephemeral probes collided with recent ports
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            _RECENT_PORTS[port] = now
            sock.close()
            return port
        finally:
            for s in held:
                s.close()


def wait_ready(send: Send, alive: Callable[[], bool], metadata: dict[str, Any], server_log: Callable[[], str]) -> str:
    """Wait until a new server answers its health path, and return that path."""
    http_cfg = metadata.get("http") if isinstance(metadata.get("http"), dict) else {}
    health_path = str(http_cfg.get("readyPath") or "/")
    deadline = time.monotonic() + float(http_cfg.get("startupSeconds") or 30)
    while not send({"method": "GET", "path": health_path, "__timeout__": 2.0}, "").status:
        if not alive() or time.monotonic() > deadline:
            state = "did not become ready" if alive() else "exited during startup"
            raise SandboxUnavailableError(f"http-server target {state}: {' '.join(server_log().split())[-300:]}")
        time.sleep(0.1)
    return health_path


def lab_sender(
    connect: Connector,
    tokens: dict[str, str],
    timeout: float,
    peer_connectors: dict[str, Connector] | None = None,
) -> Send:
    def _send(step: dict[str, Any], _principal: str = "") -> HttpReply:
        merged = {**tokens, **(step.get("__tokens__") or {})}
        active_connect = connect
        if step.get("targetUrl"):
            resolved = str(step["targetUrl"])
            for k, v in merged.items():
                resolved = resolved.replace(k, v)
            peer = (peer_connectors or {}).get(resolved)
            if peer is None:
                raise KernelError(f"targetUrl {resolved!r} is not a declared chain service")
            active_connect = peer
        method, _, raw = build_request(step, merged, host="127.0.0.1")
        return exchange(active_connect, raw, method=method, timeout=float(step.get("__timeout__") or timeout))

    return _send


def run_server_session(
    *,
    connect: Connector,
    alive: Callable[[], bool],
    witness: bytes,
    nonce_hex: str,
    boundary_tokens: dict[str, str],
    metadata: dict[str, Any],
    timeout: float,
    exec_receipt: Path | None = None,
    server_log: Callable[[], str] = lambda: "",
    bindings: dict[str, bytes] | None = None,
    captures: tuple[CaptureRule, ...] = (),
    captured: dict[str, bytes] | None = None,
    peer_connectors: dict[str, Connector] | None = None,
) -> dict[str, Any]:
    """Wait for readiness, execute the plan against a running server, return web observations.

    ``bindings`` are values from earlier chain steps. Values that ``captures`` select for later
    ones are put into ``captured``, not into the observations, because those are stored.
    """
    plan = parse_plan(witness)
    canary = f"KRINEON-CANARY-{nonce_hex}"
    bound = {token: value.decode("utf-8", "surrogateescape") for token, value in (bindings or {}).items()}
    tokens = {**bound, "{nonce}": nonce_hex, "{verifierCanary}": canary, **boundary_tokens}

    send = lab_sender(connect, tokens, timeout, peer_connectors=peer_connectors)
    health_path = wait_ready(send, alive, metadata, server_log)

    replies: list[HttpReply] = []
    for step in plan.get("steps") or []:
        rules = plan_captures(step)
        replies += send_group(expand_step(step), lambda item: send(item, ""))
        tokens.update(plan_tokens(capture_from_replies(rules, replies[-1:])))
    if captured is not None:
        captured.update(capture_from_replies(captures, replies))
    checks = run_checks(
        plan,
        send,
        canary=canary,
        tokens=tokens,
        lab_connect=connect,
        alive=alive,
        render=browser_renderer(send) if plan.get("xssCheck") else None,
        run_browser=(
            dual_browser_executor(send)
            if (plan.get("browserCheck") or plan.get("browserSteps") or plan.get("tokenLeakCheck"))
            else None
        ),
        health_path=health_path,
    )
    if exec_receipt is not None:
        settle = time.monotonic() + 2.0  # the canary may outlive the response that started it
        while time.monotonic() < settle and not (exec_receipt.is_file() and exec_receipt.stat().st_size):
            time.sleep(0.05)
    elif replies:
        time.sleep(0.2)  # let a crashing worker finish its sanitizer report
    last = replies[-1] if replies else HttpReply()
    return {
        "serverSession": True,
        "brokerOwned": True,
        "verifierCanary": canary,
        "stepStatuses": [r.status for r in replies],
        "stepErrors": [r.error for r in replies if r.error],
        "actorHttpStatus": last.status,
        "actorResponseBody": last.body[:65536],
        "serverAlive": alive(),
        **checks,
    }


RELAY_SOURCE = r"""
/* Bridges a unix socket on a bind mount to 127.0.0.1:PORT inside a container. With PORT:PEERPORT it also
   listens on PEERPORT, for the other containers of the same chain. */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int copy(int from, int to) {
    char buf[65536];
    ssize_t n = read(from, buf, sizeof buf);
    if (n <= 0) return 0;
    for (ssize_t off = 0; off < n;) {
        ssize_t w = write(to, buf + off, (size_t)(n - off));
        if (w <= 0) return 0;
        off += w;
    }
    return 1;
}

static void pump(int client, int port) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0 || connect(server, (struct sockaddr *)&addr, sizeof addr) != 0) _exit(0);
    struct pollfd fds[2] = {{client, POLLIN, 0}, {server, POLLIN, 0}};
    while (poll(fds, 2, -1) > 0) {
        for (int i = 0; i < 2; i++) {
            if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            if (copy(fds[i].fd, fds[1 - i].fd)) continue;
            if (i == 1) _exit(0);
            shutdown(server, SHUT_WR);
            fds[0].fd = -1;
        }
    }
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    signal(SIGPIPE, SIG_IGN);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    strncpy(addr.sun_path, argv[1], sizeof addr.sun_path - 1);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof addr) != 0) return 3;
    chmod(argv[1], 0777);
    listen(listener, 64);
    int peers = -1;
    char *extra = strchr(argv[2], ':');
    if (extra) {
        struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(extra + 1))};
        peers = socket(AF_INET, SOCK_STREAM, 0);
        if (peers < 0 || bind(peers, (struct sockaddr *)&any, sizeof any) != 0 || listen(peers, 64) != 0) return 4;
    }
    pid_t target = fork();
    if (target == 0) {
        close(listener);
        if (peers >= 0) close(peers);
        signal(SIGPIPE, SIG_DFL);
        execvp(argv[4], argv + 4);
        _exit(127);
    }
    for (;;) {
        int status;
        pid_t done;
        while ((done = waitpid(-1, &status, WNOHANG)) > 0)
            if (done == target) return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
        struct pollfd fds[2] = {{listener, POLLIN, 0}, {peers, POLLIN, 0}};
        if (poll(fds, 2, 50) <= 0) continue;
        int client = accept(fds[0].revents ? listener : peers, 0, 0);
        if (client < 0) continue;
        if (fork() == 0) {
            close(listener);
            pump(client, atoi(argv[2]));
        }
        close(client);
    }
}
"""


def build_relay(dest_dir: Path) -> Path:
    """Compile the static relay that needs no published port while the Kernel speaks HTTP to the target."""
    compiler = shutil.which("clang") or shutil.which("cc")
    if not compiler:
        raise SandboxUnavailableError("a C compiler is required to build the container HTTP relay")
    source, binary = dest_dir / "relay.c", dest_dir / "krineon-relay"
    source.write_text(RELAY_SOURCE, encoding="utf-8")
    proc = subprocess.run(
        [compiler, "-std=gnu11", "-O1", "-static", str(source), "-o", str(binary)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        raise SandboxUnavailableError(f"container HTTP relay did not compile: {' '.join(proc.stderr.split())[-300:]}")
    binary.chmod(0o555)
    return binary
