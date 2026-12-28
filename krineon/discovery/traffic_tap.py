"""Loopback HTTP Traffic Tap & Flow Lifter for Test-Traffic Harvesting.

Runs a target's own integration test suite through a transparent loopback reverse proxy,
records valid multi-step authenticated workflows across roles, and lifts recorded traces into
parameterized ``flow.json`` templates (auto-captured IDs/tokens, multi-actor tags, ``{phase}``
isolation tokens, and ``rivals``) ready for ``explore_flow``.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import http.server
import json
import os
import re
import subprocess
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from krineon.kernel import ExecutionRequest, ProofKernel, TargetKind, TargetSpec
from krineon.kernel.drivers.http_lab import lab_sender, wait_ready
from krineon.kernel.drivers.server import running_server

_SKIP_REQ_HEADERS = frozenset({"host", "content-length", "connection", "accept-encoding", "user-agent", "accept"})
_CAPTURE_KEYS = ("id", "token", "access_token", "jwt", "csrf", "csrf_token", "order_id", "item_id", "doc_id", "workspace_id", "session_id")
_RIVAL_PATH_RE = re.compile(r"(?i)/(?:revoke|cancel|delete|remove|downgrade|suspend|logout|invalidate)(?:/|$)")
_USER_TEXT_KEYS = frozenset({"name", "title", "username", "user", "label", "slug", "content", "bio", "description"})


@dataclass
class RecordedExchange:
    method: str
    path: str
    request_headers: dict[str, str]
    request_body: bytes
    response_status: int
    response_headers: dict[str, str]
    response_body: bytes


class LoopbackTrafficTap:
    """Thread-safe loopback HTTP reverse proxy recording every request/response exchange."""

    def __init__(self, upstream_url: str) -> None:
        parsed = urllib.parse.urlsplit(upstream_url)
        self.upstream_host = parsed.hostname or "127.0.0.1"
        self.upstream_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.records: list[RecordedExchange] = []
        self._lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def start(self) -> str:
        tap = self

        class _ProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _proxy(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                req_body = self.rfile.read(length) if length > 0 else b""
                req_headers = {k: v for k, v in self.headers.items()}
                fwd_headers = {k: v for k, v in req_headers.items() if k.lower() not in {"host", "connection", "proxy-connection"}}
                fwd_headers["Host"] = f"{tap.upstream_host}:{tap.upstream_port}"
                fwd_headers["Connection"] = "close"

                # Support both reverse-proxy (/path) and forward HTTP_PROXY (http://host/path) forms
                raw_path = self.path
                if raw_path.startswith(("http://", "https://")):
                    u = urllib.parse.urlsplit(raw_path)
                    raw_path = (u.path or "/") + (f"?{u.query}" if u.query else "")

                conn = http.client.HTTPConnection(tap.upstream_host, tap.upstream_port, timeout=10.0)
                try:
                    conn.request(self.command, raw_path, body=req_body or None, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    resp_headers = dict(resp.getheaders())
                    status = int(resp.status)
                except OSError as exc:
                    resp_body = str(exc).encode("utf-8", "replace")
                    resp_headers = {"Content-Type": "text/plain"}
                    status = 502
                finally:
                    conn.close()

                with tap._lock:
                    tap.records.append(
                        RecordedExchange(
                            method=self.command.upper(),
                            path=raw_path,
                            request_headers=req_headers,
                            request_body=req_body,
                            response_status=status,
                            response_headers=resp_headers,
                            response_body=resp_body,
                        )
                    )

                self.send_response(status)
                for hk, hv in resp_headers.items():
                    if hk.lower() not in {"transfer-encoding", "content-length", "connection"}:
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._proxy()

            def do_POST(self) -> None:
                self._proxy()

            def do_PUT(self) -> None:
                self._proxy()

            def do_PATCH(self) -> None:
                self._proxy()

            def do_DELETE(self) -> None:
                self._proxy()

            def do_HEAD(self) -> None:
                self._proxy()

            def do_OPTIONS(self) -> None:
                self._proxy()

            def log_message(self, *args: object) -> None:
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> LoopbackTrafficTap:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _actor_key(headers: dict[str, str]) -> str:
    low = {k.lower(): v for k, v in headers.items()}
    auth = low.get("authorization", "").strip()
    cookie = low.get("cookie", "").strip()
    if not auth and not cookie:
        return ""
    return hashlib.sha256(f"{auth}|{cookie}".encode("utf-8")).hexdigest()[:12]


def _json_obj(raw: bytes) -> dict[str, Any] | None:
    if not raw or not raw.lstrip().startswith(b"{"):
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (UnicodeDecodeError, ValueError):
        return None


def _replace_in_obj(value: Any, replacements: dict[str, str]) -> Any:
    if isinstance(value, str):
        out = value
        for needle, tok in sorted(replacements.items(), key=lambda kv: -len(kv[0])):
            if needle and needle in out:
                out = out.replace(needle, tok)
        return out
    if isinstance(value, dict):
        return {k: _replace_in_obj(v, replacements) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_in_obj(v, replacements) for v in value]
    return value


def lift_trace_to_flows(records: list[RecordedExchange], *, max_steps: int = 10) -> list[dict[str, Any]]:
    """Lift recorded loopback HTTP exchanges into parameterized ``flow.json`` templates for ``explore_flow``."""
    usable = [
        r
        for r in records
        if 200 <= r.response_status < 400 and r.path not in {"/health", "/healthz", "/ready", "/metrics"}
    ]
    if len(usable) < 2:
        return []

    # Map distinct credential fingerprints -> actor names ("" for first actor, "bob", "charlie", ...)
    actor_names: dict[str, str] = {}
    pool_names = ["", "bob", "charlie", "dave"]
    for rec in usable:
        ak = _actor_key(rec.request_headers)
        if ak and ak not in actor_names:
            actor_names[ak] = pool_names[min(len(actor_names), len(pool_names) - 1)]

    # Discover cross-step value captures from JSON responses
    produced_by_step: list[dict[str, tuple[str, str]]] = []  # index -> {value_str: (cap_name, json_key)}
    used_cap_names: set[str] = set()
    for rec in usable:
        found: dict[str, tuple[str, str]] = {}
        resp_j = _json_obj(rec.response_body)
        if resp_j:
            for k, v in resp_j.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    sval = str(v)
                    if len(sval) >= 2 and (k.lower() in _CAPTURE_KEYS or k.lower().endswith(("_id", "id", "token"))):
                        cname = re.sub(r"[^A-Za-z0-9_]", "_", k.lower())
                        if cname in used_cap_names:
                            cname = f"{cname}_{len(used_cap_names)}"
                        used_cap_names.add(cname)
                        found[sval] = (cname, k)
        produced_by_step.append(found)

    # Track which captured values are actually referenced by any later step
    active_replacements: dict[str, str] = {}
    step_captures: list[dict[str, str]] = [{} for _ in usable]
    for i, produced in enumerate(produced_by_step):
        for val_str, (cname, jkey) in produced.items():
            if val_str in active_replacements:
                continue
            # Check if val_str appears in any subsequent request path, headers, or body
            referenced = False
            for later in usable[i + 1 :]:
                if val_str in later.path or val_str.encode("utf-8") in later.request_body or any(val_str in hv for hv in later.request_headers.values()):
                    referenced = True
                    break
            if referenced:
                step_captures[i][cname] = rf'"{re.escape(jkey)}"\s*:\s*"?([^",}}\s]+)"?'
                active_replacements[val_str] = "{" + cname + "}"

    steps: list[dict[str, Any]] = []
    rivals: list[dict[str, Any]] = []
    for idx, rec in enumerate(usable):
        path = rec.path
        for needle, tok in sorted(active_replacements.items(), key=lambda kv: -len(kv[0])):
            if needle in path:
                path = path.replace(needle, tok)

        step: dict[str, Any] = {
            "name": f"step{idx + 1} {rec.method.lower()} {path}",
            "method": rec.method,
            "path": path,
        }
        ak = _actor_key(rec.request_headers)
        if ak and actor_names.get(ak):
            step["as"] = actor_names[ak]

        # Preserve meaningful custom/auth headers with token substitution
        kept_headers: dict[str, str] = {}
        for hk, hv in rec.request_headers.items():
            low_k = hk.lower()
            if low_k in _SKIP_REQ_HEADERS or low_k == "cookie":
                continue
            if low_k in {"authorization", "x-csrf-token", "x-tenant-id", "x-org-id", "x-api-key", "content-type"}:
                if low_k == "content-type" and "json" in hv.lower():
                    continue
                nv = _replace_in_obj(hv, active_replacements)
                kept_headers[hk] = str(nv)
        if kept_headers:
            step["headers"] = kept_headers

        req_j = _json_obj(rec.request_body)
        if req_j is not None:
            lifted = _replace_in_obj(req_j, active_replacements)
            # Parameterize plain user-text fields with {phase} if not already tokenized
            for k, v in list(lifted.items()):
                if k.lower() in _USER_TEXT_KEYS and isinstance(v, str) and "{" not in v:
                    lifted[k] = "{phase}"
            step["json"] = lifted
        elif rec.request_body:
            step["body"] = _replace_in_obj(rec.request_body.decode("utf-8", "replace"), active_replacements)

        if step_captures[idx]:
            step["capture"] = step_captures[idx]

        # Separate trailing destructive/revocation steps into `rivals` when we already have >=2 primary steps
        if len(steps) >= 2 and (rec.method == "DELETE" or _RIVAL_PATH_RE.search(path)) and len(rivals) < 6:
            rivals.append(step)
        elif len(steps) < max_steps:
            steps.append(step)

    if len(steps) < 2:
        return []
    flow: dict[str, Any] = {"name": "harvested:test-suite", "steps": steps}
    if rivals:
        flow["rivals"] = rivals
    return [flow]


def harvest_flows_from_tests(
    source_root: Path,
    test_command: tuple[str, ...] | list[str],
    *,
    upstream_url: str = "",
    server_spec: TargetSpec | None = None,
    kernel: ProofKernel | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Execute ``test_command`` through ``LoopbackTrafficTap`` and lift recorded HTTP workflows to flows."""
    root = source_root.expanduser().resolve()
    if not test_command:
        return {"ok": False, "reason": "test_command is empty", "exchanges": 0, "flows": []}

    with contextlib.ExitStack() as stack:
        target_url = upstream_url
        if not target_url and server_spec is not None and kernel is not None:
            if server_spec.kind != TargetKind.GIT_BUILD or server_spec.ingress.kind != "http-server":
                return {"ok": False, "reason": "server_spec must be git-build http-server", "exchanges": 0, "flows": []}
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="krineon-tap-")))
            src_dir, out_dir = tmp / "src", tmp / "out"
            kernel._materialize_source(server_spec, src_dir)
            binary = kernel._run_build(server_spec, src_dir, out_dir)
            req = ExecutionRequest(server_spec, src_dir, binary, b"{}", "harvest-tap")
            srv = stack.enter_context(running_server(req))
            wait_ready(lab_sender(srv.connect, {}, 2.0), srv.alive, server_spec.metadata, lambda: srv.log().decode("utf-8", "replace"))
            target_url = srv.base_url
        if not target_url:
            return {"ok": False, "reason": "upstream_url or http-server server_spec is required", "exchanges": 0, "flows": []}

        tap = stack.enter_context(LoopbackTrafficTap(target_url))
        env = dict(os.environ)
        for var in ("TEST_BASE_URL", "BASE_URL", "APP_URL", "TARGET_URL", "KRINEON_TAP_URL"):
            env[var] = tap.base_url
        proc = subprocess.run(
            list(test_command),
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(5.0, float(timeout)),
        )
        flows = lift_trace_to_flows(tap.records)
        return {
            "ok": proc.returncode == 0,
            "exitCode": proc.returncode,
            "exchanges": len(tap.records),
            "flows": flows,
            "tapUrl": tap.base_url,
            "stderrTail": (proc.stderr or "")[-400:],
        }
