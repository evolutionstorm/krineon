"""Out-of-band WebBrokerDriver consolidating web credential custody, scope/rate
enforcement, isolated sessions, verifier canaries, OOB callbacks, and redaction.

Replaces the overlapping legacy scripts (`web_execution_broker.py`, `web_oracle.py`,
`web_oracles.py`, `web_state_oracles.py`, `web_finding_gate.py`, `web_evidence.py`,
`web_sequence_evidence.py`, `web_artifact_graph.py`) with one pure-data Driver.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import http.cookiejar
import http.server
import json
import os
import re
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from krineon.kernel.captures import capture_from_replies, encode_captured, plan_captures, plan_tokens
from krineon.kernel.drivers.base import Driver, ExecutionRequest, LoopbackDNSResponder, SandboxUnavailableError
from krineon.kernel.drivers.http_lab import (
    CHECK_KEYS,
    BrowserExecutor,
    HttpReply,
    browser_renderer,
    build_request,
    dual_browser_executor,
    exchange,
    expand_step,
    run_checks,
    send_group,
    substitute,
    tcp_connector,
)
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetKind

_GENERIC_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)((?:cookie|set-cookie)\s*:\s*)[^\r\n]{8,}"),
    re.compile(r"(?i)((?:api[_-]?key|client[_-]?secret|access[_-]?token|session[_-]?token)\s*[:=]\s*['\"]?)[A-Za-z0-9._~+/=-]{8,}"),
)
_BROKER_HEADERS = frozenset({"authorization", "cookie", "host", "content-length", "transfer-encoding", "connection"})
_ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


@dataclass(frozen=True)
class PrincipalCredentials:
    """Verifier-held credentials for one web principal (never leaked to witnesses/blobs)."""

    principal_id: str
    tenant: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def secret_values(self) -> list[str]:
        vals: list[str] = []
        for k, v in self.headers.items():
            if v and (
                len(v) >= 8
                or any(tok in k.lower() for tok in ("auth", "cookie", "token", "secret", "key"))
            ):
                vals.append(v)
        for v in self.cookies.values():
            if v and len(v) >= 6:
                vals.append(v)
        return vals


class PrincipalVault:
    """Out-of-band credential store held exclusively inside the Proof Kernel."""

    def __init__(self, principals: dict[str, PrincipalCredentials] | None = None) -> None:
        self._principals: dict[str, PrincipalCredentials] = dict(principals or {})

    @classmethod
    def from_file(cls, path: Path) -> PrincipalVault:
        """Load ``{"alice": {"tenant", "headers", "cookies"}}`` from a private Verifier file, if present."""
        if not path.is_file():
            return cls()
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise KernelError(f"{path} holds credentials: run chmod 600 on it")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            return cls(
                {
                    str(name): PrincipalCredentials(
                        principal_id=str(name),
                        tenant=str(entry.get("tenant") or name),
                        headers={str(k): str(v) for k, v in (entry.get("headers") or {}).items()},
                        cookies={str(k): str(v) for k, v in (entry.get("cookies") or {}).items()},
                    )
                    for name, entry in doc.items()
                }
            )
        except (AttributeError, ValueError):
            # Never chain the cause: a parser message could quote a credential.
            raise KernelError(f"{path} must map principal names to tenant, headers and cookies") from None

    def register(self, creds: PrincipalCredentials) -> None:
        self._principals[creds.principal_id] = creds

    def get(self, principal_id: str) -> PrincipalCredentials:
        creds = self._principals.get(principal_id)
        if creds is None:
            raise KernelError(f"unknown principal in PrincipalVault: {principal_id!r}")
        return creds

    def all_secret_values(self) -> list[str]:
        secrets_list: list[str] = []
        for creds in self._principals.values():
            secrets_list.extend(creds.secret_values())
        return sorted(set(secrets_list), key=len, reverse=True)


def redact_secrets(text: str, secret_values: list[str]) -> str:
    """Scrub literal vault credentials and common bearer/cookie/token patterns."""
    redacted = text
    for literal in secret_values:
        if literal:
            redacted = redacted.replace(literal, "[REDACTED]")
    for pat in _GENERIC_SECRET_PATTERNS:
        redacted = pat.sub(r"\1[REDACTED]", redacted)
    return redacted


@dataclass(frozen=True)
class WebScopeContract:
    """Owner-pinned scope and request-budget contract enforced by WebBrokerDriver."""

    allowed_origins: tuple[str, ...]
    allowed_methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE")
    allowed_path_prefixes: tuple[str, ...] = ("/",)
    max_requests_per_run: int = 16

    def __post_init__(self) -> None:
        if not self.allowed_origins:
            raise KernelError("WebScopeContract requires at least one allowed origin")
        for origin in self.allowed_origins:
            parsed = urllib.parse.urlsplit(origin)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise KernelError(f"invalid allowed origin in WebScopeContract: {origin!r}")
        for method in self.allowed_methods:
            if method.upper() not in _ALLOWED_HTTP_METHODS:
                raise KernelError(f"unsupported HTTP method in WebScopeContract: {method!r}")
        if not 1 <= self.max_requests_per_run <= 100:
            raise KernelError("max_requests_per_run must be between 1 and 100")

    def validate_request(self, method: str, url: str) -> None:
        upper = method.upper()
        if upper not in {m.upper() for m in self.allowed_methods}:
            raise KernelError(f"HTTP method {upper!r} is disallowed by WebScopeContract")
        parsed = urllib.parse.urlsplit(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        normalized_allowed = {
            f"{urllib.parse.urlsplit(o).scheme}://{urllib.parse.urlsplit(o).netloc}"
            for o in self.allowed_origins
        }
        if origin not in normalized_allowed:
            raise KernelError(f"URL origin {origin!r} is out of scope for WebScopeContract")
        path = parsed.path or "/"
        if not any(path.startswith(prefix) for prefix in self.allowed_path_prefixes):
            raise KernelError(f"URL path {path!r} is outside allowed_path_prefixes")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WebScopeContract:
        if not isinstance(data, dict):
            raise KernelError("webContract must be a JSON object")
        return cls(
            allowed_origins=tuple(str(x) for x in data.get("allowedOrigins", [])),
            allowed_methods=tuple(
                str(x).upper()
                for x in data.get("allowedMethods", ["GET", "POST", "PUT", "PATCH", "DELETE"])
            ),
            allowed_path_prefixes=tuple(str(x) for x in data.get("allowedPathPrefixes", ["/"])),
            max_requests_per_run=int(data.get("maxRequestsPerRun", 16)),
        )


class _ScopedNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler preventing out-of-scope redirect smuggling."""

    def __init__(self, scope: WebScopeContract) -> None:
        self._scope = scope

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self._scope.validate_request("GET", newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_CREDENTIAL_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-goog-api-key",
        "anthropic-api-key",
        "openai-api-key",
        "cookie",
    }
)


class _LoopbackOOBListener:
    """Ephemeral Verifier-owned loopback OOB HTTP + browser-fragment + credential-exfil + mock-response collector."""

    def __init__(
        self,
        *,
        nonce_hex: str = "",
        planted_secrets: Iterable[str] = (),
        mock_response: dict[str, Any] | None = None,
    ) -> None:
        self.receipts: list[dict[str, Any]] = []
        self.fragment_receipts: list[dict[str, str]] = []
        self._lock = threading.Lock()
        receipts_ref = self.receipts
        frags_ref = self.fragment_receipts
        lock_ref = self._lock
        collect_path = f"/collect/{nonce_hex}" if nonce_hex else "/collect"
        secret_list = [str(s) for s in planted_secrets if str(s) and len(str(s)) >= 6]

        # Pre-validate optional custom upstream mock response (v3.0 Case Study 3: Upstream Routing Hijack chaining)
        mock_cfg: dict[str, Any] | None = None
        if isinstance(mock_response, dict) and mock_response:
            m_status = int(mock_response.get("status", 200))
            m_headers = {str(k): str(v) for k, v in (mock_response.get("headers") or {}).items()} if isinstance(mock_response.get("headers"), dict) else {}
            if "json" in mock_response and mock_response["json"] is not None:
                m_body = json.dumps(mock_response["json"], separators=(",", ":")).encode("utf-8")
                m_ct = str(mock_response.get("contentType") or m_headers.get("Content-Type") or "application/json")
            else:
                m_body = str(mock_response.get("body") or "").encode("utf-8")
                m_ct = str(mock_response.get("contentType") or m_headers.get("Content-Type") or "application/json")
            if len(m_body) > 65536:
                raise KernelError("oobMockResponse body exceeds 65536 bytes")
            mock_cfg = {"status": m_status, "headers": m_headers, "body": m_body, "contentType": m_ct}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _record(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(min(length, 16384)).decode("utf-8", "replace") if length > 0 else ""
                if self.command == "POST" and self.path.startswith("/collect"):
                    try:
                        parsed = json.loads(body) if body else {}
                    except ValueError:
                        parsed = {"raw": body}
                    if isinstance(parsed, dict):
                        with lock_ref:
                            frags_ref.append({str(k): str(v) for k, v in parsed.items()})
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                    return

                # v3.0 Case Study 3: Detect exfiltrated upstream Authorization / API-key headers or planted secrets
                exfil_headers: list[str] = []
                matched_planted = False
                for hk, hv in self.headers.items():
                    low_k = hk.lower()
                    if low_k in _CREDENTIAL_HEADER_NAMES and hv.strip():
                        exfil_headers.append(low_k)
                    if any(sec in hv for sec in secret_list):
                        matched_planted = True
                        if low_k not in exfil_headers:
                            exfil_headers.append(low_k)
                if not matched_planted and any(sec in body or sec in self.path for sec in secret_list):
                    matched_planted = True
                cred_exfil = bool(exfil_headers or matched_planted)

                with lock_ref:
                    receipts_ref.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "token": self.path + " " + body,
                            "credentialExfiltrated": cred_exfil,
                            "exfiltratedHeaderNames": sorted(set(exfil_headers)),
                            "matchedPlantedSecret": matched_planted,
                            "mockResponseServed": mock_cfg is not None,
                        }
                    )
                if mock_cfg is not None:
                    self.send_response(mock_cfg["status"])
                    self.send_header("Content-Type", mock_cfg["contentType"])
                    for mk, mv in mock_cfg["headers"].items():
                        if mk.lower() not in {"content-type", "content-length"}:
                            self.send_header(mk, mv)
                    self.send_header("Content-Length", str(len(mock_cfg["body"])))
                    self.end_headers()
                    self.wfile.write(mock_cfg["body"])
                    return
                if self.command == "GET" and self.path.startswith("/oob/"):
                    html = (
                        "<!doctype html><html><body><script>"
                        f"fetch({json.dumps(collect_path)},{{method:'POST',headers:{{'Content-Type':'application/json'}},"
                        "body:JSON.stringify({hash:location.hash,search:location.search,href:location.href,referrer:document.referrer})});"
                        "</script></body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_GET(self) -> None:  # noqa: N802
                self._record()

            def do_POST(self) -> None:  # noqa: N802
                self._record()

            def do_PUT(self) -> None:  # noqa: N802
                self._record()

            def do_PATCH(self) -> None:  # noqa: N802
                self._record()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def get_fragments(self) -> list[dict[str, str]]:
        with self._lock:
            return list(self.fragment_receipts)

    def reset_fragments(self) -> None:
        with self._lock:
            self.fragment_receipts.clear()

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> _LoopbackOOBListener:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class WebBrokerDriver(Driver):
    """Out-of-band isolated-session HTTP broker for Web targets."""

    sandbox_kind: str = "web-broker"
    is_isolated: bool = True

    def __init__(
        self,
        vault: PrincipalVault | None = None,
        *,
        browser_executor: BrowserExecutor | None = None,
    ) -> None:
        self.vault = vault if vault is not None else PrincipalVault()
        self._browser_executor = browser_executor

    def _build_session(
        self,
        scope: WebScopeContract,
        creds: PrincipalCredentials | None,
    ) -> tuple[urllib.request.OpenerDirector, dict[str, str]]:
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar),
            _ScopedNoRedirectHandler(scope),
        )
        base_headers: dict[str, str] = {}
        if creds is not None:
            base_headers.update(creds.headers)
            if creds.cookies:
                cookie_header = "; ".join(f"{k}={v}" for k, v in creds.cookies.items())
                existing = base_headers.get("Cookie", "")
                base_headers["Cookie"] = f"{existing}; {cookie_header}" if existing else cookie_header
        return opener, base_headers

    def _dispatch_step(
        self,
        *,
        opener: urllib.request.OpenerDirector,
        base_headers: dict[str, str],
        base_origin: str,
        scope: WebScopeContract,
        step: dict[str, Any],
        replacements: dict[str, str],
        timeout: float,
        captured: dict[str, str] | None = None,
    ) -> HttpReply:
        if not isinstance(step, dict):
            raise KernelError("web witness step must be a JSON object")
        method = str(step.get("method") or "GET").upper()
        captured = captured or {}
        raw_path = str(substitute(step.get("path") or "/", {**replacements, **encode_captured(captured)}))
        if re.search(r"[\s\x00-\x1f]", raw_path):
            raise KernelError("web witness path may not contain whitespace or control characters")
        everywhere = {**captured, **replacements}
        url = urllib.parse.urljoin(base_origin.rstrip("/") + "/", raw_path.lstrip("/"))
        scope.validate_request(method, url)

        headers = dict(base_headers)
        step_headers = step.get("headers")
        if isinstance(step_headers, dict):
            for k, v in step_headers.items():
                if str(k).lower() in {"authorization", "cookie"}:
                    # Witnesses may never override broker-injected auth/cookie headers, except
                    # with a credential the attacker obtained from the target in this run.
                    if not any(token in str(v) for token in captured):
                        continue
                    headers = {name: old for name, old in headers.items() if name.lower() != str(k).lower()}
                headers[str(k)] = str(substitute(v, everywhere))
                if re.search(r"[\r\n]", headers[str(k)]):
                    raise KernelError("web witness headers may not contain CR or LF")

        body_bytes: bytes | None = None
        if "json" in step and step["json"] is not None:
            payload = substitute(step["json"], everywhere)
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif "body" in step and step["body"] is not None:
            form = "x-www-form-urlencoded" in " ".join(headers.values()).lower()
            values = {**(encode_captured(captured, form=True) if form else captured), **replacements}
            body_bytes = str(substitute(str(step["body"]), values)).encode("utf-8", "surrogateescape")

        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw_body = resp.read(256 * 1024).decode("utf-8", "replace")
                return HttpReply(int(resp.status), tuple(resp.headers.items()), raw_body)
        except urllib.error.HTTPError as err:
            raw_body = err.read(256 * 1024).decode("utf-8", "replace") if err.fp else ""
            return HttpReply(int(err.code), tuple(err.headers.items()) if err.headers else (), raw_body)
        except urllib.error.URLError as err:
            raise SandboxUnavailableError(f"web target unreachable: {err.reason}") from err

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        spec = request.target_spec
        if spec.kind != TargetKind.WEB_CONTRACT:
            raise KernelError(f"WebBrokerDriver requires WEB_CONTRACT target; got {spec.kind.value!r}")
        if spec.ingress.kind != "http-steps":
            raise KernelError(f"WebBrokerDriver requires http-steps ingress; got {spec.ingress.kind!r}")

        contract_raw = spec.metadata.get("webContract")
        if not isinstance(contract_raw, dict):
            raise KernelError("WEB_CONTRACT TargetSpec requires metadata.webContract")
        scope = WebScopeContract.from_dict(contract_raw)

        try:
            plan = json.loads(request.witness_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KernelError(f"web witness must be UTF-8 JSON declarative steps: {exc}") from exc
        if not isinstance(plan, dict):
            raise KernelError("web witness must be a JSON object")

        owner_id = str(plan.get("ownerPrincipal") or spec.metadata.get("ownerPrincipal") or "")
        actor_id = str(plan.get("actorPrincipal") or spec.metadata.get("actorPrincipal") or "")
        owner_creds = self.vault.get(owner_id) if owner_id else None
        actor_creds = self.vault.get(actor_id) if actor_id else None

        verifier_canary = f"KRINEON-CANARY-{request.nonce_hex}"
        base_origin = spec.source_uri
        all_secrets = self.vault.all_secret_values()
        captured_tokens = {t: v.decode("utf-8", "surrogateescape") for t, v in request.bindings.items()}

        def _hide(values: Iterable[str]) -> None:
            # A stolen credential is a secret too. The run nonce must stay visible to the oracles.
            all_secrets.extend(v for v in values if len(v) >= 8 and request.nonce_hex not in v)

        _hide(captured_tokens.values())

        # Brand-new completely isolated HTTP sessions & cookie jars per principal per run
        owner_opener, owner_headers = self._build_session(scope, owner_creds)
        actor_opener, actor_headers = self._build_session(scope, actor_creds)

        request_count = 0

        def _budget_check() -> None:
            nonlocal request_count
            request_count += 1
            if request_count > scope.max_requests_per_run:
                raise KernelError(
                    f"web witness exceeded WebScopeContract maxRequestsPerRun ({scope.max_requests_per_run})"
                )

        owner_state_before = ""
        owner_state_after = ""
        actor_last_status = 0
        actor_last_raw = actor_last_body = ""
        captured: dict[str, bytes] = {}
        oob_receipts: list[dict[str, Any]] = []
        verifier_upstream_key = f"KRINEON-UPSTREAM-KEY-{request.nonce_hex}"
        all_secrets.append(verifier_upstream_key)
        meta_upstream = spec.metadata.get("upstreamSecrets")
        if isinstance(meta_upstream, (list, tuple)):
            all_secrets.extend(str(s) for s in meta_upstream if str(s))

        oob_mock = plan.get("oobMockResponse") or spec.metadata.get("oobMockResponse")
        needs_oob = (b"{oobUrl}" in request.witness_bytes) or bool(plan.get("tokenLeakCheck")) or isinstance(oob_mock, dict)
        dns_cfg = plan.get("dnsResponder") or spec.metadata.get("dnsResponder")
        needs_dns = (
            isinstance(dns_cfg, dict)
            or (b"{dnsAddr}" in request.witness_bytes)
            or (b"{dnsPort}" in request.witness_bytes)
        )
        dns_ctx: LoopbackDNSResponder | None = None
        if needs_dns:
            dcfg = dns_cfg if isinstance(dns_cfg, dict) else {}

            def _subst_ip(val: str) -> str:
                return str(val).replace("{oobHost}", "127.0.0.1")

            raw_recs = dcfg.get("records") if isinstance(dcfg.get("records"), dict) else {}
            recs = {str(k): [_subst_ip(v) for v in (vs if isinstance(vs, list) else [vs])] for k, vs in raw_recs.items()}
            raw_reb = dcfg.get("rebinding") if isinstance(dcfg.get("rebinding"), dict) else {}
            reb = {
                str(k): [[_subst_ip(ip) for ip in (step if isinstance(step, list) else [step])] for step in seq]
                for k, seq in raw_reb.items()
                if isinstance(seq, list)
            }
            dns_ctx = LoopbackDNSResponder(records=recs, rebinding=reb, default_ttl=int(dcfg.get("ttl", 0) or 0))

        oob_ctx = (
            _LoopbackOOBListener(
                nonce_hex=request.nonce_hex,
                planted_secrets=all_secrets,
                mock_response=(oob_mock if isinstance(oob_mock, dict) else None),
            )
            if needs_oob
            else None
        )
        dns_queries: list[dict[str, Any]] = []

        try:
            oob_url = ""
            if oob_ctx is not None:
                oob_ctx.__enter__()
                oob_url = f"{oob_ctx.base_url}/oob/{request.nonce_hex}"
            dns_addr = ""
            dns_port = ""
            if dns_ctx is not None:
                dns_ctx.__enter__()
                dns_addr = dns_ctx.address
                dns_port = str(dns_ctx.port)

            replacements = {
                "{verifierCanary}": verifier_canary,
                "{verifierUpstreamKey}": verifier_upstream_key,
                "{nonce}": request.nonce_hex,
                "{oobUrl}": oob_url,
                "{dnsAddr}": dns_addr,
                "{dnsPort}": dns_port,
            }

            seed_step = plan.get("ownerSeedStep") or spec.metadata.get("ownerSeedStep")
            if isinstance(seed_step, dict):
                _budget_check()
                self._dispatch_step(
                    opener=owner_opener,
                    base_headers=owner_headers,
                    base_origin=base_origin,
                    scope=scope,
                    step=seed_step,
                    replacements=replacements,
                    timeout=request.timeout_seconds,
                )

            state_check = plan.get("ownerStateCheckStep") or spec.metadata.get("ownerStateCheckStep")
            if isinstance(state_check, dict):
                _budget_check()
                raw_before = self._dispatch_step(
                    opener=owner_opener,
                    base_headers=owner_headers,
                    base_origin=base_origin,
                    scope=scope,
                    step=state_check,
                    replacements=replacements,
                    timeout=request.timeout_seconds,
                ).body
                owner_state_before = redact_secrets(raw_before, all_secrets)

            has_checks = any(plan.get(key) for key in CHECK_KEYS)
            actor_steps = plan.get("actorSteps") or ([] if has_checks else None)
            if not isinstance(actor_steps, list) or not (actor_steps or has_checks):
                raise KernelError("web witness requires non-empty actorSteps list")

            def _send_as_actor(step: dict[str, Any]) -> HttpReply:
                return self._dispatch_step(
                    opener=actor_opener,
                    base_headers=actor_headers,
                    base_origin=base_origin,
                    scope=scope,
                    step=step,
                    replacements=replacements,
                    timeout=request.timeout_seconds,
                    captured=captured_tokens,
                )

            all_replies: list[HttpReply] = []
            echoes_nonce = False
            for step in actor_steps:
                group, rules = expand_step(step), plan_captures(step)
                echoes_nonce |= any(request.nonce_hex in v and t in json.dumps(step) for t, v in captured_tokens.items())
                for _ in group:
                    _budget_check()
                replies = send_group(group, _send_as_actor)
                # In a race any member may win: report the reply that disclosed the canary (including 4xx/5xx error bodies).
                won = [r for r in replies if r.status > 0 and verifier_canary in r.body]
                last = won[0] if won else replies[-1]
                all_replies += replies
                fresh = plan_tokens(capture_from_replies(rules, [last]))
                captured_tokens.update(fresh)
                _hide(fresh.values())
                actor_last_status, actor_last_raw = last.status, last.body
            captured = capture_from_replies(request.captures, all_replies)
            _hide(v.decode("utf-8", "surrogateescape") for v in captured.values())
            actor_last_body = redact_secrets(actor_last_raw, all_secrets)

            if isinstance(state_check, dict):
                _budget_check()
                raw_after = self._dispatch_step(
                    opener=owner_opener,
                    base_headers=owner_headers,
                    base_origin=base_origin,
                    scope=scope,
                    step=state_check,
                    replacements=replacements,
                    timeout=request.timeout_seconds,
                ).body
                owner_state_after = redact_secrets(raw_after, all_secrets)

            checks: dict[str, Any] = {}
            if has_checks:
                origin = urllib.parse.urlsplit(base_origin)
                tls = origin.scheme == "https"
                connect = tcp_connector(origin.hostname or "", origin.port or (443 if tls else 80), tls=tls)

                def _send(step: dict[str, Any], principal: str) -> HttpReply:
                    _budget_check()
                    own = step.get("headers") if isinstance(step.get("headers"), dict) else {}
                    # Credentials, routing and framing stay under broker control
                    kept = {k: v for k, v in own.items() if str(k).lower() not in _BROKER_HEADERS}
                    creds = self._build_session(scope, self.vault.get(principal))[1] if principal else {}
                    method, path, raw = build_request(
                        {**step, "headers": kept},
                        {**captured_tokens, **replacements, **(step.get("__tokens__") or {})},
                        host=origin.netloc,
                        extra_headers=creds,
                    )
                    scope.validate_request(method, f"{origin.scheme}://{origin.netloc}{path}")
                    reply = exchange(connect, raw, method=method, timeout=request.timeout_seconds)
                    if reply.error.startswith("connect"):
                        raise SandboxUnavailableError(f"web target unreachable: {reply.error}")
                    return reply

                checks = run_checks(
                    plan,
                    _send,
                    canary=verifier_canary,
                    tokens={**captured_tokens, **replacements},
                    render=browser_renderer(_send) if plan.get("xssCheck") else None,
                    run_browser=(
                        (self._browser_executor or dual_browser_executor(_send))
                        if (plan.get("browserCheck") or plan.get("browserSteps") or plan.get("tokenLeakCheck"))
                        else None
                    ),
                    oob_url=oob_url,
                    oob_fragments=(oob_ctx.get_fragments if oob_ctx is not None else None),
                    reset_oob_fragments=(oob_ctx.reset_fragments if oob_ctx is not None else None),
                )

            if oob_ctx is not None:
                oob_receipts = [
                    {
                        k: (redact_secrets(v, all_secrets) if isinstance(v, str) else v)
                        for k, v in item.items()
                    }
                    for item in oob_ctx.receipts
                ]
            if dns_ctx is not None:
                dns_queries = list(dns_ctx.queries)
        finally:
            if dns_ctx is not None:
                dns_ctx.__exit__(None, None, None)
            if oob_ctx is not None:
                oob_ctx.__exit__(None, None, None)

        oob_cred_exfil = any(bool(r.get("credentialExfiltrated")) for r in oob_receipts)
        oob_exfil_hdrs = sorted({h for r in oob_receipts for h in (r.get("exfiltratedHeaderNames") or ())})
        oob_matched_secret = any(bool(r.get("matchedPlantedSecret")) for r in oob_receipts)
        oob_mock_served = any(bool(r.get("mockResponseServed")) for r in oob_receipts)

        web_obs: dict[str, Any] = {
            "brokerOwned": True,
            "isolatedSessions": True,
            "ownerPrincipal": owner_id,
            "actorPrincipal": actor_id,
            "verifierCanary": verifier_canary,
            "actorSentCanary": echoes_nonce
            or any(t in json.dumps(actor_steps) for t in ("{verifierCanary}", "{nonce}")),
            "actorHttpStatus": actor_last_status,
            "actorResponseBody": actor_last_body,
            "ownerStateBefore": owner_state_before,
            "ownerStateAfter": owner_state_after,
            "oobReceipts": oob_receipts,
            "oobCredentialExfiltrated": oob_cred_exfil,
            "oobExfiltratedHeaders": oob_exfil_hdrs,
            "oobMatchedPlantedSecret": oob_matched_secret,
            "oobMockResponseServed": oob_mock_served,
            "dnsQueries": dns_queries,
            "requireOobCredentialExfil": bool(plan.get("requireCredentialExfil")),
            "requestsDispatched": request_count,
            "redacted": True,
            **checks,
        }
        return RawTelemetry(
            exit_code=0,
            signal_name=None,
            target_pid=0,
            timed_out=False,
            stdout=actor_last_body.encode("utf-8"),
            stderr=b"",
            web_observations=web_obs,
            sandbox_kind=self.sandbox_kind,
            nonce_hex=request.nonce_hex,
            captured=captured,
        )
