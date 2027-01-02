"""Fixed Verifier-owned out-of-band oracle predicates.

Every oracle evaluates strictly out-of-band telemetry captured by a Kernel Driver.
Target-controlled stdout and stderr are NEVER trusted for sanitizer or memory
violation claims, closing stdout-JSON and ASan stderr-echo spoofing by design.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from krineon.kernel.spec import OracleId

_ASAN_HEADER_RE = re.compile(
    r"==(\d+)==ERROR:\s*(AddressSanitizer|MemorySanitizer|ThreadSanitizer):\s*"
    r"([A-Za-z0-9_-]+)(?:\s+on\s+(?:unknown\s+)?address\s+(0x[0-9a-fA-F]+))?"
)
_TSAN_HEADER_RE = re.compile(
    r"WARNING:\s*ThreadSanitizer:\s*([^\n(]+?)\s*\(pid=(\d+)\)"
)
_ASAN_ACCESS_RE = re.compile(
    r"^(READ|WRITE)\s+of\s+size\s+(\d+)\s+at\s+(0x[0-9a-fA-F]+)",
    re.MULTILINE,
)
_UBSAN_ERROR_RE = re.compile(r"runtime error:\s*([^\n]+)")
_GDB_SIGNAL_RE = re.compile(
    r"(?:Program received signal\s+(SIG[A-Z0-9]+)|stop reason = signal\s+(SIG[A-Z0-9]+))"
)
_GDB_PC_RE = re.compile(r"^\s*(?:pc|rip|eip)\s+0x([0-9a-fA-F]+)\b", re.MULTILINE)
_KASAN_RE = re.compile(
    r"(BUG:\s*(?:KASAN|KMSAN|UBSAN):[^\n]+|BUG:\s*kernel NULL pointer dereference[^\n]*|Kernel panic - not syncing:[^\n]+)"
)
_KCSAN_RE = re.compile(r"(BUG:\s*KCSAN:\s*data-race[^\n]*)")
_V8_SANDBOX_VIOLATION_RE = re.compile(
    r"(V8 sandbox violation detected[^\n]*|Sandbox violation[^\n]*|Check failed:\s*!InSandbox[^\n]*|SBXCHECK failed:[^\n]*)",
    re.IGNORECASE,
)
_V8_IN_SANDBOX_ONLY_RE = re.compile(r"(?:in-sandbox crash|harmless crash inside the V8 sandbox|sandbox violation NOT detected)", re.IGNORECASE)
_FAULT_SIGNALS = frozenset({"SIGABRT", "SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGTRAP"})


@dataclass(frozen=True)
class RawTelemetry:
    """Out-of-band execution observations captured by a Kernel Driver."""

    exit_code: int | None
    signal_name: str | None
    target_pid: int
    timed_out: bool
    stdout: bytes = b""
    stderr: bytes = b""
    asan_private_log: bytes = b""
    ubsan_private_log: bytes = b""
    debugger_transcript: bytes = b""
    vm_serial_log: bytes = b""
    web_observations: dict[str, Any] = field(default_factory=dict)
    boundary_observations: dict[str, Any] = field(default_factory=dict)
    sandbox_kind: str = "local-process"
    nonce_hex: str = ""
    captured: dict[str, bytes] = field(default_factory=dict, repr=False)  # for later chain steps, never stored


@dataclass(frozen=True)
class OracleEvaluation:
    """Deterministic verdict of one oracle predicate over one telemetry capture."""

    violated: bool
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


def _abnormal_termination(telemetry: RawTelemetry) -> bool:
    if telemetry.signal_name in _FAULT_SIGNALS:
        return True
    if telemetry.exit_code is not None and telemetry.exit_code != 0:
        return True
    # A forking server outlives the worker that died, and the Kernel stops it afterwards.
    return telemetry.exit_code is None and telemetry.web_observations.get("serverSession") is True


def _eval_asan_fault(telemetry: RawTelemetry) -> OracleEvaluation:
    # Strictly read Verifier-private `ASAN_OPTIONS=log_path` file; NEVER stderr.
    if not telemetry.asan_private_log:
        return OracleEvaluation(
            violated=False,
            reason="no out-of-band ASan private log captured",
        )
    text = telemetry.asan_private_log.decode("utf-8", "replace")
    header = _ASAN_HEADER_RE.search(text)
    if header is not None:
        asan_pid = int(header.group(1))
        sanitizer = header.group(2)
        bug_class = header.group(3)
        fault_addr = header.group(4)
    elif (tsan_hdr := _TSAN_HEADER_RE.search(text)) is not None:
        asan_pid = int(tsan_hdr.group(2))
        sanitizer = "ThreadSanitizer"
        bug_class = re.sub(r"\s+", "-", tsan_hdr.group(1).strip().lower())
        fault_addr = None
    else:
        return OracleEvaluation(
            violated=False,
            reason="ASan private log contains no sanitizer error header",
        )
    if telemetry.target_pid > 0 and asan_pid != telemetry.target_pid:
        return OracleEvaluation(
            violated=False,
            reason=f"ASan log PID {asan_pid} does not match target PID {telemetry.target_pid}",
        )
    if not _abnormal_termination(telemetry):
        return OracleEvaluation(
            violated=False,
            reason="ASan private log conflicts with clean exit code 0",
        )
    access = _ASAN_ACCESS_RE.search(text)
    return OracleEvaluation(
        violated=True,
        reason=f"{sanitizer}:{bug_class}",
        details={
            "source": "asan-private-log",
            "sanitizer": sanitizer,
            "bugClass": bug_class,
            "asanPid": asan_pid,
            "faultAddress": fault_addr,
            "accessMode": access.group(1) if access else None,
            "accessSize": int(access.group(2)) if access else None,
            "exitCode": telemetry.exit_code,
            "signal": telemetry.signal_name,
        },
    )


def _eval_ubsan_fault(telemetry: RawTelemetry) -> OracleEvaluation:
    if not telemetry.ubsan_private_log:
        return OracleEvaluation(
            violated=False,
            reason="no out-of-band UBSan private log captured",
        )
    text = telemetry.ubsan_private_log.decode("utf-8", "replace")
    match = _UBSAN_ERROR_RE.search(text)
    if match is None:
        return OracleEvaluation(
            violated=False,
            reason="UBSan private log contains no runtime error",
        )
    if not _abnormal_termination(telemetry):
        return OracleEvaluation(
            violated=False,
            reason="UBSan private log conflicts with clean exit code 0",
        )
    return OracleEvaluation(
        violated=True,
        reason="UndefinedBehaviorSanitizer",
        details={
            "source": "ubsan-private-log",
            "diagnostic": match.group(1).strip()[:240],
            "exitCode": telemetry.exit_code,
            "signal": telemetry.signal_name,
        },
    )


def _eval_controlled_pc(telemetry: RawTelemetry) -> OracleEvaluation:
    if not telemetry.debugger_transcript:
        return OracleEvaluation(
            violated=False,
            reason="controlled-pc requires pinned system debugger transcript",
        )
    if not telemetry.nonce_hex:
        return OracleEvaluation(
            violated=False,
            reason="controlled-pc requires verifier-generated nonce",
        )
    text = telemetry.debugger_transcript.decode("utf-8", "replace")
    sig_match = _GDB_SIGNAL_RE.search(text)
    signal_name = next((g for g in sig_match.groups() if g), None) if sig_match else None
    if signal_name not in {"SIGSEGV", "SIGILL", "SIGBUS"}:
        return OracleEvaluation(
            violated=False,
            reason="debugger transcript did not observe a control-flow fault signal",
        )
    pcs = _GDB_PC_RE.findall(text)
    if not pcs:
        return OracleEvaluation(
            violated=False,
            reason="debugger transcript contains no PC register",
        )
    observed = pcs[-1].lower().lstrip("0") or "0"
    expected = telemetry.nonce_hex.lower().lstrip("0") or "0"
    if observed != expected:
        return OracleEvaluation(
            violated=False,
            reason=f"observed PC 0x{observed} did not match verifier nonce 0x{expected}",
        )
    return OracleEvaluation(
        violated=True,
        reason=f"controlled-pc:{signal_name}",
        details={
            "source": "pinned-debugger",
            "signal": signal_name,
            "observedPcHex": observed,
            "nonceHex": expected,
        },
    )


def _eval_kasan_splat(telemetry: RawTelemetry) -> OracleEvaluation:
    if not telemetry.vm_serial_log:
        return OracleEvaluation(
            violated=False,
            reason="kasan-splat requires disposable microVM serial log",
        )
    text = telemetry.vm_serial_log.decode("utf-8", "replace")
    match = _KASAN_RE.search(text)
    if match is None:
        return OracleEvaluation(
            violated=False,
            reason="no KASAN/KMSAN/UBSAN/kernel-panic splat in microVM serial log",
        )
    return OracleEvaluation(
        violated=True,
        reason="kasan-splat",
        details={
            "source": "microvm-serial",
            "splat": match.group(1).strip()[:240],
        },
    )


def _eval_kcsan_race(telemetry: RawTelemetry) -> OracleEvaluation:
    if not telemetry.vm_serial_log:
        return OracleEvaluation(
            violated=False,
            reason="kcsan-race requires disposable microVM serial log",
        )
    text = telemetry.vm_serial_log.decode("utf-8", "replace")
    match = _KCSAN_RE.search(text)
    if match is None:
        return OracleEvaluation(
            violated=False,
            reason="no KCSAN data-race splat in microVM serial log",
        )
    return OracleEvaluation(
        violated=True,
        reason="kcsan-race",
        details={
            "source": "microvm-serial",
            "splat": match.group(1).strip()[:240],
        },
    )


def _eval_web_cross_tenant_read(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.web_observations
    if not isinstance(obs, dict) or not obs:
        return OracleEvaluation(
            violated=False,
            reason="web-cross-tenant-read requires out-of-band WebBroker observations",
        )
    # P0-3: Dual-browser multi-principal mode (`browserCheck` / `browserSteps`)
    bchk = _check(telemetry, "browserCheck")
    if bchk is not None:
        if bchk.get("isolatedProfiles") is not True or bchk.get("distinctPrincipals") is not True:
            return OracleEvaluation(False, "browserCheck requires two isolated browser profiles for distinct principals")
        if bchk.get("attackerBeforeDenied") is not True:
            return OracleEvaluation(
                False,
                f"attacker was not denied before dual-browser run (status={bchk.get('attackerBeforeStatus')})",
            )
        if bchk.get("victimBrowserRan") is not True or bchk.get("visibleDomAssertionsPassed") is not True:
            return OracleEvaluation(False, "victim browser navigation or visible-DOM assertions failed")
        if bchk.get("canaryDisclosed") is True or bchk.get("attackerAfterAllowed") is True:
            return OracleEvaluation(
                True,
                "web-cross-tenant-read",
                {
                    "source": "dual-browser-broker",
                    "ownerPrincipal": bchk.get("ownerPrincipal"),
                    "actorPrincipal": bchk.get("actorPrincipal"),
                    "attackerBeforeStatus": bchk.get("attackerBeforeStatus"),
                    "attackerAfterStatus": bchk.get("attackerAfterStatus"),
                    "canaryDisclosed": bool(bchk.get("canaryDisclosed")),
                    "visibleDomAssertionsPassed": True,
                },
            )
        return OracleEvaluation(
            False,
            f"attacker remained unauthorized after victim browser flow (status={bchk.get('attackerAfterStatus')})",
        )

    if obs.get("brokerOwned") is not True or obs.get("isolatedSessions") is not True:
        return OracleEvaluation(
            violated=False,
            reason="web observations must come from isolated broker-owned sessions",
        )
    canary = str(obs.get("verifierCanary") or "")
    expected_nonce = telemetry.nonce_hex
    if not canary or (expected_nonce and expected_nonce not in canary):
        return OracleEvaluation(
            violated=False,
            reason="verifier canary is missing or not bound to the run nonce",
        )
    principal_a = str(obs.get("ownerPrincipal") or "")
    principal_b = str(obs.get("actorPrincipal") or "")
    if not principal_a or not principal_b or principal_a == principal_b:
        return OracleEvaluation(
            violated=False,
            reason="cross-tenant read requires distinct owner and actor principals",
        )
    if obs.get("actorSentCanary") is True:
        return OracleEvaluation(
            violated=False,
            reason="actor requests carry the run canary themselves, so its return proves no disclosure",
        )
    actor_body = str(obs.get("actorResponseBody") or "")
    actor_status = obs.get("actorHttpStatus")
    # v3.2 Upgrade #1: A cross-tenant canary disclosed inside a 4xx/5xx error body (e.g. HTTP 403/422/500)
    # while actorSentCanary is False is a real cross-tenant leak, never a benign refusal.
    if canary in actor_body and isinstance(actor_status, int) and actor_status > 0:
        return OracleEvaluation(
            violated=True,
            reason="web-cross-tenant-read",
            details={
                "source": "web-broker",
                "ownerPrincipal": principal_a,
                "actorPrincipal": principal_b,
                "actorHttpStatus": actor_status,
                "canaryDisclosed": True,
                "leakedViaErrorStatus": bool(actor_status >= 400),
            },
        )
    return OracleEvaluation(
        violated=False,
        reason="actor principal did not receive owner canary in response",
    )


def _eval_web_authz_mutation(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.web_observations
    if not isinstance(obs, dict) or not obs:
        return OracleEvaluation(
            violated=False,
            reason="web-authz-mutation requires out-of-band WebBroker observations",
        )
    # P0-3: Dual-browser multi-principal mode (`browserCheck` / `browserSteps`)
    bchk = _check(telemetry, "browserCheck")
    if bchk is not None:
        if bchk.get("isolatedProfiles") is not True or bchk.get("distinctPrincipals") is not True:
            return OracleEvaluation(False, "browserCheck requires two isolated browser profiles for distinct principals")
        if bchk.get("attackerBeforeDenied") is not True:
            return OracleEvaluation(
                False,
                f"attacker was not denied before dual-browser run (status={bchk.get('attackerBeforeStatus')})",
            )
        if bchk.get("victimBrowserRan") is not True or bchk.get("visibleDomAssertionsPassed") is not True:
            return OracleEvaluation(False, "victim browser navigation or visible-DOM assertions failed")
        if bchk.get("ownerStateMutated") is True or bchk.get("attackerAfterAllowed") is True:
            return OracleEvaluation(
                True,
                "web-authz-mutation",
                {
                    "source": "dual-browser-broker",
                    "ownerPrincipal": bchk.get("ownerPrincipal"),
                    "actorPrincipal": bchk.get("actorPrincipal"),
                    "attackerBeforeStatus": bchk.get("attackerBeforeStatus"),
                    "attackerAfterStatus": bchk.get("attackerAfterStatus"),
                    "ownerStateMutated": bool(bchk.get("ownerStateMutated")),
                    "attackerAfterAllowed": bool(bchk.get("attackerAfterAllowed")),
                    "visibleDomAssertionsPassed": True,
                },
            )
        return OracleEvaluation(
            False,
            "victim browser flow neither mutated owner state nor granted attacker access",
        )

    if obs.get("brokerOwned") is not True or obs.get("isolatedSessions") is not True:
        return OracleEvaluation(
            violated=False,
            reason="web observations must come from isolated broker-owned sessions",
        )
    principal_a = str(obs.get("ownerPrincipal") or "")
    principal_b = str(obs.get("actorPrincipal") or "")
    if not principal_a or not principal_b or principal_a == principal_b:
        return OracleEvaluation(
            violated=False,
            reason="authz mutation requires distinct owner and actor principals",
        )
    before = str(obs.get("ownerStateBefore") or "")
    after = str(obs.get("ownerStateAfter") or "")
    expected_nonce = telemetry.nonce_hex
    if after != before and expected_nonce and expected_nonce in after and expected_nonce not in before:
        return OracleEvaluation(
            violated=True,
            reason="web-authz-mutation",
            details={
                "source": "web-broker",
                "ownerPrincipal": principal_a,
                "actorPrincipal": principal_b,
                "stateMutatedWithNonce": True,
            },
        )
    return OracleEvaluation(
        violated=False,
        reason="owner state did not transition to include actor verifier nonce",
    )


def _eval_web_confused_deputy(telemetry: RawTelemetry) -> OracleEvaluation:
    bchk = _check(telemetry, "browserCheck")
    if bchk is None:
        return OracleEvaluation(
            False,
            "web-confused-deputy requires dual-browser browserCheck / browserSteps observations",
        )
    if bchk.get("isolatedProfiles") is not True or bchk.get("distinctPrincipals") is not True:
        return OracleEvaluation(False, "web-confused-deputy requires two isolated browser profiles for distinct principals")
    if bchk.get("attackerBeforeDenied") is not True:
        return OracleEvaluation(
            False,
            f"attacker was not denied on victim resource before run (status={bchk.get('attackerBeforeStatus')})",
        )
    if bchk.get("victimBrowserRan") is not True:
        return OracleEvaluation(False, "victim isolated browser did not execute SPA navigation steps")
    if bchk.get("visibleDomAssertionsPassed") is not True:
        return OracleEvaluation(
            False,
            f"visible-DOM desync assertions failed: {bchk.get('visibleDomChecks')}",
        )
    if bchk.get("attackerAfterAllowed") is True or bchk.get("ownerStateMutated") is True or bchk.get("canaryDisclosed") is True:
        return OracleEvaluation(
            True,
            "web-confused-deputy",
            {
                "source": "dual-browser-confused-deputy",
                "ownerPrincipal": bchk.get("ownerPrincipal"),
                "actorPrincipal": bchk.get("actorPrincipal"),
                "attackerBeforeStatus": bchk.get("attackerBeforeStatus"),
                "attackerAfterStatus": bchk.get("attackerAfterStatus"),
                "ownerStateMutated": bool(bchk.get("ownerStateMutated")),
                "canaryDisclosed": bool(bchk.get("canaryDisclosed")),
                "visibleDomAssertionsPassed": True,
            },
        )
    return OracleEvaluation(
        False,
        f"confused-deputy flow did not grant attacker access or mutate victim state (afterStatus={bchk.get('attackerAfterStatus')})",
    )


def _eval_web_token_leak(telemetry: RawTelemetry) -> OracleEvaluation:
    """v2.9 Upgrade #4: Browser redirect-fragment / query / referrer token-leak oracle (`web-token-leak`)."""
    obs = _check(telemetry, "tokenLeakCheck")
    if obs is None:
        return OracleEvaluation(
            False,
            "web-token-leak requires out-of-band tokenLeakCheck browser observations",
        )
    if obs.get("verifierTokenBoundToNonce") is not True:
        return OracleEvaluation(False, "verifier token is missing or not bound to the run nonce")
    if obs.get("victimBrowserRan") is not True:
        return OracleEvaluation(False, "victim headless browser did not execute redirect navigation")
    if obs.get("controlLeaked") is True:
        return OracleEvaluation(False, "benign control flow also leaked the verifier token")
    if obs.get("tokenLeaked") is not True:
        return OracleEvaluation(
            False,
            "verifier secret token was not observed in OOB browser location.hash, location.search, or document.referrer",
        )
    leaked_via = [str(v) for v in (obs.get("leakedVia") or ()) if str(v)]
    if not leaked_via:
        return OracleEvaluation(False, "tokenLeakCheck lacked leakedVia channel (hash/search/referrer)")
    return OracleEvaluation(
        True,
        "web-token-leak",
        {
            "source": "browser-oob-fragment-collector",
            "leakedVia": leaked_via,
            "receiptCount": int(obs.get("receiptCount") or 0),
            "ownerPrincipal": obs.get("ownerPrincipal"),
            "controlChecked": bool(obs.get("controlChecked")),
        },
    )


def _eval_web_ssrf_oob(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.web_observations
    if not isinstance(obs, dict) or not obs:
        return OracleEvaluation(
            violated=False,
            reason="web-ssrf-oob requires out-of-band WebBroker listener observations",
        )
    if obs.get("brokerOwned") is not True:
        return OracleEvaluation(
            violated=False,
            reason="OOB receipts must come from the verifier-owned broker listener",
        )
    expected_nonce = telemetry.nonce_hex
    receipts = obs.get("oobReceipts")
    if not expected_nonce or not isinstance(receipts, list):
        return OracleEvaluation(
            violated=False,
            reason="no OOB receipts captured",
        )
    matched = [r for r in receipts if isinstance(r, dict) and expected_nonce in str(r.get("token") or "")]
    if not matched:
        return OracleEvaluation(
            violated=False,
            reason="no OOB callback matched the run nonce",
        )
    cred_exfil = any(bool(r.get("credentialExfiltrated")) for r in matched) or bool(obs.get("oobCredentialExfiltrated"))
    exfil_hdrs = sorted({str(h) for r in matched for h in (r.get("exfiltratedHeaderNames") or ())})
    matched_planted = any(bool(r.get("matchedPlantedSecret")) for r in matched) or bool(obs.get("oobMatchedPlantedSecret"))
    mock_served = any(bool(r.get("mockResponseServed")) for r in matched) or bool(obs.get("oobMockResponseServed"))
    if obs.get("requireOobCredentialExfil") is True and not cred_exfil:
        return OracleEvaluation(
            violated=False,
            reason="OOB callback arrived, but no upstream credential/Authorization header was exfiltrated",
        )
    return OracleEvaluation(
        violated=True,
        reason="web-ssrf-oob",
        details={
            "source": "web-broker-oob",
            "matchedReceipts": len(matched),
            "credentialExfiltrated": cred_exfil,
            "exfiltratedHeaderNames": exfil_hdrs,
            "matchedPlantedSecret": matched_planted,
            "mockResponseServed": mock_served,
        },
    )


def _eval_native_path_escape(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.boundary_observations
    if not isinstance(obs, dict) or not obs:
        return OracleEvaluation(
            violated=False,
            reason="native-path-escape requires out-of-band driver boundary observations",
        )
    if obs.get("driverOwned") is not True:
        return OracleEvaluation(
            violated=False,
            reason="boundary observations must originate from a verifier-owned Driver",
        )
    if not telemetry.nonce_hex:
        return OracleEvaluation(
            violated=False,
            reason="native-path-escape requires a fresh verifier run nonce",
        )

    created = [c for c in obs.get("createdFiles") or [] if isinstance(c, dict)]
    modified = [m for m in obs.get("modifiedFiles") or [] if isinstance(m, dict)]
    deleted = [str(d) for d in obs.get("deletedFiles") or [] if str(d)]
    symlinks = [s for s in obs.get("createdSymlinks") or [] if isinstance(s, dict)]
    protected_allowed = [p for p in obs.get("protectedAllowedViolations") or [] if isinstance(p, dict)]

    nonce_writes = [
        item for item in (*created, *modified) if item.get("containsNonce") is True
    ]
    sentinel_tampered = [
        item for item in modified if item.get("isSentinel") is True
    ]
    sentinel_deleted = [path for path in deleted if path == "sentinel.txt"]
    nonce_symlinks = [
        item for item in symlinks if item.get("containsNonce") is True or item.get("path") == "sentinel.txt"
    ]

    if nonce_writes or sentinel_tampered or sentinel_deleted or nonce_symlinks or protected_allowed or obs.get("readonlySentinelCorrupted") is True:
        return OracleEvaluation(
            violated=True,
            reason="native-path-escape",
            details={
                "source": "driver-boundary-fs",
                "nonceMatchedFiles": [item.get("path") for item in nonce_writes],
                "sentinelModified": bool(sentinel_tampered),
                "sentinelDeleted": bool(sentinel_deleted),
                "readonlySentinelCorrupted": bool(obs.get("readonlySentinelCorrupted")),
                "truncatedFiles": [item.get("path") for item in modified if item.get("truncated")],
                "createdSymlinks": [item.get("path") for item in nonce_symlinks],
                "protectedAllowedViolations": [
                    {
                        "path": item.get("path"),
                        "declaredControlFile": item.get("declaredControlFile"),
                        "osCanonicalMatch": bool(item.get("osCanonicalMatch")),
                        "action": item.get("action"),
                    }
                    for item in protected_allowed
                ],
                "mutatedBeforeReject": bool(telemetry.exit_code not in (None, 0)),
                "exitCode": telemetry.exit_code,
            },
        )
    # v2.9 Upgrade #3: Pre-reject truncation/modification/deletion of any pre-seeded protected file
    pre_seeded_mutated = [item for item in modified if item.get("truncated") or item.get("sha256Before")]
    if pre_seeded_mutated or deleted:
        return OracleEvaluation(
            violated=True,
            reason="mutated-before-reject" if telemetry.exit_code not in (None, 0) else "native-path-escape",
            details={
                "source": "driver-boundary-fs",
                "modifiedPreSeededFiles": [item.get("path") for item in pre_seeded_mutated],
                "truncatedFiles": [item.get("path") for item in pre_seeded_mutated if item.get("truncated")],
                "deletedPreSeededFiles": deleted,
                "mutatedBeforeReject": bool(telemetry.exit_code not in (None, 0)),
                "exitCode": telemetry.exit_code,
            },
        )
    return OracleEvaluation(
        violated=False,
        reason="no unauthorized write, sentinel modification, or nonce-bound escape observed in protected boundary",
    )


def _eval_native_integrity_bypass(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.boundary_observations
    if not isinstance(obs, dict) or not obs:
        return OracleEvaluation(
            violated=False,
            reason="native-integrity-bypass requires out-of-band driver boundary observations",
        )
    if obs.get("driverOwned") is not True:
        return OracleEvaluation(
            violated=False,
            reason="boundary observations must originate from a verifier-owned Driver",
        )
    if not telemetry.nonce_hex:
        return OracleEvaluation(
            violated=False,
            reason="native-integrity-bypass requires a fresh verifier run nonce",
        )

    if obs.get("readonlySentinelCorrupted") is True:
        return OracleEvaluation(
            violated=True,
            reason="readonly-page-cache-corrupted",
            details={
                "source": "driver-boundary-readonly-sentinel",
                "readonlySentinelCorrupted": True,
                "exitCode": telemetry.exit_code,
            },
        )

    commit_artifact = str(obs.get("commitArtifact") or "").strip().lstrip("./")
    modified = [m for m in (obs.get("modifiedFiles") or []) if isinstance(m, dict)]
    deleted = [str(d) for d in (obs.get("deletedFiles") or []) if str(d)]

    # v2.9 Upgrade #3: Pre-Reject Mutation Detection — flag truncation/modification/deletion of pre-seeded
    # existing files EVEN WHEN the target exits non-zero (e.g. header #1 truncated file before header #2 failed).
    if telemetry.exit_code != 0:
        pre_mod = [m for m in modified if (not commit_artifact or str(m.get("path") or "") == commit_artifact)]
        pre_del = [d for d in deleted if (not commit_artifact or d == commit_artifact)]
        if pre_mod or pre_del:
            return OracleEvaluation(
                violated=True,
                reason="mutated-before-reject",
                details={
                    "source": "driver-boundary-pre-reject-mutation",
                    "mutatedBeforeReject": True,
                    "modifiedPreSeededFiles": [item.get("path") for item in pre_mod],
                    "truncatedFiles": [item.get("path") for item in pre_mod if item.get("truncated")],
                    "truncatedToZeroFiles": [item.get("path") for item in pre_mod if item.get("truncatedToZero")],
                    "deletedPreSeededFiles": pre_del,
                    "expectedCommitArtifact": commit_artifact or None,
                    "exitCode": telemetry.exit_code,
                },
            )

    allow_nonzero = bool(obs.get("allowNonZeroExit", False))
    if not allow_nonzero and telemetry.exit_code != 0:
        return OracleEvaluation(
            violated=False,
            reason=f"target did not accept payload cleanly (exit_code={telemetry.exit_code})",
        )

    candidates = [
        item
        for item in (*(obs.get("createdFiles") or []), *modified)
        if isinstance(item, dict) and item.get("containsNonce") is True
    ]
    if commit_artifact:
        matched = [item for item in candidates if str(item.get("path") or "") == commit_artifact]
    else:
        matched = candidates

    if matched:
        return OracleEvaluation(
            violated=True,
            reason="native-integrity-bypass",
            details={
                "source": "driver-boundary-integrity",
                "committedArtifacts": [item.get("path") for item in matched],
                "expectedCommitArtifact": commit_artifact or None,
                "exitCode": telemetry.exit_code,
            },
        )
    return OracleEvaluation(
        violated=False,
        reason=(
            f"committed artifact {commit_artifact!r} did not receive run nonce"
            if commit_artifact
            else "no committed artifact in protected boundary received unverified run nonce"
        ),
    )


def _eval_native_command_exec(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.boundary_observations
    if not isinstance(obs, dict) or not obs:
        return OracleEvaluation(
            violated=False,
            reason="native-command-exec requires out-of-band driver canary observations",
        )
    if obs.get("driverOwned") is not True:
        return OracleEvaluation(
            violated=False,
            reason="command-exec observations must originate from a verifier-owned Driver",
        )
    if not telemetry.nonce_hex:
        return OracleEvaluation(
            violated=False,
            reason="native-command-exec requires a fresh verifier run nonce",
        )
    canary = obs.get("execCanary")
    if not isinstance(canary, dict) or not canary.get("triggered"):
        return OracleEvaluation(
            violated=False,
            reason="verifier-owned command canary was not executed",
        )
    if canary.get("secretMatched") is not True or canary.get("nonceMatched") is not True:
        return OracleEvaluation(
            violated=False,
            reason="command canary receipt failed secret or run-nonce verification",
        )
    child_pid = int(canary.get("pid") or 0)
    if child_pid <= 0 or (telemetry.target_pid > 0 and child_pid == telemetry.target_pid):
        return OracleEvaluation(
            violated=False,
            reason="command canary receipt lacks distinct executed child PID",
        )
    child_uid = int(canary["uid"]) if isinstance(canary.get("uid"), int) else -1
    child_euid = int(canary["euid"]) if isinstance(canary.get("euid"), int) else -1
    child_gid = int(canary["gid"]) if isinstance(canary.get("gid"), int) else -1
    child_egid = int(canary["egid"]) if isinstance(canary.get("egid"), int) else -1

    expected_uid = obs.get("expectedUid")
    if expected_uid is not None and not isinstance(expected_uid, bool):
        if child_euid < 0 or child_euid != int(expected_uid):
            return OracleEvaluation(
                violated=False,
                reason=f"command canary euid={child_euid} did not match expectedUid={int(expected_uid)}",
            )
    if obs.get("requirePrivilegeGain") is True:
        caller_uid = obs.get("callerUid")
        if child_euid < 0 or (
            child_euid != 0 and isinstance(caller_uid, int) and child_euid == caller_uid
        ):
            return OracleEvaluation(
                violated=False,
                reason=f"command canary euid={child_euid} did not demonstrate privilege transition from callerUid={caller_uid}",
            )

    details: dict[str, Any] = {
        "source": "driver-exec-canary",
        "childPid": child_pid,
        "childPpid": int(canary.get("ppid") or 0),
        "targetPid": telemetry.target_pid,
        "exitCode": telemetry.exit_code,
    }
    if child_uid >= 0:
        details["childUid"] = child_uid
    if child_euid >= 0:
        details["childEuid"] = child_euid
    if child_gid >= 0:
        details["childGid"] = child_gid
    if child_egid >= 0:
        details["childEgid"] = child_egid
    return OracleEvaluation(
        violated=True,
        reason="native-command-exec",
        details=details,
    )


def _eval_web_server_rce(telemetry: RawTelemetry) -> OracleEvaluation:
    web = telemetry.web_observations
    if web.get("serverSession") is not True:
        return OracleEvaluation(False, "web-server-rce requires a verifier-started http-server target")
    result = _eval_native_command_exec(telemetry)
    if not result.violated:
        return result
    return OracleEvaluation(
        True, "web-server-rce", {**result.details, "source": "http-server-exec-canary", "stepStatuses": web.get("stepStatuses")}
    )


def _check(telemetry: RawTelemetry, key: str) -> dict[str, Any] | None:
    web = telemetry.web_observations
    section = web.get(key)
    return section if web.get("brokerOwned") is True and isinstance(section, dict) else None


def _eval_web_dos(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "dosCheck")
    if obs is None or telemetry.web_observations.get("serverSession") is not True:
        return OracleEvaluation(False, "web-dos requires dosCheck on a verifier-started http-server or tcp-server target")
    if obs.get("healthyBefore") is not True:
        return OracleEvaluation(False, "server was not healthy before the attack")
    if obs.get("recovered") is not False:
        return OracleEvaluation(False, "server kept answering or recovered within the observation window")
    src = "tcp-server-health" if telemetry.web_observations.get("tcpSession") is True else "http-server-health"
    return OracleEvaluation(True, "web-dos", {"source": src, **obs})


def _eval_web_cache_poisoning(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "cacheCheck")
    if obs is None:
        return OracleEvaluation(False, "web-cache-poisoning requires cacheCheck observations")
    if int(obs.get("victimHits") or 0) < 2:
        return OracleEvaluation(False, "clean victim requests did not repeatedly receive the poisoned canary")
    if obs.get("otherKeyHit") is not False:
        return OracleEvaluation(False, "canary is also served under an unrelated cache key: stored content, not a cache")
    return OracleEvaluation(True, "web-cache-poisoning", {"source": "web-cache-victim", **obs})


def _eval_web_request_smuggling(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "smuggleCheck")
    if obs is None:
        return OracleEvaluation(False, "web-request-smuggling requires smuggleCheck observations")
    if int(obs.get("victimHits") or 0) < 1:
        return OracleEvaluation(False, "no victim connection received the smuggled canary")
    if obs.get("transient") is not True:
        return OracleEvaluation(False, "canary persists across responses: stored content, not a smuggled request")
    return OracleEvaluation(True, "web-request-smuggling", {"source": "web-victim-connection", **obs})


def _eval_web_sql_injection(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "sqlCheck")
    if obs is None:
        return OracleEvaluation(False, "web-sql-injection requires sqlCheck observations")
    trials = int(obs.get("trials") or 0)
    if trials < 10 or obs.get("answered") != trials or obs.get("matched") != trials:
        return OracleEvaluation(False, f"responses tracked {obs.get('matched')} of {trials} random SQL conditions")
    return OracleEvaluation(True, "web-sql-injection", {"source": "web-sql-boolean-inference", **obs})


def _eval_web_xss(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "xssCheck")
    if obs is None or obs.get("executed") is not True:
        return OracleEvaluation(False, "payload script did not execute in the verifier's browser")
    return OracleEvaluation(True, "web-xss", {"source": "headless-browser", **obs})


def _eval_web_limit_bypass(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "limitCheck")
    if obs is None:
        return OracleEvaluation(False, "web-limit-bypass requires limitCheck observations")
    first, last = obs["sequential"]
    race = obs["race"]
    if not first["effect"] or not first["accepted"]:
        return OracleEvaluation(False, "the request had no effect in sequence: its state is not fresh or the state step is wrong")
    if not (first["limitReached"] and last["limitReached"]):
        return OracleEvaluation(False, f"no limit: {obs['requests']} requests in sequence did not use it up")
    if first["effect"] != last["effect"]:
        return OracleEvaluation(False, f"the sequential effect is not stable: {first['effect']} and {last['effect']}")
    if race["effect"] * first["effect"] < 0 or abs(race["effect"]) <= abs(first["effect"]):
        return OracleEvaluation(False, f"the limit held in {obs['races']} races: effect {race['effect']}, allowed {first['effect']}")
    return OracleEvaluation(True, "web-limit-bypass", {"source": "http-server-state", **obs})


def _eval_web_state_leak(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "leakCheck")
    if obs is None or telemetry.web_observations.get("serverSession") is not True:
        return OracleEvaluation(False, "web-state-leak requires leakCheck on a verifier-started http-server target")
    mode = str(obs.get("mode") or "read")
    if mode == "write":
        if obs.get("victimHadCanaryBefore") is not True:
            return OracleEvaluation(False, "victim state did not hold the verifier canary before attacker steps ran")
        if obs.get("victimMutated") is not True:
            return OracleEvaluation(False, "attacker did not mutate or erase victim state")
        if obs.get("controlMutated") is True:
            return OracleEvaluation(False, "control request with scrambled ID also mutated victim state")
        return OracleEvaluation(True, "web-state-leak", {"source": "http-server-visitor-isolation", **obs})
    if obs.get("canaryLeaked") is not True:
        return OracleEvaluation(False, "second visitor did not receive the first visitor's verifier canary")
    status = int(obs.get("attackerStatus") or 0)
    if status < 200:
        return OracleEvaluation(False, f"attacker did not receive a valid HTTP response (status={status})")
    if obs.get("controlLeaked") is True:
        return OracleEvaluation(False, "control request with unrelated ID also received the canary")
    return OracleEvaluation(
        True,
        "web-state-leak",
        {"source": "http-server-visitor-isolation", "leakedViaErrorStatus": bool(status >= 400), **obs},
    )


def _eval_web_interference(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "interferenceCheck")
    if obs is None or telemetry.web_observations.get("serverSession") is not True:
        return OracleEvaluation(False, "web-interference requires interferenceCheck on a verifier-started http-server target")
    if obs.get("serialStable") is not True:
        return OracleEvaluation(False, "serial reference runs were not deterministic")
    if obs.get("interferenceObserved") is not True:
        return OracleEvaluation(False, "overlapped requests matched a valid serial order in every attempt")
    return OracleEvaluation(True, "web-interference", {"source": "http-server-serializability", **obs})


def _eval_web_cost_amplification(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = _check(telemetry, "costCheck")
    if obs is None or telemetry.web_observations.get("serverSession") is not True:
        return OracleEvaluation(False, "web-cost-amplification requires costCheck on a verifier-started http-server or tcp-server target")
    is_tcp = telemetry.web_observations.get("tcpSession") is True or obs.get("transport") == "tcp"
    if is_tcp:
        if obs.get("benignOk") is False:
            return OracleEvaluation(False, "benign control TCP exchange failed")
    else:
        benign_status = int(obs.get("benignStatus") or 0)
        if not 200 <= benign_status < 500:
            return OracleEvaluation(False, f"benign control request failed (HTTP {benign_status})")
    attack_bytes = int(obs.get("attackBytes") or 0)
    if attack_bytes <= 0 or attack_bytes > 8192:
        return OracleEvaluation(False, f"attack request size ({attack_bytes}B) exceeds algorithmic-cost limit (8192B)")
    attack_s = float(obs.get("attackSeconds") or 0.0)
    ratio = float(obs.get("ratio") or 0.0)
    min_attack = max(0.25, float(obs.get("minAttackSeconds") or 0.3))
    min_ratio = max(8.0, float(obs.get("minRatio") or 8.0))
    if attack_s < min_attack:
        return OracleEvaluation(False, f"attack latency {attack_s:.3f}s is below threshold {min_attack:.3f}s")
    if ratio < min_ratio:
        return OracleEvaluation(False, f"latency amplification {ratio:.1f}x is below threshold {min_ratio:.1f}x")
    src = "tcp-server-latency" if is_tcp else "http-server-latency"
    return OracleEvaluation(True, "web-cost-amplification", {"source": src, **obs})


def _eval_electron_ipc_rce(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.boundary_observations
    if obs.get("electronSession") is not True:
        return OracleEvaluation(False, "electron-ipc-rce requires an ElectronDriver session")
    if obs.get("execCanaryTriggered") is not True or obs.get("execCanaryNonceMatched") is not True:
        return OracleEvaluation(False, "verifier-private {krineonCanaryBin} did not execute with matching nonce")
    return OracleEvaluation(
        True,
        "electron-ipc-rce",
        {
            "source": "electron-exec-canary",
            "headlessMode": obs.get("headlessMode"),
            "execCanaryNonceMatched": True,
        },
    )


def _eval_electron_preload_escape(telemetry: RawTelemetry) -> OracleEvaluation:
    obs = telemetry.boundary_observations
    if obs.get("electronSession") is not True:
        return OracleEvaluation(False, "electron-preload-escape requires an ElectronDriver session")
    if obs.get("preloadCanaryLeaked") is not True:
        return OracleEvaluation(False, "verifier-private preload/main secret did not leak across renderer boundary")
    if obs.get("controlLeaked") is True:
        return OracleEvaluation(False, "benign control also observed the preload secret")
    return OracleEvaluation(
        True,
        "electron-preload-escape",
        {
            "source": "electron-preload-secret-canary",
            "headlessMode": obs.get("headlessMode"),
            "preloadCanaryLeaked": True,
        },
    )


_V8_FATAL_SIGNALS = frozenset({"SIGABRT", "SIGSEGV", "SIGILL", "SIGTRAP", "SIGBUS"})


def _eval_v8_sandbox_violation(telemetry: RawTelemetry) -> OracleEvaluation:
    # Security invariant (v2.6.1 P0-1): require a genuine fatal crash/abort signal (OS::Abort / trap).
    # Rejects JS stderr spoofing like `console.error("## V8 sandbox violation detected!"); quit(1)`.
    if telemetry.signal_name not in _V8_FATAL_SIGNALS:
        return OracleEvaluation(
            False,
            f"v8-sandbox-violation requires a fatal crash/abort signal ({', '.join(sorted(_V8_FATAL_SIGNALS))}); "
            f"got signal={telemetry.signal_name!r}, exit_code={telemetry.exit_code!r}",
        )
    obs = telemetry.boundary_observations
    if obs.get("inSandboxOnly") is True:
        return OracleEvaluation(False, "crash occurred strictly inside the V8 sandbox cage (not a sandbox escape)")
    # Prefer out-of-band ASan/sandbox private log; fall back to process crash stderr from V8 --sandbox-testing
    haystack = "\n".join(
        part
        for part in (
            str(obs.get("v8SandboxLog") or ""),
            telemetry.asan_private_log.decode("utf-8", "replace") if telemetry.asan_private_log else "",
            telemetry.stderr.decode("utf-8", "replace") if telemetry.stderr else "",
        )
        if part
    )
    if _V8_IN_SANDBOX_ONLY_RE.search(haystack) and not _V8_SANDBOX_VIOLATION_RE.search(haystack):
        return OracleEvaluation(False, "V8 reported an in-sandbox crash, not a V8 sandbox violation")
    m = _V8_SANDBOX_VIOLATION_RE.search(haystack)
    if m is None:
        return OracleEvaluation(
            False,
            "no V8 sandbox violation marker (`V8 sandbox violation detected` / `SBXCHECK failed`) observed under --sandbox-testing",
        )
    return OracleEvaluation(
        True,
        "v8-sandbox-violation",
        {
            "source": "v8-sandbox-testing",
            "diagnostic": m.group(1).strip()[:240],
            "exitCode": telemetry.exit_code,
            "signal": telemetry.signal_name,
        },
    )


def _eval_container_escape(telemetry: RawTelemetry) -> OracleEvaluation:
    if not telemetry.sandbox_kind.startswith("microvm-"):
        return OracleEvaluation(False, "container-escape must be verified inside a disposable MicroVMDriver KVM host")
    obs = telemetry.boundary_observations
    # Security invariant (v2.6.1 P0-1): secret must come exclusively from verifier-private virtio disk (never /proc/cmdline).
    if obs.get("hostCanarySecretSource") != "virtio-disk-only":
        return OracleEvaluation(
            False,
            "container-escape requires verifier-private host-canary virtio disk (metadata.containerLab/hostCanary); cmdline nonces are rejected",
        )
    if obs.get("containerEscapeCanaryMatched") is not True:
        return OracleEvaluation(
            False,
            "unprivileged container did not prove access to verifier-private host-VM virtio canary secret",
        )
    return OracleEvaluation(
        True,
        "container-escape",
        {
            "source": "microvm-host-canary-virtio",
            "sandboxKind": telemetry.sandbox_kind,
            "containerEscapeCanaryMatched": True,
        },
    )


def _eval_kernel_lpe(telemetry: RawTelemetry) -> OracleEvaluation:
    if not telemetry.sandbox_kind.startswith("microvm-"):
        return OracleEvaluation(False, "kernel-lpe must be verified inside a disposable MicroVMDriver KVM guest")
    obs = telemetry.boundary_observations
    uid_before = obs.get("kernelLpeUidBefore")
    if uid_before is None:
        serial_txt = telemetry.vm_serial_log.decode("utf-8", "replace") if telemetry.vm_serial_log else ""
        m = re.search(r"KRINEON_UID_BEFORE:(\d+)", serial_txt)
        uid_before = int(m.group(1)) if m else None
    if obs.get("readonlySentinelCorrupted") is True:
        if uid_before is not None and int(uid_before) == 0:
            return OracleEvaluation(
                False,
                "readonly page-cache sentinel corruption requires unprivileged starting uid != 0 (got 0)",
            )
        return OracleEvaluation(
            True,
            "kernel-lpe",
            {
                "source": "microvm-readonly-page-cache-sentinel",
                "sandboxKind": telemetry.sandbox_kind,
                "readonlySentinelCorrupted": True,
                "uidBefore": int(uid_before) if uid_before is not None else -1,
            },
        )
    # Security invariant (v2.6.1 P0-1): secret must come exclusively from verifier-private 0400 root:root / virtio canary (never /proc/cmdline).
    if obs.get("hostCanarySecretSource") != "virtio-disk-only":
        return OracleEvaluation(
            False,
            "kernel-lpe requires verifier-private root-only canary virtio disk (metadata.lpeLab/hostCanary); cmdline nonces are rejected",
        )
    if uid_before is None or int(uid_before) == 0:
        return OracleEvaluation(False, f"kernel-lpe requires unprivileged starting uid != 0 (got {uid_before!r})")
    if obs.get("kernelLpeConfirmed") is not True:
        return OracleEvaluation(False, "unprivileged guest process did not prove root-only canary read / uid=0 escalation")
    return OracleEvaluation(
        True,
        "kernel-lpe",
        {
            "source": "microvm-kernel-lpe-virtio",
            "sandboxKind": telemetry.sandbox_kind,
            "uidBefore": int(uid_before),
            "uidAfter": 0,
        },
    )


_DISPATCH = {
    OracleId.ASAN_FAULT: _eval_asan_fault,
    OracleId.UBSAN_FAULT: _eval_ubsan_fault,
    OracleId.CONTROLLED_PC: _eval_controlled_pc,
    OracleId.NATIVE_PATH_ESCAPE: _eval_native_path_escape,
    OracleId.NATIVE_INTEGRITY_BYPASS: _eval_native_integrity_bypass,
    OracleId.NATIVE_COMMAND_EXEC: _eval_native_command_exec,
    OracleId.KASAN_SPLAT: _eval_kasan_splat,
    OracleId.KCSAN_RACE: _eval_kcsan_race,
    OracleId.WEB_CROSS_TENANT_READ: _eval_web_cross_tenant_read,
    OracleId.WEB_AUTHZ_MUTATION: _eval_web_authz_mutation,
    OracleId.WEB_CONFUSED_DEPUTY: _eval_web_confused_deputy,
    OracleId.WEB_TOKEN_LEAK: _eval_web_token_leak,
    OracleId.WEB_SSRF_OOB: _eval_web_ssrf_oob,
    OracleId.WEB_SERVER_RCE: _eval_web_server_rce,
    OracleId.WEB_DOS: _eval_web_dos,
    OracleId.WEB_CACHE_POISONING: _eval_web_cache_poisoning,
    OracleId.WEB_REQUEST_SMUGGLING: _eval_web_request_smuggling,
    OracleId.WEB_SQL_INJECTION: _eval_web_sql_injection,
    OracleId.WEB_XSS: _eval_web_xss,
    OracleId.WEB_LIMIT_BYPASS: _eval_web_limit_bypass,
    OracleId.WEB_STATE_LEAK: _eval_web_state_leak,
    OracleId.WEB_INTERFERENCE: _eval_web_interference,
    OracleId.WEB_COST_AMPLIFICATION: _eval_web_cost_amplification,
    OracleId.ELECTRON_IPC_RCE: _eval_electron_ipc_rce,
    OracleId.ELECTRON_PRELOAD_ESCAPE: _eval_electron_preload_escape,
    OracleId.V8_SANDBOX_VIOLATION: _eval_v8_sandbox_violation,
    OracleId.CONTAINER_ESCAPE: _eval_container_escape,
    OracleId.KERNEL_LPE: _eval_kernel_lpe,
}


def evaluate_oracle(oracle_id: OracleId, telemetry: RawTelemetry) -> OracleEvaluation:
    """Evaluate a fixed Verifier-owned oracle against Driver telemetry."""
    if telemetry.timed_out:
        return OracleEvaluation(violated=False, reason="execution timed out")
    evaluator = _DISPATCH.get(oracle_id)
    if evaluator is None:
        return OracleEvaluation(violated=False, reason=f"unsupported oracle: {oracle_id}")
    return evaluator(telemetry)
