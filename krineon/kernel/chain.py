"""Verify an ordered bug chain by removing one link at a time (Proof Kernel).

``Check(ChainDerivation)`` confirms a chain only when all of this holds:

1. every link neutralized: the terminal oracle stays safe;
2. for each link, only that link neutralized: the terminal oracle stays safe. A step whose control
   was supplied with the chain is also left out once, because such a control could sabotage the rest;
3. every link active, with fresh nonces and fresh state: the terminal oracle is violated every time;
4. for each supplied patch, only that link fixed and its pinned tests passing: safe again.

This proves that each link is *necessary*. It does not prove that each link is a separate
*vulnerability*: a normal login is necessary too. The receipt therefore says per link what was
shown (``patch``, ``oracle``, ``capability`` or ``necessary-only``).

With ``minViolations=N`` the whole chain (3) runs first and has to work in N of its runs. Its trigger rate
then decides how many clean runs each removal and each patch needs before it counts.

When a neutralized link yields no value for a later step, that step runs with a random decoy.
Skipping it would make every link with a capture look necessary.
Zero imports from legacy ``scripts/``.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import tempfile
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from krineon.kernel.captures import capture_value, chain_references, expand_bytes, resolve_tokens
from krineon.kernel.drivers import ExecutionRequest, LocalNativeDriver, SandboxUnavailableError
from krineon.kernel.drivers.container import ContainerDriver
from krineon.kernel.drivers.server import private_network, reachable_server
from krineon.kernel.drivers.session import SharedSession
from krineon.kernel.exclusions import check_finding_exclusions, format_rejection_summary
from krineon.kernel.oracles import OracleEvaluation, RawTelemetry, evaluate_oracle
from krineon.kernel.patch import PatchError, apply_confined_diff
from krineon.kernel.spec import (
    CapabilityId,
    ChainDerivation,
    ChainStep,
    MAX_INTERMITTENT_RUNS,
    KernelError,
    OracleId,
    TargetKind,
    TargetSpec,
    sha256_bytes,
)

if TYPE_CHECKING:
    from krineon.kernel.verifier import ProofKernel, TrustBoundary, VerdictReceipt

_EXEC_ORACLES = frozenset({OracleId.NATIVE_COMMAND_EXEC, OracleId.WEB_SERVER_RCE})
_BOUNDARY_ORACLES = _EXEC_ORACLES | {OracleId.NATIVE_PATH_ESCAPE, OracleId.NATIVE_INTEGRITY_BYPASS}
_HTTP_INGRESS = frozenset({"http-server", "http-steps"})
_NONCE_TOKENS = (b"{nonce}", b"{verifierCanary}", b"{krineonNonce}")
Built = dict[str, tuple[Path, Path | None]]  # spec id -> (source, binary)


class _Inconclusive(KernelError):
    """The run cannot support a conclusion in either direction."""


@dataclass
class _StepRun:
    telemetry: RawTelemetry
    shown: bool = False  # the declared postcondition held
    values: dict[str, bytes] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)


@dataclass
class _Run:
    steps: dict[str, _StepRun]
    terminal: OracleEvaluation  # last step, over the whole run
    anywhere: OracleEvaluation  # any step


def _last_status(telemetry: RawTelemetry) -> int:
    web = telemetry.web_observations
    statuses = web.get("stepStatuses")
    return int((statuses[-1] if statuses else web.get("actorHttpStatus")) or 0)


def _last_request(raw: bytes) -> Any:
    plan = json.loads(raw.decode("utf-8"))
    steps = plan.get("steps") or plan.get("actorSteps") or [None]
    return steps[-1]


class ChainVerifier:
    def __init__(self, kernel: ProofKernel, chain: ChainDerivation, sandbox_required: bool) -> None:
        self.kernel = kernel
        self.chain = chain
        self.drivers = {
            spec_id: kernel._select_driver(spec, sandbox_required=sandbox_required) for spec_id, spec in chain.specs().items()
        }
        wanted = {chain.oracle_id} | {s.postcondition for s in chain.steps}
        self.observe_exec = bool(wanted & _EXEC_ORACLES)
        self.observe_boundary = bool(wanted & (_BOUNDARY_ORACLES | {CapabilityId.SECRET_DISCLOSURE}))
        inputs = [data for s in chain.steps for data in (s.witness_bytes, s.control_bytes)]
        references = [reference for data in inputs for reference in chain_references(data)]
        named = {ref for ref, name, _ in references if name == "baseUrl"}
        self.narrow = {(ref, name) for ref, name, fmt in references if fmt.startswith("p32")}
        self.service_ids = {s.service_id for s in chain.services}
        self.named_servers = [(s.service_id, s.target_spec) for s in chain.services]
        self.named_servers += [(s.step_id, s.target_spec) for s in chain.steps if s.step_id in named]
        self.network = ""

    def refusal(self, sandbox_required: bool) -> str:
        """Why this chain cannot be verified here, or an empty string."""
        for spec_id, driver in self.drivers.items():
            if driver is None:
                return f"sandbox-unavailable: no driver registered for {spec_id}"
            if sandbox_required and not driver.is_isolated:
                return f"sandbox-unavailable: driver {driver.sandbox_kind!r} is not sandbox-isolated"
        # Local processes share a loopback, containers of one chain share a network, and neither reaches the other.
        kinds = {isinstance(self.drivers[spec.spec_id], ContainerDriver) for _, spec in self.named_servers}
        everyone = {isinstance(driver, ContainerDriver) for driver in self.drivers.values()}
        local = all(isinstance(self.drivers[spec.spec_id], LocalNativeDriver) for _, spec in self.named_servers)
        if not local and (kinds != {True} or everyone != {True}):
            link_id = self.named_servers[0][0]
            return f"sandbox-unavailable: {link_id} must be reachable from another target, so all targets must run in containers"
        return ""

    @contextlib.contextmanager
    def shared_network(self) -> Iterator[None]:
        """Connect the containers of this chain while it is verified, if one of them has to reach another."""
        driver = next((self.drivers[spec.spec_id] for _, spec in self.named_servers), None)
        if not isinstance(driver, ContainerDriver):
            yield
            return
        with private_network(driver.docker_limits().docker_bin) as self.network:
            yield

    def build(self, root: Path, patched: tuple[str, bytes] | None = None) -> tuple[Built, dict[str, Any]]:
        """Build every target, with one of them patched if asked. Its pinned tests must then pass."""
        built: Built = {}
        info: dict[str, Any] = {}
        for index, (spec_id, spec) in enumerate(self.chain.specs().items()):
            src, out = root / f"src{index}", root / f"out{index}"
            if spec.kind != TargetKind.GIT_BUILD:
                src.mkdir(parents=True)
                built[spec_id] = (src, None)
                continue
            self.kernel._materialize_source(spec, src)
            if patched and patched[0] == spec_id:
                info["touchedFiles"] = apply_confined_diff(src, patched[1], pinned_test_paths=spec.pinned_test_paths)
            built[spec_id] = (src, self.kernel._run_build(spec, src, out))
            if patched and patched[0] == spec_id:
                info["pinnedTestsPassed"], info["pinnedTestsReason"] = self.kernel._run_pinned_tests(spec, src, out)
        return built, info

    def play(self, built: Built, neutral: frozenset[str] = frozenset(), omit: str = "") -> _Run:
        """Run the chain once with fresh state: ``neutral`` steps use their control, ``omit`` does not run."""
        chain = self.chain
        pc = OracleId.CONTROLLED_PC in {chain.oracle_id, *(s.postcondition for s in chain.steps)}
        nonce = self.kernel._generate_nonce(OracleId.CONTROLLED_PC if pc else chain.oracle_id)
        done: dict[str, _StepRun] = {}
        with tempfile.TemporaryDirectory(prefix="krineon-chain-", ignore_cleanup_errors=True) as tmp:
            session = None
            if chain.topology == "workspace":
                cfg = dict(chain.target_spec.metadata.get("boundary") or {})
                session = SharedSession(Path(tmp), nonce_hex=nonce, boundary_cfg=cfg, network=self.network)
            try:
                bindings: dict[tuple[str, str], bytes] = {}
                for link_id, spec in self.named_servers:
                    driver = self.drivers[spec.spec_id]
                    limits = driver.docker_limits() if isinstance(driver, ContainerDriver) else None
                    server = reachable_server(self._request(spec, built, b"", nonce, session), limits)
                    bindings[link_id, "baseUrl"] = server.base_url.encode("ascii")
                    if session is not None and server.base_url:
                        session.service_connectors[server.base_url] = server.connect
                        if link_id in self.service_ids:
                            env_key = f"SERVICE_{link_id.upper().replace('-', '_')}_URL"
                            session.service_env[env_key] = server.base_url
                            session.service_env["UPSTREAM_URL"] = server.base_url
                reached: list[OracleEvaluation] = []
                last_run: _StepRun | None = None
                batches: list[list[ChainStep]] = []
                for step in chain.steps:
                    if step.parallel_group and batches and batches[-1][0].parallel_group == step.parallel_group:
                        batches[-1].append(step)
                    else:
                        batches.append([step])
                for batch in batches:
                    active_batch: list[ChainStep] = []
                    for step in batch:
                        if step.step_id == omit:
                            for rule in step.captures:
                                bindings[step.step_id, rule.name] = self._decoy(step, rule.name)
                        else:
                            active_batch.append(step)
                    if not active_batch:
                        continue
                    if len(active_batch) == 1:
                        step = active_batch[0]
                        run = self._step(step, built, nonce, session, bindings, active=step.step_id not in neutral)
                        done[step.step_id] = run
                        reached.append(evaluate_oracle(chain.oracle_id, run.telemetry))
                        last_run = run
                    else:
                        if session is not None:
                            for s in active_batch:
                                if s.target_spec.ingress.kind in {"http-server", "tcp-server"}:
                                    driver = self.drivers[s.target_spec.spec_id]
                                    limits = driver.docker_limits() if isinstance(driver, ContainerDriver) else None
                                    reachable_server(self._request(s.target_spec, built, b"", nonce, session), limits)
                        base_bindings = dict(bindings)
                        barrier = threading.Barrier(len(active_batch))

                        def _run_parallel(s: ChainStep) -> tuple[ChainStep, _StepRun, dict[tuple[str, str], bytes]]:
                            local_bindings = dict(base_bindings)
                            barrier.wait(timeout=10)
                            r = self._step(s, built, nonce, session, local_bindings, active=s.step_id not in neutral)
                            added = {k: v for k, v in local_bindings.items() if k[0] == s.step_id}
                            return s, r, added

                        with ThreadPoolExecutor(max_workers=len(active_batch)) as pool:
                            results = list(pool.map(_run_parallel, active_batch))
                        for s, r, added in results:
                            done[s.step_id] = r
                            bindings.update(added)
                            reached.append(evaluate_oracle(chain.oracle_id, r.telemetry))
                            last_run = r
                assert last_run is not None
                last = session.whole_run(last_run.telemetry) if session else last_run.telemetry
                terminal = evaluate_oracle(chain.oracle_id, last)
            finally:
                if session:
                    session.close()
        anywhere = next((e for e in [*reached, terminal] if e.violated), terminal)
        return _Run(done, terminal, anywhere)

    def _request(
        self, spec: TargetSpec, built: Built, witness: bytes, nonce: str, session: SharedSession | None, **extra: Any
    ) -> ExecutionRequest:
        src, binary = built[spec.spec_id]
        return ExecutionRequest(
            target_spec=spec,
            work_dir=src,
            binary_path=binary,
            witness_bytes=witness,
            nonce_hex=nonce,
            timeout_seconds=self.kernel.timeout_seconds,
            observe_boundary=self.observe_boundary,
            observe_command_exec=self.observe_exec,
            session=session,
            **extra,
        )

    def _step(
        self,
        step: ChainStep,
        built: Built,
        nonce: str,
        session: SharedSession | None,
        bindings: dict[tuple[str, str], bytes],
        *,
        active: bool,
    ) -> _StepRun:
        spec = step.target_spec
        raw = step.witness_bytes if active else step.control_bytes
        tokens = resolve_tokens(raw, bindings)
        http = spec.ingress.kind in _HTTP_INGRESS
        structured = http or spec.ingress.kind in {"tcp-server", "interactive"}
        relevant = {step.postcondition, self.chain.oracle_id if step is self.chain.steps[-1] else None}
        staged = session.staged_files() if session else {}
        if session:
            session.step_waits_for_canary = step.postcondition in _EXEC_ORACLES
        telemetry = self.drivers[spec.spec_id].execute(
            self._request(
                spec,
                built,
                raw if structured else expand_bytes(raw, tokens, in_json=spec.ingress.kind == "protocol"),
                nonce,
                session,
                observe_pc=OracleId.CONTROLLED_PC in relevant,
                captures=step.captures if http else (),
                bindings=tokens if structured else {},
            )
        )
        if telemetry.timed_out:
            raise _Inconclusive(f"step {step.step_id!r} timed out")
        run = _StepRun(telemetry)
        for rule in step.captures:
            value = (
                telemetry.captured.get(rule.name)
                if http
                else capture_value(
                    rule, body=telemetry.stdout, stderr=telemetry.stderr, workspace=session.allowed if session else None
                )
            )
            if value is None:
                run.missing.append(rule.name)
            else:
                run.values[rule.name] = value
            bindings[step.step_id, rule.name] = value or self._decoy(step, rule.name)
        if isinstance(step.postcondition, OracleId):
            run.shown = evaluate_oracle(step.postcondition, telemetry).violated
        elif step.postcondition is CapabilityId.SECRET_DISCLOSURE:
            carried = (
                telemetry.web_observations.get("actorSentCanary") is True
                if spec.kind == TargetKind.WEB_CONTRACT
                else any(t in raw for t in _NONCE_TOKENS)
            )
            carried = carried or any(nonce.encode() in value for value in tokens.values())
            run.shown = not carried and any(nonce.encode() in value for value in run.values.values())
        elif step.postcondition is CapabilityId.STAGED_WRITE and session:
            run.shown = any(staged.get(rel) != digest for rel, digest in session.staged_files().items())
        elif step.postcondition is CapabilityId.GUARD_BYPASS:
            run.shown = 200 <= _last_status(telemetry) < 300
        elif step.postcondition is CapabilityId.ACQUIRED_VALUE:
            run.shown = not run.missing
        return run

    def _decoy(self, step: ChainStep, name: str) -> bytes:
        """A value that works as an address and as a random token. Later steps really use it."""
        return f"0x{secrets.token_hex(3 if (step.step_id, name) in self.narrow else 7)}".encode("ascii")

    def broken_control(self, step: ChainStep, run: _StepRun) -> str:
        """A control that harms the target would make the link look necessary."""
        telemetry, web = run.telemetry, run.telemetry.web_observations
        code = telemetry.exit_code or 0
        if telemetry.signal_name or (telemetry.sandbox_kind.startswith("container") and 128 < code < 160):
            return f"the control of step {step.step_id!r} crashed the target ({telemetry.signal_name or f'exit {code}'})"
        if web.get("serverSession") and (not web.get("serverAlive") or web.get("stepErrors")):
            return f"the control of step {step.step_id!r} got no answer from the server"
        if step.postcondition is CapabilityId.GUARD_BYPASS and not 400 <= _last_status(telemetry) < 500:
            return f"step {step.step_id!r}: the control was not denied (HTTP {_last_status(telemetry)})"
        return ""


def verify_chain(
    kernel: ProofKernel,
    document: dict[str, Any],
    *,
    require_sandbox: bool | None = None,
    trust_boundary_override: TrustBoundary | None = None,
    notes: str = "",
) -> VerdictReceipt:
    """Verify a chain document (see ``references/chains.md``) and return an ordinary receipt."""
    from krineon.kernel.verifier import VerdictStatus, runs_to_exclude

    chain = ChainDerivation.from_dict(document, kernel.registry)
    for step in chain.steps:
        if step.postcondition is CapabilityId.GUARD_BYPASS:
            http = step.target_spec.ingress.kind in _HTTP_INGRESS
            if not http or _last_request(step.witness_bytes) != _last_request(step.control_bytes):
                raise KernelError(f"step {step.step_id!r}: guard-bypass needs the same final request in witness and control")
    runs, required = chain.repetitions, chain.min_violations
    links: dict[str, dict[str, Any]] = {}
    for index, step in enumerate(chain.steps):
        links[step.step_id] = {
            "stepId": step.step_id,
            "index": index,
            "targetSpecId": step.target_spec.spec_id,
            "targetSpecSha256": step.target_spec.canonical_sha256(),
            "proofTier": step.target_spec.compute_proof_tier().value,
            "witnessSha256": kernel.blobs.put(step.witness_bytes),
            "controlSha256": kernel.blobs.put(step.control_bytes),
            "controlSource": step.control_source,
            "captures": {rule.name: rule.to_dict() for rule in step.captures},
            "postcondition": step.postcondition.value if step.postcondition else None,
            "ablation": None,
            "patch": None,
            "evidence": None,
        }
    for service in chain.services:
        links[service.service_id] = {
            "stepId": service.service_id,
            "index": len(links),
            "service": True,
            "targetSpecId": service.target_spec.spec_id,
            "targetSpecSha256": service.target_spec.canonical_sha256(),
            "proofTier": service.target_spec.compute_proof_tier().value,
            "ablation": None,
            "patch": None,
            "evidence": None,
        }
    summary: dict[str, Any] = {
        "sharedTopology": chain.topology,
        "steps": list(links.values()),
        "necessaryLinks": 0,
        "defectLinks": 0,
        "warnings": [],
    }
    matrix: dict[str, Any] = {"baseline": None, "witnessRuns": [], "patch": None, "chain": summary}
    blobs: dict[str, Any] = {"chainSha256": chain.derivation_sha256(), "baseline": None, "witnessRuns": [], "ablations": []}

    def _emit(status: VerdictStatus, reason: str) -> VerdictReceipt:
        return kernel._emit_receipt(
            derivation=chain,
            status=status,
            reason=reason,
            differential_matrix=matrix,
            telemetry_blobs=blobs,
            trust_boundary_override=trust_boundary_override,
        )

    def _retain(run: _Run, **label: Any) -> list[dict[str, Any]]:
        return [{**kernel._retain_telemetry(s.telemetry), "stepId": i, **label} for i, s in run.steps.items()]

    exclusions = [
        hit
        for spec, witness in [(s.target_spec, s.witness_bytes) for s in chain.steps] + [(s.target_spec, None) for s in chain.services]
        for hit in check_finding_exclusions(target_spec=spec, witness_bytes=witness, notes=notes)
    ]
    if exclusions:
        matrix.update(rejected=True, rejectionReasons=exclusions)
        return _emit(VerdictStatus.REFUTED, format_rejection_summary(exclusions))
    sandbox = os.environ.get("KRINEON_SANDBOX", "").strip().lower() == "require" if require_sandbox is None else require_sandbox
    engine = ChainVerifier(kernel, chain, sandbox)
    refusal = engine.refusal(sandbox)
    if refusal:
        return _emit(VerdictStatus.NOT_VERIFIED, refusal)

    everyone = frozenset(s.step_id for s in chain.steps)

    def _necessary(count: int) -> VerdictReceipt | None:
        """2. One link neutralized, all others active."""
        for step in chain.steps:
            link = links[step.step_id]
            for index in range(count):
                run = engine.play(built, frozenset({step.step_id}))
                own = run.steps[step.step_id]
                link["ablation"] = {
                    "terminalViolated": run.anywhere.violated,
                    "reason": run.anywhere.reason,
                    "runs": index + 1,
                    "missingCaptures": own.missing,
                }
                if index == 0 or run.anywhere.violated:
                    blobs["ablations"] += _retain(run, neutralized=step.step_id)
                if run.anywhere.violated:
                    return _emit(
                        VerdictStatus.REFUTED,
                        f"step {step.step_id!r} is not necessary: the oracle is violated without it ({run.anywhere.reason})",
                    )
                broken = engine.broken_control(step, own)
                if broken:
                    return _emit(VerdictStatus.REFUTED, f"{broken}, so removing it proves nothing")
                if step.postcondition and step.postcondition is not CapabilityId.GUARD_BYPASS and own.shown:
                    return _emit(VerdictStatus.REFUTED, f"step {step.step_id!r}: the control already shows {step.postcondition.value}")

            if step.control_source != "supplied" or len(chain.steps) < 2:
                continue
            for _ in range(1 if required is None else count):
                run = engine.play(built, omit=step.step_id)
                link["ablation"]["violatedWhenOmitted"] = run.anywhere.violated
                if run.anywhere.violated:
                    blobs["ablations"] += _retain(run, omitted=step.step_id)
                    return _emit(
                        VerdictStatus.REFUTED,
                        f"step {step.step_id!r} is not necessary: the chain works when it is left out, so its control "
                        "breaks something else",
                    )
        return None

    def _reproduces() -> tuple[VerdictReceipt | None, float]:
        """3. The whole chain, with fresh nonces and fresh state. Also returns how often it worked."""
        seen: dict[tuple[str, str], set[str]] = {}
        violations = 0
        for index in range(runs):
            run = engine.play(built)
            blobs["witnessRuns"] += _retain(run, runIndex=index)
            matrix["witnessRuns"].append(
                {
                    "runIndex": index,
                    "violated": run.terminal.violated,
                    "reason": run.terminal.reason,
                    "details": run.terminal.details,
                    "steps": {i: {"postconditionShown": s.shown, "missingCaptures": s.missing} for i, s in run.steps.items()},
                }
            )
            if required is not None and not run.terminal.violated:
                continue  # an unreliable step lost this time, so the steps after it say nothing
            for step in chain.steps:
                own = run.steps[step.step_id]
                if own.missing:
                    names = ", ".join(own.missing)
                    return _emit(VerdictStatus.REFUTED, f"step {step.step_id!r} did not yield {names} on run {index}"), 0
                if step.postcondition and not own.shown:
                    reason = f"step {step.step_id!r} did not show {step.postcondition.value} on run {index}"
                    return _emit(VerdictStatus.REFUTED, reason), 0
                for name, value in own.values.items():
                    seen.setdefault((step.step_id, name), set()).add(sha256_bytes(value))
            if not run.terminal.violated:
                hint = f" after {violations} working run(s): set minViolations" if violations else ""
                reason = f"chain did not trigger the oracle on run {index}: {run.terminal.reason}{hint}"
                return _emit(VerdictStatus.REFUTED, reason), 0
            violations += 1
        rate = violations / runs
        if required is not None:
            matrix["reproduction"] = {
                "violations": violations,
                "runs": runs,
                "required": required,
                "rate": round(rate, 4),
                "intermittent": 0 < violations < runs,
            }
            if violations < required:
                reason = f"chain triggered the oracle in {violations} of {runs} runs, {required} required"
                return _emit(VerdictStatus.REFUTED, reason), rate
        for step in chain.steps:
            constant = [r.name for r in step.captures if len(seen[step.step_id, r.name]) == 1]
            if constant and step.postcondition is CapabilityId.ACQUIRED_VALUE:
                reason = f"step {step.step_id!r}: {', '.join(constant)} is the same in every run, not acquired"
                return _emit(VerdictStatus.REFUTED, reason), rate
            summary["warnings"] += [
                f"{step.step_id}.{name} is the same in every run: an attacker who knows it does not need this step"
                for name in constant
            ]
        return None, rate

    with tempfile.TemporaryDirectory(prefix="krineon-chain-build-") as build_tmp:
        root = Path(build_tmp)
        try:
            with engine.shared_network():
                built, _ = engine.build(root / "stock")

                # 1. Every link neutralized
                for index in range(1 if required is None else runs):
                    base = engine.play(built, everyone)
                    matrix["baseline"] = {"violated": base.anywhere.violated, "reason": base.anywhere.reason, "runs": index + 1}
                    if index == 0 or base.anywhere.violated:
                        blobs["baseline"] = _retain(base)[-1]
                    if base.anywhere.violated:
                        return _emit(VerdictStatus.REFUTED, f"harmless inputs already violate the oracle: {base.anywhere.reason}")

                clean_runs = runs
                if required is None:
                    failed = _necessary(runs) or _reproduces()[0]
                else:
                    # One quiet run says nothing about a chain that works now and then: its rate decides how many do.
                    failed, rate = _reproduces()
                    if failed is None:
                        clean_runs = max(runs, runs_to_exclude(rate))
                        if clean_runs > MAX_INTERMITTENT_RUNS:
                            return _emit(
                                VerdictStatus.NOT_VERIFIED,
                                f"each link needs {clean_runs} clean runs at a {rate:.0%} trigger rate (limit {MAX_INTERMITTENT_RUNS})",
                            )
                        failed = _necessary(clean_runs)
                if failed:
                    return failed

                # 4. One link fixed, every witness active
                for number, (link_id, spec, patch) in enumerate(chain.patched_links()):
                    link = links[link_id]
                    blobs.setdefault("patches", {})[link_id] = kernel.blobs.put(patch)
                    try:
                        fixed, info = engine.build(root / f"patched{number}", (spec.spec_id, patch))
                    except (PatchError, KernelError) as exc:
                        link["patch"] = {"applied": False, "error": str(exc)}
                        return _emit(VerdictStatus.REFUTED, f"patch of {link_id!r} rejected: {exc}")
                    link["patch"] = {"applied": True, **info}
                    if not info["pinnedTestsPassed"]:
                        return _emit(VerdictStatus.REFUTED, f"patch of {link_id!r} broke pinned tests: {info['pinnedTestsReason']}")
                    for index in range(clean_runs):
                        run = engine.play(fixed)
                        link["patch"].update(terminalViolatedAfterPatch=run.anywhere.violated, runs=index + 1)
                        if run.anywhere.violated:
                            blobs["ablations"] += _retain(run, patched=link_id)
                            return _emit(VerdictStatus.REFUTED, f"the chain still works with {link_id!r} patched: {run.anywhere.reason}")
        except _Inconclusive as exc:
            return _emit(VerdictStatus.NOT_VERIFIED, f"inconclusive: {exc}")
        except SandboxUnavailableError as exc:
            return _emit(VerdictStatus.NOT_VERIFIED, f"sandbox-unavailable: {exc}")
        except KernelError as exc:
            return _emit(VerdictStatus.NOT_VERIFIED, f"the chain could not be run: {exc}")

    crossing = {o.value for o in OracleId} | {CapabilityId.SECRET_DISCLOSURE.value}
    for link in links.values():
        shown = link.get("postcondition")
        if link["patch"]:
            link["evidence"] = "patch"
        elif link.get("service"):
            link["evidence"] = "environment"
        elif link["index"] == len(chain.steps) - 1:
            # With shared state the last step may only trigger what an earlier one planted: a patch has to tell.
            link["evidence"] = "oracle" if chain.topology == "isolated" else "final-effect"
        elif shown in crossing:
            link["evidence"] = "oracle"
        else:
            link["evidence"] = "capability" if shown else "necessary-only"
    proven = [link for link in links.values() if link["evidence"] != "environment"]
    summary["necessaryLinks"] = len(proven)
    summary["defectLinks"] = sum(link["evidence"] in {"patch", "oracle"} for link in proven)
    return _emit(
        VerdictStatus.CONFIRMED,
        f"chain verified: {len(proven)} necessary links, {summary['defectLinks']} shown to cross a boundary or be fixed by a patch",
    )
