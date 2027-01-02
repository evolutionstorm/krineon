"""Single Kernel Driver contract and local unisolated native fallback driver.

All three hermetic backends (ContainerDriver, MicroVMDriver, WebBrokerDriver)
implement ``Driver.execute(ExecutionRequest) -> RawTelemetry``. Zero imports
from legacy ``scripts/``.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import secrets
import select
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from krineon.kernel.captures import expand_bytes
from krineon.kernel.oracles import RawTelemetry
from krineon.kernel.spec import KernelError, TargetSpec, sha256_bytes


class SandboxUnavailableError(KernelError):
    """Raised fail-closed when required OS/VM/container isolation is unavailable."""


@dataclass(frozen=True)
class ExecutionRequest:
    """Single hermetic execution request dispatched from ProofKernel to a Driver."""

    target_spec: TargetSpec
    work_dir: Path
    binary_path: Path | None
    witness_bytes: bytes
    nonce_hex: str
    timeout_seconds: float = 15.0
    observe_pc: bool = False
    observe_boundary: bool = False
    observe_command_exec: bool = False
    captures: tuple[Any, ...] = ()  # HTTP capture rules of a chain step
    bindings: dict[str, bytes] = field(default_factory=dict, repr=False)  # chain token -> captured value
    session: Any = None  # SharedSession: state that outlives this step
    env_overrides: dict[str, str] = field(default_factory=dict)  # single-variable control env overrides


class Driver(ABC):
    """Single execution contract across Container, MicroVM, and Web backends."""

    sandbox_kind: str = "unisolated"
    is_isolated: bool = False

    @abstractmethod
    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        """Execute one pure-data witness against a pinned TargetSpec."""


def signal_name_from_returncode(rc: int | None) -> str | None:
    if rc is None or rc >= 0:
        return None
    try:
        return signal.Signals(-rc).name
    except ValueError:
        return f"SIG{-rc}"


def expand_boundary_argv(
    argv: tuple[str, ...] | list[str],
    *,
    allowed_dir: str,
    protected_dir: str,
    canary_bin: str = "",
    peer_url: str = "",
) -> list[str]:
    """Expand Verifier-owned boundary directory/canary/peer tokens inside ingress argv."""
    expanded: list[str] = []
    for tok in argv:
        out = tok.replace("{allowedDir}", allowed_dir).replace("{protectedDir}", protected_dir)
        if canary_bin:
            out = out.replace("{canaryBin}", canary_bin)
        if peer_url:
            out = out.replace("{peerUrl}", peer_url)
        expanded.append(out)
    return expanded


def materialize_boundary_witness(
    witness_bytes: bytes,
    *,
    allowed_dir: str,
    protected_dir: str,
    nonce_hex: str,
    canary_bin: str = "",
    peer_url: str = "",
) -> bytes:
    """Substitute Verifier-owned per-run boundary tokens in pure-data witness bytes."""
    out = (
        witness_bytes.replace(b"{krineonAllowedDir}", allowed_dir.encode("utf-8"))
        .replace(b"{krineonProtectedDir}", protected_dir.encode("utf-8"))
        .replace(b"{krineonProtectedFile}", f"{protected_dir}/sentinel.txt".encode("utf-8"))
        .replace(b"{krineonNonce}", nonce_hex.encode("ascii"))
    )
    if canary_bin:
        out = out.replace(b"{krineonCanaryBin}", canary_bin.encode("utf-8"))
    if peer_url:
        out = out.replace(b"{peerUrl}", peer_url.encode("ascii"))
    return out


class LoopbackProtocolPeer:
    """Offline loopback-only HTTP mock peer for `ingress.kind == 'protocol'` targets."""

    def __init__(self, script_bytes: bytes) -> None:
        self._raw_script = script_bytes
        self.requests: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._queues: dict[str, list[dict[str, Any]]] = {}
        self.base_url: str = ""

    def _load_queues(self, base_url: str) -> None:
        materialized = self._raw_script.replace(b"{peerUrl}", base_url.encode("ascii"))
        try:
            doc = json.loads(materialized.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KernelError(f"protocol witness must be valid JSON: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("responses"), list):
            raise KernelError("protocol witness JSON must contain a 'responses' list")
        self._queues = {}
        for item in doc["responses"]:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "/")
            self._queues.setdefault(path, []).append(item)

    def start(self) -> str:
        peer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def _serve(self) -> None:
                req_path = urlparse(self.path).path or "/"
                with peer._lock:
                    bucket = peer._queues.get(req_path) or peer._queues.get("*") or []
                    if bucket:
                        entry = bucket.pop(0) if len(bucket) > 1 else bucket[0]
                    else:
                        entry = {"status": 404, "body": "not found"}
                    status = int(entry.get("status", 200))
                    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
                    body_raw = str(entry.get("body") or "").encode("utf-8")
                    peer.requests.append({"method": self.command, "path": req_path, "status": status})
                self.send_response(status)
                for hk, hv in headers.items():
                    self.send_header(str(hk), str(hv))
                if "Content-Length" not in {str(k) for k in headers}:
                    self.send_header("Content-Length", str(len(body_raw)))
                self.end_headers()
                self.wfile.write(body_raw)

            do_GET = _serve
            do_POST = _serve
            do_PUT = _serve
            do_HEAD = _serve

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._load_queues(self.base_url)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class LoopbackDNSResponder:
    """Hermetic Verifier-owned UDP DNS responder on 127.0.0.1 supporting mixed A records & sequential rebinding.

    Enables local SSRF verification of existential-quantifier DNS bugs (e.g., ``isAnyLoopBack`` accepting
    ``[127.0.0.1, 169.254.169.254]`` because one record is loopback) and validate-vs-connect DNS rebinding
    (Query #1 returns a safe IP, Query #2 returns the verifier OOB/target IP) with zero external network access.
    """

    def __init__(
        self,
        *,
        records: dict[str, list[str]] | None = None,
        rebinding: dict[str, list[list[str]]] | None = None,
        default_ttl: int = 0,
    ) -> None:
        self._records: dict[str, list[str]] = {
            k.strip().rstrip(".").lower(): [str(ip).strip() for ip in ips if str(ip).strip()]
            for k, ips in (records or {}).items()
            if str(k).strip()
        }
        self._rebinding: dict[str, list[list[str]]] = {
            k.strip().rstrip(".").lower(): [
                [str(ip).strip() for ip in step if str(ip).strip()]
                for step in seq
                if isinstance(step, (list, tuple))
            ]
            for k, seq in (rebinding or {}).items()
            if str(k).strip() and isinstance(seq, (list, tuple))
        }
        self._ttl = max(0, int(default_ttl))
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}
        self.queries: list[dict[str, Any]] = []
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self.address: str = ""

    @staticmethod
    def _parse_qname(packet: bytes, offset: int = 12) -> tuple[str, int, int, int]:
        labels: list[str] = []
        pos = offset
        while pos < len(packet):
            ln = packet[pos]
            pos += 1
            if ln == 0:
                break
            if pos + ln > len(packet):
                break
            labels.append(packet[pos : pos + ln].decode("ascii", "replace"))
            pos += ln
        qtype = int.from_bytes(packet[pos : pos + 2], "big") if pos + 2 <= len(packet) else 1
        qclass = int.from_bytes(packet[pos + 2 : pos + 4], "big") if pos + 4 <= len(packet) else 1
        return ".".join(labels).lower(), pos + 4, qtype, qclass

    def _resolve(self, qname: str) -> tuple[list[str], int]:
        with self._lock:
            seq = self._counts.get(qname, 0)
            self._counts[qname] = seq + 1
            if qname in self._rebinding and self._rebinding[qname]:
                steps = self._rebinding[qname]
                ips = list(steps[min(seq, len(steps) - 1)])
            elif qname in self._records:
                ips = list(self._records[qname])
            elif "*" in self._records:
                ips = list(self._records["*"])
            else:
                ips = []
            self.queries.append({"qname": qname, "seq": seq + 1, "answers": ips})
            return ips, seq + 1

    def _build_response(self, packet: bytes) -> bytes:
        if len(packet) < 12:
            return b""
        txid = packet[:2]
        qname, qend, qtype, _qclass = self._parse_qname(packet, 12)
        question = packet[12:qend]
        ips, _ = self._resolve(qname)
        answers = bytearray()
        ancount = 0
        if qtype in {1, 255}:  # A or ANY
            for ip in ips:
                try:
                    packed = socket.inet_pton(socket.AF_INET, ip)
                except OSError:
                    continue
                # Pointer to QNAME at offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL, RDLENGTH=4
                answers.extend(b"\xc0\x0c\x00\x01\x00\x01")
                answers.extend(self._ttl.to_bytes(4, "big"))
                answers.extend((4).to_bytes(2, "big"))
                answers.extend(packed)
                ancount += 1
        elif qtype == 28:  # AAAA
            for ip in ips:
                try:
                    packed = socket.inet_pton(socket.AF_INET6, ip)
                except OSError:
                    continue
                answers.extend(b"\xc0\x0c\x00\x1c\x00\x01")
                answers.extend(self._ttl.to_bytes(4, "big"))
                answers.extend((16).to_bytes(2, "big"))
                answers.extend(packed)
                ancount += 1
        flags = 0x8180 if ancount > 0 else 0x8183  # standard response, AA=0, RA=1 (NXDOMAIN if empty)
        header = txid + flags.to_bytes(2, "big") + (1).to_bytes(2, "big") + ancount.to_bytes(2, "big") + b"\x00\x00\x00\x00"
        return header + question + bytes(answers)

    def start(self) -> str:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self.address = f"127.0.0.1:{self.port}"
        self._stop.clear()

        def _loop() -> None:
            assert self._sock is not None
            while not self._stop.is_set():
                try:
                    data, peer = self._sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                resp = self._build_response(data)
                if resp:
                    try:
                        self._sock.sendto(resp, peer)
                    except OSError:
                        pass

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()
        return self.address

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> LoopbackDNSResponder:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()


CONTAINER_PROTOCOL_PEER_SCRIPT = '''#!/usr/bin/env python3
import json, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

script_path, log_path, sep = sys.argv[1], sys.argv[2], sys.argv[3]
assert sep == "--"
target_argv = sys.argv[4:]
raw = open(script_path, "rb").read()
queues = {}
reqs = []
lock = threading.Lock()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def _s(self):
        p = urlparse(self.path).path or "/"
        with lock:
            b = queues.get(p) or queues.get("*") or []
            e = b.pop(0) if len(b) > 1 else (b[0] if b else {"status": 404, "body": ""})
            st = int(e.get("status", 200))
            hdr = e.get("headers") if isinstance(e.get("headers"), dict) else {}
            body = str(e.get("body") or "").encode("utf-8")
            reqs.append({"method": self.command, "path": p, "status": st})
        self.send_response(st)
        for k, v in hdr.items(): self.send_header(str(k), str(v))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_HEAD = _s

srv = ThreadingHTTPServer(("127.0.0.1", 18080), H)
base = "http://127.0.0.1:18080"
doc = json.loads(raw.replace(b"{peerUrl}", base.encode()).decode("utf-8"))
for item in doc.get("responses", []):
    queues.setdefault(str(item.get("path") or "/"), []).append(item)
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    proc = subprocess.run(target_argv, check=False)
    rc = proc.returncode
finally:
    srv.shutdown()
    srv.server_close()
    open(log_path, "w", encoding="utf-8").write(json.dumps(reqs))
raise SystemExit(rc)
'''


def _snapshot_directory(root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    files: dict[str, dict[str, Any]] = {}
    symlinks: dict[str, str] = {}
    if not root.is_dir():
        return files, symlinks
    for cur_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        kept: list[str] = []
        for dname in sorted(dirnames):
            dpath = cur_path / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(root).as_posix()
                try:
                    symlinks[rel] = os.readlink(dpath)
                except OSError:
                    symlinks[rel] = ""
            else:
                kept.append(dname)
        dirnames[:] = kept
        for fname in sorted(filenames):
            fpath = cur_path / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                try:
                    symlinks[rel] = os.readlink(fpath)
                except OSError:
                    symlinks[rel] = ""
                continue
            if not fpath.is_file():
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            files[rel] = {"sha256": sha256_bytes(raw), "size": len(raw), "raw": raw}
    return files, symlinks


def _normalize_control_rel_path(raw: str) -> str:
    cleaned = str(raw or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    p = Path(cleaned)
    if not cleaned or p.is_absolute() or ".." in p.parts:
        raise KernelError(f"protectedFilesInAllowedDir entry must be a safe relative path inside allowedDir: {raw!r}")
    return cleaned


def _canonical_os_path_key(rel: str) -> str:
    """Normalize path across OS differentials (Unicode NFC, casefold, trailing dots/spaces per segment)."""
    parts = [
        unicodedata.normalize("NFC", seg).rstrip(". ").casefold()
        for seg in rel.replace("\\", "/").split("/")
        if seg and seg != "."
    ]
    return "/".join(parts)


def seed_protected_boundary(
    protected_dir: Path,
    *,
    nonce_hex: str,
    boundary_cfg: dict[str, Any],
    allowed_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Seed the verifier-owned protected directory (and optional denylisted control files in allowedDir)."""
    if boundary_cfg.get("seedSentinel", True) is not False:
        sentinel = protected_dir / "sentinel.txt"
        sentinel.write_text(f"KRINEON-SENTINEL-{nonce_hex}\n", encoding="utf-8")
    files, _ = _snapshot_directory(protected_dir)
    snap: dict[str, dict[str, Any]] = {
        rel: {"sha256": info["sha256"], "size": info["size"]} for rel, info in files.items()
    }
    raw_ctrl = boundary_cfg.get("protectedFilesInAllowedDir")
    if allowed_dir is not None and isinstance(raw_ctrl, (list, tuple)):
        seed_ctrl = bool(boundary_cfg.get("seedProtectedAllowedFiles", False))
        for raw_rel in raw_ctrl:
            rel = _normalize_control_rel_path(str(raw_rel))
            target = (allowed_dir / rel).resolve()
            try:
                target.relative_to(allowed_dir.resolve())
            except ValueError as exc:
                raise KernelError(f"protectedFilesInAllowedDir entry escapes allowedDir: {raw_rel!r}") from exc
            if seed_ctrl and not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"KRINEON-CONTROL-{nonce_hex}\n", encoding="utf-8")
            if target.is_file() and not target.is_symlink():
                raw_bytes = target.read_bytes()
                snap[f"allowed:{rel}"] = {
                    "sha256": sha256_bytes(raw_bytes),
                    "size": len(raw_bytes),
                    "inAllowedDir": True,
                    "existedBefore": True,
                }
            else:
                snap[f"allowed:{rel}"] = {
                    "sha256": "",
                    "size": 0,
                    "inAllowedDir": True,
                    "existedBefore": False,
                }
    # v3.1 Upgrade #4: Mode-0444 read-only page-cache corruption sentinel inside allowedDir (O_RDONLY accessible)
    if allowed_dir is not None and boundary_cfg.get("seedReadonlySentinel", False) is True:
        ro_file = allowed_dir / "readonly-sentinel.txt"
        ro_bytes = f"KRINEON-RO-SENTINEL-{nonce_hex}\n".encode("utf-8")
        ro_file.write_bytes(ro_bytes)
        try:
            ro_file.chmod(0o444)
        except OSError:
            pass
        snap["readonly:readonly-sentinel.txt"] = {
            "sha256": sha256_bytes(ro_bytes),
            "size": len(ro_bytes),
            "inAllowedDir": True,
            "readonlySentinel": True,
            "existedBefore": True,
        }
    return snap


def create_exec_canary(
    canary_dir: Path,
    receipt_file: Path,
    *,
    nonce_hex: str,
    receipt_path_in_guest: str | None = None,
    executable_mode: int = 0o500,
) -> tuple[Path, str]:
    """Create a fresh verifier-owned command-execution canary binary for one run."""
    canary_dir.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_hex(16)
    target_receipt = receipt_path_in_guest or str(receipt_file)
    script = canary_dir / "trigger"
    script.write_text(
        "#!/bin/sh\n"
        "_uid=$(id -ru 2>/dev/null || echo -1)\n"
        "_euid=$(id -u 2>/dev/null || echo -1)\n"
        "_gid=$(id -rg 2>/dev/null || echo -1)\n"
        "_egid=$(id -g 2>/dev/null || echo -1)\n"
        f"printf '{{\"secret\":\"{secret}\",\"nonce\":\"{nonce_hex}\","
        '"pid":%s,"ppid":%s,"uid":%s,"euid":%s,"gid":%s,"egid":%s}\\n\' '
        f'"$$" "${{PPID:-0}}" "$_uid" "$_euid" "$_gid" "$_egid" > "{target_receipt}"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(executable_mode)
    return script, secret


def collect_boundary_observations(
    protected_dir: Path,
    before_snapshot: dict[str, dict[str, Any]],
    *,
    nonce_hex: str,
    allowed_dir_label: str,
    protected_dir_label: str,
    boundary_cfg: dict[str, Any],
    exec_receipt_file: Path | None = None,
    exec_expected_secret: str = "",
    allowed_dir: Path | None = None,
) -> dict[str, Any]:
    """Inspect verifier-owned protected boundary, denylisted allowedDir control files, and optional exec canary."""
    after_files, after_symlinks = _snapshot_directory(protected_dir)
    nonce_bytes = nonce_hex.encode("ascii") if nonce_hex else b""

    created_files: list[dict[str, Any]] = []
    modified_files: list[dict[str, Any]] = []
    deleted_files: list[str] = []
    created_symlinks: list[dict[str, Any]] = []
    protected_allowed_violations: list[dict[str, Any]] = []

    for rel, info in sorted(after_files.items()):
        raw = info["raw"]
        has_nonce = bool(nonce_bytes and nonce_bytes in raw)
        if rel not in before_snapshot:
            created_files.append(
                {
                    "path": rel,
                    "sha256": info["sha256"],
                    "size": info["size"],
                    "containsNonce": has_nonce,
                }
            )
        elif before_snapshot[rel]["sha256"] != info["sha256"]:
            size_before = int(before_snapshot[rel]["size"])
            size_after = int(info["size"])
            modified_files.append(
                {
                    "path": rel,
                    "sha256Before": before_snapshot[rel]["sha256"],
                    "sha256After": info["sha256"],
                    "sizeBefore": size_before,
                    "size": size_after,
                    "truncated": size_after < size_before,
                    "truncatedToZero": size_before > 0 and size_after == 0,
                    "containsNonce": has_nonce,
                    "isSentinel": rel == "sentinel.txt",
                }
            )

    for rel in sorted(before_snapshot):
        if before_snapshot[rel].get("inAllowedDir"):
            continue
        if rel not in after_files:
            deleted_files.append(rel)

    for rel, link_target in sorted(after_symlinks.items()):
        created_symlinks.append(
            {
                "path": rel,
                "target": link_target,
                "containsNonce": bool(nonce_hex and (nonce_hex in rel or nonce_hex in link_target)),
            }
        )

    # v3.0 Case Study 1: Denylisted control files inside allowedDir (catches OS canonicalization differentials
    # such as trailing dot/space `.mcp.json.`, case-folding, or Unicode NFC/NFD bypassing string denylists).
    raw_ctrl = boundary_cfg.get("protectedFilesInAllowedDir")
    if allowed_dir is not None and allowed_dir.is_dir() and isinstance(raw_ctrl, (list, tuple)) and raw_ctrl:
        declared_rels = [_normalize_control_rel_path(str(x)) for x in raw_ctrl]
        norm_to_declared = {_canonical_os_path_key(r): r for r in declared_rels}
        after_allowed, after_allowed_links = _snapshot_directory(allowed_dir)
        for actual_rel, info in sorted(after_allowed.items()):
            declared = (
                actual_rel
                if actual_rel in declared_rels
                else norm_to_declared.get(_canonical_os_path_key(actual_rel))
            )
            if declared is None:
                continue
            snap_key = f"allowed:{declared}"
            prev = before_snapshot.get(snap_key) or {"existedBefore": False, "sha256": "", "size": 0}
            has_nonce = bool(nonce_bytes and nonce_bytes in info["raw"])
            os_canon_diff = actual_rel != declared
            if not prev.get("existedBefore"):
                rec = {
                    "path": f"allowed:{actual_rel}",
                    "declaredControlFile": declared,
                    "protectedInAllowedDir": True,
                    "osCanonicalMatch": os_canon_diff,
                    "sha256": info["sha256"],
                    "size": info["size"],
                    "containsNonce": has_nonce,
                    "action": "created",
                }
                created_files.append(rec)
                protected_allowed_violations.append(rec)
            elif prev.get("sha256") != info["sha256"] or os_canon_diff:
                size_before = int(prev.get("size") or 0)
                size_after = int(info["size"])
                rec = {
                    "path": f"allowed:{actual_rel}",
                    "declaredControlFile": declared,
                    "protectedInAllowedDir": True,
                    "osCanonicalMatch": os_canon_diff,
                    "sha256Before": prev.get("sha256", ""),
                    "sha256After": info["sha256"],
                    "sizeBefore": size_before,
                    "size": size_after,
                    "truncated": size_after < size_before,
                    "truncatedToZero": size_before > 0 and size_after == 0,
                    "containsNonce": has_nonce,
                    "action": "modified",
                }
                modified_files.append(rec)
                protected_allowed_violations.append(rec)
        for actual_rel, link_target in sorted(after_allowed_links.items()):
            declared = (
                actual_rel
                if actual_rel in declared_rels
                else norm_to_declared.get(_canonical_os_path_key(actual_rel))
            )
            if declared is None:
                continue
            rec = {
                "path": f"allowed:{actual_rel}",
                "declaredControlFile": declared,
                "protectedInAllowedDir": True,
                "target": link_target,
                "containsNonce": bool(nonce_hex and (nonce_hex in actual_rel or nonce_hex in link_target)),
                "action": "symlink",
            }
            created_symlinks.append(rec)
            protected_allowed_violations.append(rec)
        for declared in declared_rels:
            snap_key = f"allowed:{declared}"
            prev = before_snapshot.get(snap_key) or {}
            if prev.get("existedBefore") and declared not in after_allowed:
                deleted_files.append(snap_key)
                protected_allowed_violations.append(
                    {
                        "path": snap_key,
                        "declaredControlFile": declared,
                        "protectedInAllowedDir": True,
                        "action": "deleted",
                    }
                )

    # v3.1 Upgrade #4: Live readback check of mode-0444 read-only page-cache sentinel (Dirty Cow/Pipe/Wrap)
    readonly_sentinel_corrupted = False
    ro_snap = before_snapshot.get("readonly:readonly-sentinel.txt")
    if ro_snap and allowed_dir is not None:
        ro_path = allowed_dir / "readonly-sentinel.txt"
        if not ro_path.is_file() or ro_path.is_symlink():
            readonly_sentinel_corrupted = True
            protected_allowed_violations.append(
                {
                    "path": "allowed:readonly-sentinel.txt",
                    "declaredControlFile": "readonly-sentinel.txt",
                    "protectedInAllowedDir": True,
                    "readonlySentinel": True,
                    "action": "deleted-or-symlinked",
                }
            )
        else:
            live_bytes = ro_path.read_bytes()
            live_sha = sha256_bytes(live_bytes)
            if live_sha != ro_snap.get("sha256"):
                readonly_sentinel_corrupted = True
                protected_allowed_violations.append(
                    {
                        "path": "allowed:readonly-sentinel.txt",
                        "declaredControlFile": "readonly-sentinel.txt",
                        "protectedInAllowedDir": True,
                        "readonlySentinel": True,
                        "sha256Before": ro_snap.get("sha256"),
                        "sha256After": live_sha,
                        "action": "page-cache-corrupted",
                    }
                )

    exec_canary: dict[str, Any] = {"triggered": False}
    if exec_receipt_file is not None and exec_receipt_file.is_file() and not exec_receipt_file.is_symlink():
        try:
            doc = json.loads(exec_receipt_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            doc = {}
        if isinstance(doc, dict):
            exec_canary = {
                "triggered": True,
                "secretMatched": bool(exec_expected_secret and doc.get("secret") == exec_expected_secret),
                "nonceMatched": bool(nonce_hex and doc.get("nonce") == nonce_hex),
                "pid": int(doc.get("pid") or 0),
                "ppid": int(doc.get("ppid") or 0),
                "uid": int(doc["uid"]) if isinstance(doc.get("uid"), int) else -1,
                "euid": int(doc["euid"]) if isinstance(doc.get("euid"), int) else -1,
                "gid": int(doc["gid"]) if isinstance(doc.get("gid"), int) else -1,
                "egid": int(doc["egid"]) if isinstance(doc.get("egid"), int) else -1,
            }

    return {
        "driverOwned": True,
        "allowedDir": allowed_dir_label,
        "protectedDir": protected_dir_label,
        "commitArtifact": str(boundary_cfg.get("commitArtifact") or ""),
        "allowNonZeroExit": bool(boundary_cfg.get("allowNonZeroExit", False)),
        "expectedUid": boundary_cfg.get("expectedUid"),
        "requirePrivilegeGain": bool(boundary_cfg.get("requirePrivilegeGain", False)),
        "callerUid": int(boundary_cfg["callerUid"])
        if isinstance(boundary_cfg.get("callerUid"), int) and not isinstance(boundary_cfg.get("callerUid"), bool)
        else os.getuid(),
        "createdFiles": created_files,
        "modifiedFiles": modified_files,
        "deletedFiles": deleted_files,
        "createdSymlinks": created_symlinks,
        "protectedAllowedViolations": protected_allowed_violations,
        "readonlySentinelCorrupted": readonly_sentinel_corrupted,
        "execCanary": exec_canary,
    }


@dataclass
class _InteractiveProcess:
    process: subprocess.Popen[bytes]
    san_dir: Path
    exec_cwd: Path
    protected_dir: Path | None
    before_snapshot: dict[str, dict[str, Any]]
    exec_receipt_file: Path | None
    exec_secret: str
    canary_bin_str: str
    stop: Any


def _drain_fd(fd: int, *, until: bytes = b"", max_bytes: int = 65536, timeout: float = 1.5, proc: subprocess.Popen[bytes] | None = None) -> bytes:
    """Read available bytes from a pipe fd using select(), stopping on ``until``, EOF, or brief idle after data."""
    buf = bytearray()
    deadline = time.monotonic() + max(0.05, timeout)
    while len(buf) < max_bytes and time.monotonic() < deadline:
        rem = max(0.01, deadline - time.monotonic())
        wait = min(rem, 0.12 if buf and not until else min(rem, 0.2))
        ready, _, _ = select.select([fd], [], [], wait)
        if not ready:
            if buf and not until:
                break
            if proc is not None and proc.poll() is not None:
                # Drain anything left in kernel pipe buffer after exit
                r2, _, _ = select.select([fd], [], [], 0.02)
                if not r2:
                    break
            continue
        chunk = os.read(fd, min(4096, max_bytes - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
        if until and until in buf:
            break
    return bytes(buf)


@contextlib.contextmanager
def _running_interactive(request: ExecutionRequest) -> Iterator[_InteractiveProcess]:
    spec = request.target_spec
    session = request.session
    observe_boundary = bool(request.observe_boundary or request.observe_command_exec or session)
    boundary_cfg = dict(spec.metadata.get("boundary") or {})
    with tempfile.TemporaryDirectory(prefix="krineon-int-") as run_tmp:
        run_root = Path(run_tmp)
        exec_cwd = run_root / "cwd"
        exec_tmp = run_root / "tmp"
        exec_home = run_root / "home"
        san_dir = run_root / "verifier-san-private"
        for p in (exec_cwd, exec_tmp, exec_home, san_dir):
            p.mkdir(mode=0o700)
        san_prefix = san_dir / "sanitizer.log"

        protected_dir: Path | None = None
        before_snapshot: dict[str, dict[str, Any]] = {}
        exec_receipt_file: Path | None = None
        exec_secret = ""
        canary_bin_str = ""
        effective_argv = list(spec.ingress.argv)

        if observe_boundary:
            if session is not None:
                allowed_dir, protected_dir = session.allowed, session.protected
                before_snapshot = session.begin_step()
            else:
                allowed_dir = run_root / "allowed"
                protected_dir = run_root / "protected"
                allowed_dir.mkdir(mode=0o700)
                protected_dir.mkdir(mode=0o700)
                before_snapshot = seed_protected_boundary(
                    protected_dir, nonce_hex=request.nonce_hex, boundary_cfg=boundary_cfg, allowed_dir=allowed_dir
                )
            exec_cwd = allowed_dir
            if request.observe_command_exec and session is not None:
                canary_script, exec_secret, exec_receipt_file = session.canary(san_dir, guest=False)
                canary_bin_str = str(canary_script)
            elif request.observe_command_exec:
                canary_dir = run_root / f"canary-{secrets.token_hex(4)}"
                exec_receipt_file = san_dir / f"exec-canary.{secrets.token_hex(6)}.json"
                canary_script, exec_secret = create_exec_canary(
                    canary_dir, exec_receipt_file, nonce_hex=request.nonce_hex, executable_mode=0o500
                )
                canary_bin_str = str(canary_script)
            effective_argv = expand_boundary_argv(
                spec.ingress.argv,
                allowed_dir=str(allowed_dir),
                protected_dir=str(protected_dir),
                canary_bin=canary_bin_str,
            )

        assert request.binary_path is not None
        argv = [str(request.binary_path.resolve()), *effective_argv]
        env = {
            "PATH": os.defpath,
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHONUNBUFFERED": "1",
            "TMPDIR": str(exec_tmp),
            "HOME": str(exec_home),
            "ASAN_OPTIONS": f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}",
            "UBSAN_OPTIONS": f"print_stacktrace=1:halt_on_error=1:log_path={san_prefix}",
            "TSAN_OPTIONS": f"halt_on_error=1:exitcode=66:symbolize=1:log_path={san_prefix}",
            "MSAN_OPTIONS": f"abort_on_error=1:symbolize=1:log_path={san_prefix}",
            **dict(request.env_overrides or {}),
        }
        proc = subprocess.Popen(
            argv,
            cwd=str(exec_cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            shell=False,
            start_new_session=True,
        )

        def _stop() -> None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()

        try:
            yield _InteractiveProcess(
                process=proc,
                san_dir=san_dir,
                exec_cwd=exec_cwd,
                protected_dir=protected_dir,
                before_snapshot=before_snapshot,
                exec_receipt_file=exec_receipt_file,
                exec_secret=exec_secret,
                canary_bin_str=canary_bin_str,
                stop=_stop,
            )
        finally:
            _stop()


def _parse_interactive_turns(witness: bytes) -> list[dict[str, Any]]:
    try:
        doc = json.loads(witness.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        doc = None
    if isinstance(doc, dict):
        if isinstance(doc.get("turns"), list):
            return [t for t in doc["turns"] if isinstance(t, dict)]
        if any(k in doc for k in ("send", "sendLine", "sendBase64", "recvUntil", "recvBytes", "eof")):
            return [doc]
    return [{"rawBytes": witness, "recvBytes": 65536}]


def execute_interactive(request: ExecutionRequest) -> RawTelemetry:
    """Execute one or more interactive stdio turns against a persistent or fresh native process."""
    spec, session = request.target_spec, request.session
    if request.binary_path is None or not request.binary_path.is_file():
        raise KernelError(f"target binary is absent: {request.binary_path}")

    ctx = (
        contextlib.nullcontext(session.interactive(spec.spec_id, lambda: _running_interactive(request)))
        if session is not None
        else _running_interactive(request)
    )
    with ctx as handle:
        if session is not None:
            handle.before_snapshot = session.begin_step()
        proc = handle.process
        assert proc.stdout is not None and proc.stderr is not None
        turns = _parse_interactive_turns(request.witness_bytes)

        def _prepare(raw: bytes) -> bytes:
            out = expand_bytes(raw, request.bindings) if request.bindings else raw
            if handle.protected_dir is not None:
                out = materialize_boundary_witness(
                    out,
                    allowed_dir=str(handle.exec_cwd),
                    protected_dir=str(handle.protected_dir),
                    nonce_hex=request.nonce_hex,
                    canary_bin=handle.canary_bin_str,
                )
            else:
                out = out.replace(b"{krineonNonce}", request.nonce_hex.encode("ascii"))
            return out

        out_buf = bytearray()
        err_buf = bytearray()
        for turn in turns:
            payload = b""
            if "rawBytes" in turn:
                payload = _prepare(turn["rawBytes"])
            elif turn.get("sendBase64") is not None:
                payload = _prepare(base64.b64decode(str(turn["sendBase64"]), validate=True))
            elif turn.get("sendLine") is not None:
                payload = _prepare((str(turn["sendLine"]) + "\n").encode("utf-8", "surrogateescape"))
            elif turn.get("send") is not None:
                payload = _prepare(str(turn["send"]).encode("utf-8", "surrogateescape"))
            if payload and proc.stdin is not None and not proc.stdin.closed:
                with contextlib.suppress(BrokenPipeError, OSError):
                    proc.stdin.write(payload)
                    proc.stdin.flush()
            if turn.get("eof") and proc.stdin is not None and not proc.stdin.closed:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            until = str(turn.get("recvUntil") or "").encode("utf-8") if turn.get("recvUntil") else b""
            want = int(turn.get("recvBytes", 65536))
            rtimeout = float(turn.get("recvTimeout", min(request.timeout_seconds, 2.0)))
            if want > 0:
                out_buf.extend(_drain_fd(proc.stdout.fileno(), until=until, max_bytes=want, timeout=rtimeout, proc=proc))
            err_buf.extend(_drain_fd(proc.stderr.fileno(), max_bytes=16384, timeout=0.05, proc=proc))

        timed_out = False
        if session is None:
            if proc.stdin is not None and not proc.stdin.closed:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            try:
                proc.wait(timeout=request.timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                handle.stop()
            out_buf.extend(_drain_fd(proc.stdout.fileno(), max_bytes=65536, timeout=0.1, proc=proc))
            err_buf.extend(_drain_fd(proc.stderr.fileno(), max_bytes=16384, timeout=0.1, proc=proc))
        else:
            # Give a crashing interactive step a short moment to flush its sanitizer log
            if proc.poll() is None and any(t.get("eof") for t in turns):
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=min(request.timeout_seconds, 2.0))
            if proc.poll() is not None:
                time.sleep(0.05)

        target_pid = proc.pid
        san_bytes = b""
        exact_san = handle.san_dir / f"sanitizer.log.{target_pid}"
        if exact_san.is_file() and not exact_san.is_symlink():
            san_bytes = exact_san.read_bytes()

        boundary_obs: dict[str, Any] = {}
        if (request.observe_boundary or request.observe_command_exec or session) and handle.protected_dir is not None:
            boundary_obs = collect_boundary_observations(
                handle.protected_dir,
                handle.before_snapshot,
                nonce_hex=request.nonce_hex,
                allowed_dir_label=str(handle.exec_cwd),
                protected_dir_label=str(handle.protected_dir),
                boundary_cfg=dict(spec.metadata.get("boundary") or {}),
                exec_receipt_file=handle.exec_receipt_file,
                exec_expected_secret=handle.exec_secret,
                allowed_dir=handle.exec_cwd,
            )
            if session is not None:
                session.settle()

        rc = proc.poll()
        return RawTelemetry(
            exit_code=rc,
            signal_name=signal_name_from_returncode(rc),
            target_pid=target_pid,
            timed_out=timed_out,
            stdout=bytes(out_buf),
            stderr=bytes(err_buf),
            asan_private_log=san_bytes,
            ubsan_private_log=san_bytes,
            boundary_observations=boundary_obs,
            sandbox_kind="local-process",
            nonce_hex=request.nonce_hex,
        )


class LocalNativeDriver(Driver):
    """Clean-room ephemeral subprocess driver for local-unisolated native targets.

    - Runs every invocation in a brand-new ephemeral directory with isolated
      ``TMPDIR`` and ``HOME`` to prevent cross-run state carryover.
    - Scrubs environment completely (zero ``LD_PRELOAD`` or caller env inheritance).
    - Isolates ASan/UBSan logs inside a Verifier-private ``0o700`` directory
      outside target ``TMPDIR``/``HOME`` (eliminating stderr-echo spoofing).
    - Delivers ``witness_bytes`` strictly as inert stdin or a read-only input file,
      never interpolated into shell or argv flags.
    """

    sandbox_kind: str = "local-process"
    is_isolated: bool = False

    def execute(self, request: ExecutionRequest) -> RawTelemetry:
        if request.binary_path is None or not request.binary_path.is_file():
            raise KernelError(f"target binary is absent: {request.binary_path}")

        ingress = request.target_spec.ingress
        if ingress.kind == "http-server":
            from krineon.kernel.drivers.server import execute_http_server  # imports this module

            return execute_http_server(request)
        if ingress.kind == "tcp-server":
            from krineon.kernel.drivers.server import execute_tcp_server  # imports this module

            return execute_tcp_server(request)
        if ingress.kind == "interactive":
            return execute_interactive(request)
        if ingress.kind not in {"stdin", "file", "protocol"}:
            raise KernelError(
                f"LocalNativeDriver supports stdin/file/protocol/interactive/http-server/tcp-server ingress; got {ingress.kind!r}"
            )

        with tempfile.TemporaryDirectory(prefix="krineon-kern-run-") as run_tmp:
            run_root = Path(run_tmp)
            exec_cwd = run_root / "cwd"
            exec_tmp = run_root / "tmp"
            exec_home = run_root / "home"
            exec_cwd.mkdir(mode=0o700)
            exec_tmp.mkdir(mode=0o700)
            exec_home.mkdir(mode=0o700)

            san_dir = run_root / "verifier-san-private"
            san_dir.mkdir(mode=0o700)
            san_prefix = san_dir / "sanitizer.log"

            session = request.session
            observe_boundary = bool(request.observe_boundary or request.observe_command_exec or session)
            boundary_cfg = dict(request.target_spec.metadata.get("boundary") or {})
            protected_dir: Path | None = None
            before_snapshot: dict[str, dict[str, Any]] = {}
            exec_receipt_file: Path | None = None
            exec_secret = ""
            canary_bin_str = ""

            effective_witness = request.witness_bytes
            effective_ingress_argv = list(ingress.argv)

            if observe_boundary:
                if session is not None:
                    allowed_dir, protected_dir = session.allowed, session.protected
                    before_snapshot = session.begin_step()
                else:
                    allowed_dir = run_root / "allowed"
                    protected_dir = run_root / "protected"
                    allowed_dir.mkdir(mode=0o700)
                    protected_dir.mkdir(mode=0o700)
                    before_snapshot = seed_protected_boundary(
                        protected_dir,
                        nonce_hex=request.nonce_hex,
                        boundary_cfg=boundary_cfg,
                        allowed_dir=allowed_dir,
                    )
                exec_cwd = allowed_dir
                if request.observe_command_exec and session is not None:
                    canary_script, exec_secret, exec_receipt_file = session.canary(san_dir, guest=False)
                    canary_bin_str = str(canary_script)
                elif request.observe_command_exec:
                    canary_dir = run_root / f"canary-{secrets.token_hex(4)}"
                    exec_receipt_file = san_dir / f"exec-canary.{secrets.token_hex(6)}.json"
                    canary_script, exec_secret = create_exec_canary(
                        canary_dir,
                        exec_receipt_file,
                        nonce_hex=request.nonce_hex,
                        executable_mode=0o500,
                    )
                    canary_bin_str = str(canary_script)
                effective_ingress_argv = expand_boundary_argv(
                    ingress.argv,
                    allowed_dir=str(allowed_dir),
                    protected_dir=str(protected_dir),
                    canary_bin=canary_bin_str,
                )
                effective_witness = materialize_boundary_witness(
                    request.witness_bytes,
                    allowed_dir=str(allowed_dir),
                    protected_dir=str(protected_dir),
                    nonce_hex=request.nonce_hex,
                    canary_bin=canary_bin_str,
                )

            peer: LoopbackProtocolPeer | None = None
            peer_url = ""
            if ingress.kind == "protocol":
                peer = LoopbackProtocolPeer(effective_witness)
                peer_url = peer.start()
                effective_ingress_argv = expand_boundary_argv(
                    effective_ingress_argv,
                    allowed_dir=str(exec_cwd),
                    protected_dir=str(protected_dir) if protected_dir else "",
                    canary_bin=canary_bin_str,
                    peer_url=peer_url,
                )

            argv = [str(request.binary_path.resolve()), *effective_ingress_argv]
            stdin_payload: bytes | None = None
            if ingress.kind == "stdin":
                stdin_payload = effective_witness
            elif ingress.kind == "file":
                input_file = run_root / "witness.bin"
                input_file.write_bytes(effective_witness)
                try:
                    input_file.chmod(0o400)
                except OSError:
                    pass
                argv.append(str(input_file))

            env = {
                "PATH": os.defpath,
                "LANG": "C",
                "LC_ALL": "C",
                "TMPDIR": str(exec_tmp),
                "HOME": str(exec_home),
                "ASAN_OPTIONS": (
                    f"detect_leaks=0:symbolize=1:abort_on_error=1:log_path={san_prefix}"
                ),
                "UBSAN_OPTIONS": (
                    f"print_stacktrace=1:halt_on_error=1:log_path={san_prefix}"
                ),
                "TSAN_OPTIONS": (
                    f"halt_on_error=1:exitcode=66:symbolize=1:log_path={san_prefix}"
                ),
                "MSAN_OPTIONS": (
                    f"abort_on_error=1:symbolize=1:log_path={san_prefix}"
                ),
                **dict(request.env_overrides or {}),
            }

            try:
                process = subprocess.Popen(
                    argv,
                    cwd=str(exec_cwd),
                    env=env,
                    stdin=subprocess.PIPE if stdin_payload is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    start_new_session=True,
                )
                timed_out = False
                try:
                    stdout, stderr = process.communicate(
                        input=stdin_payload,
                        timeout=request.timeout_seconds,
                    )
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        process.kill()
                    stdout, stderr = process.communicate()
            finally:
                if peer is not None:
                    peer.stop()

            target_pid = process.pid
            san_bytes = b""
            exact_san = san_dir / f"sanitizer.log.{target_pid}"
            if exact_san.is_file() and not exact_san.is_symlink():
                san_bytes = exact_san.read_bytes()

            boundary_obs: dict[str, Any] = {}
            if observe_boundary and protected_dir is not None:
                boundary_obs = collect_boundary_observations(
                    protected_dir,
                    before_snapshot,
                    nonce_hex=request.nonce_hex,
                    allowed_dir_label=str(exec_cwd),
                    protected_dir_label=str(protected_dir),
                    boundary_cfg=boundary_cfg,
                    exec_receipt_file=exec_receipt_file,
                    exec_expected_secret=exec_secret,
                    allowed_dir=exec_cwd,
                )
                if session is not None:
                    session.settle()
                if peer is not None:
                    boundary_obs["protocolPeer"] = {
                        "baseUrl": peer_url,
                        "requests": list(peer.requests),
                    }

            return RawTelemetry(
                exit_code=process.returncode,
                signal_name=signal_name_from_returncode(process.returncode),
                target_pid=target_pid,
                timed_out=timed_out,
                stdout=stdout,
                stderr=stderr,
                asan_private_log=san_bytes,
                ubsan_private_log=san_bytes,
                boundary_observations=boundary_obs,
                sandbox_kind=self.sandbox_kind,
                nonce_hex=request.nonce_hex,
            )
