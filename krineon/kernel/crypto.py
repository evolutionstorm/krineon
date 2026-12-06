"""Verifier-private ECDSA-P256-SHA256 receipt signing and verification.

The private key lives exclusively inside the Verifier's 0o700 vault directory
and is NEVER exposed via RPC or used to sign arbitrary caller-supplied files.
Only canonical VerdictReceipts computed inside ProofKernel may be signed.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from krineon.kernel.spec import KernelError, canonical_json_bytes, sha256_bytes


class CryptoError(KernelError):
    """Raised when OpenSSL signing or key custody fails."""


def _run_openssl(args: list[str], *, input_bytes: bytes | None = None, label: str) -> bytes:
    exe = shutil.which("openssl")
    if exe is None:
        raise CryptoError("OpenSSL is required for Proof Kernel receipt signing")
    completed = subprocess.run(
        [exe, *args],
        input=input_bytes,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        diag = completed.stderr.decode("utf-8", "replace")[-1000:]
        raise CryptoError(f"{label} failed: {diag.strip()}")
    return completed.stdout


class KeyVault:
    """Verifier-private ECDSA-P256 key custodian."""

    def __init__(self, vault_dir: Path) -> None:
        self.vault_dir = vault_dir.expanduser().resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.vault_dir.chmod(0o700)
        except OSError:
            pass
        self._private_key_path = self.vault_dir / "verifier-ecdsa-p256.pem"
        self._public_key_path = self.vault_dir / "verifier-ecdsa-p256.pub.pem"

    def _ensure_keys(self) -> None:
        if not self._private_key_path.is_file():
            tmp_priv = self._private_key_path.with_name(
                f".{self._private_key_path.name}.{os.getpid()}.tmp"
            )
            _run_openssl(
                [
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-noout",
                    "-out",
                    str(tmp_priv),
                ],
                label="verifier key generation",
            )
            try:
                tmp_priv.chmod(0o600)
            except OSError:
                pass
            os.replace(tmp_priv, self._private_key_path)
        if not self._public_key_path.is_file():
            tmp_pub = self._public_key_path.with_name(
                f".{self._public_key_path.name}.{os.getpid()}.tmp"
            )
            _run_openssl(
                ["pkey", "-in", str(self._private_key_path), "-pubout", "-out", str(tmp_pub)],
                label="verifier public key derivation",
            )
            try:
                tmp_pub.chmod(0o644)
            except OSError:
                pass
            os.replace(tmp_pub, self._public_key_path)

    def public_key_pem(self) -> str:
        self._ensure_keys()
        return self._public_key_path.read_text(encoding="utf-8")

    def public_metadata(self) -> dict[str, str]:
        """Return public key metadata without ever disclosing private key paths."""
        pem = self.public_key_pem()
        return {
            "algorithm": "ECDSA-P256-SHA256",
            "publicKeyPem": pem,
            "publicKeySha256": sha256_bytes(pem.encode("utf-8")),
        }

    def sign_receipt_payload(self, receipt_without_sig: dict[str, Any]) -> dict[str, str]:
        """Sign a canonical ProofKernel VerdictReceipt dict."""
        self._ensure_keys()
        unsigned = {k: v for k, v in receipt_without_sig.items() if k != "signature"}
        payload = canonical_json_bytes(unsigned)
        sig_der = _run_openssl(
            ["dgst", "-sha256", "-sign", str(self._private_key_path)],
            input_bytes=payload,
            label="verdict receipt signing",
        )
        pub = self.public_metadata()
        return {
            "algorithm": pub["algorithm"],
            "publicKeySha256": pub["publicKeySha256"],
            "valueBase64": base64.b64encode(sig_der).decode("ascii"),
        }


def verify_receipt_signature(receipt: dict[str, Any], public_key_pem: str) -> bool:
    """Independently verify a ProofKernel VerdictReceipt ECDSA-P256 signature."""
    sig_block = receipt.get("signature")
    if not isinstance(sig_block, dict):
        return False
    if sig_block.get("algorithm") != "ECDSA-P256-SHA256":
        return False
    expected_pub_hash = sha256_bytes(public_key_pem.encode("utf-8"))
    if sig_block.get("publicKeySha256") != expected_pub_hash:
        return False
    sig_b64 = sig_block.get("valueBase64")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    try:
        sig_der = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except Exception:
        return False

    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    payload = canonical_json_bytes(unsigned)

    with tempfile.TemporaryDirectory(prefix="krineon-verify-sig-") as tmp:
        tmp_path = Path(tmp)
        pub_path = tmp_path / "pub.pem"
        sig_path = tmp_path / "sig.der"
        msg_path = tmp_path / "msg.json"
        pub_path.write_text(public_key_pem, encoding="utf-8")
        sig_path.write_bytes(sig_der)
        msg_path.write_bytes(payload)
        try:
            _run_openssl(
                [
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(pub_path),
                    "-signature",
                    str(sig_path),
                    str(msg_path),
                ],
                label="verdict receipt verification",
            )
            return True
        except CryptoError:
            return False
