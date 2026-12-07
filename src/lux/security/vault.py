"""AES-256-GCM encrypted credential vault with HKDF and per-record AAD."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def generate_master_key() -> str:
    """Generate a 32-byte URL-safe base64 master encryption key."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _decode_master_key(master_key: str) -> bytes:
    if not master_key:
        raise ValueError("LUX_MASTER_KEY is required.")
    raw = master_key.strip()
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("ascii"))
    except Exception:
        decoded = raw.encode("utf-8")
    if len(decoded) < 16:
        raise ValueError("LUX_MASTER_KEY must decode to at least 16 bytes (32 bytes recommended).")
    return decoded


class SecretVault:
    """Authenticated encryption for secrets at rest using AES-256-GCM + HKDF."""

    VERSION_BYTE = b"\x01"
    NONCE_SIZE = 12

    def __init__(self, master_key: str) -> None:
        root = _decode_master_key(master_key)
        self._enc_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"lux-vault-v1",
            info=b"aes-256-gcm-credentials",
        ).derive(root)
        self._session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"lux-session-v1",
            info=b"session-signing",
        ).derive(root)
        self._aes = AESGCM(self._enc_key)

    @property
    def derived_session_secret(self) -> str:
        return base64.urlsafe_b64encode(self._session_key).decode("ascii")

    def encrypt_json(self, payload: dict[str, Any], *, aad: str) -> bytes:
        plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        nonce = os.urandom(self.NONCE_SIZE)
        ciphertext = self._aes.encrypt(nonce, plaintext, aad.encode("utf-8"))
        return self.VERSION_BYTE + nonce + ciphertext

    def decrypt_json(self, blob: bytes, *, aad: str) -> dict[str, Any]:
        if not blob or len(blob) <= 1 + self.NONCE_SIZE or blob[:1] != self.VERSION_BYTE:
            raise ValueError("Invalid or corrupted vault ciphertext.")
        nonce = blob[1 : 1 + self.NONCE_SIZE]
        ciphertext = blob[1 + self.NONCE_SIZE :]
        plaintext = self._aes.decrypt(nonce, ciphertext, aad.encode("utf-8"))
        return json.loads(plaintext.decode("utf-8"))


def generate_ed25519_keypair(comment: str = "lux-fleet") -> tuple[str, str, str]:
    """Generate an OpenSSH Ed25519 private key, public key, and SHA256 fingerprint."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    )
    public_openssh = f"{pub_bytes.decode('ascii')} {comment}"
    fingerprint = compute_ssh_public_key_fingerprint(public_openssh)
    return private_pem, public_openssh, fingerprint


def compute_ssh_public_key_fingerprint(public_openssh: str) -> str:
    """Compute an OpenSSH-style SHA256:... fingerprint from an OpenSSH public key string."""
    parts = public_openssh.strip().split()
    if len(parts) < 2:
        digest = hashlib.sha256(public_openssh.encode("utf-8")).digest()
    else:
        try:
            key_blob = base64.b64decode(parts[1])
            digest = hashlib.sha256(key_blob).digest()
        except Exception:
            digest = hashlib.sha256(public_openssh.encode("utf-8")).digest()
    b64 = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{b64}"
