"""AES-256-GCM authenticated encryption for individual secret values.

Format: b"\\x01" (version) || 12-byte random nonce || ciphertext+tag.
`purpose` is bound as associated data, so a ciphertext stored for one purpose
(e.g. a camera password) cannot be replayed as another secret.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"\x01"
NONCE_LEN = 12
KEY_LEN = 32


class DecryptionError(ValueError):
    pass


class Cipher:
    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_LEN:
            raise ValueError("AES-256 key must be 32 bytes")
        self._aes = AESGCM(key)

    def encrypt(self, plaintext: str | bytes, purpose: str) -> bytes:
        data = plaintext.encode() if isinstance(plaintext, str) else plaintext
        nonce = os.urandom(NONCE_LEN)
        return VERSION + nonce + self._aes.encrypt(nonce, data, purpose.encode())

    def decrypt(self, blob: bytes, purpose: str) -> bytes:
        if not blob or blob[:1] != VERSION or len(blob) < 1 + NONCE_LEN + 16:
            raise DecryptionError("unsupported or truncated ciphertext")
        try:
            return self._aes.decrypt(blob[1:1 + NONCE_LEN], blob[1 + NONCE_LEN:], purpose.encode())
        except InvalidTag as exc:
            raise DecryptionError("ciphertext failed authentication (wrong key or purpose, or tampered)") from exc

    def decrypt_str(self, blob: bytes, purpose: str) -> str:
        return self.decrypt(blob, purpose).decode()
