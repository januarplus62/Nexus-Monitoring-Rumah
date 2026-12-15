"""Master key handling and an encrypted secret store.

The 256-bit master key comes from NEXUS_MASTER_KEY (base64) if set, otherwise
from <data_dir>/secrets/master.key, created on first use with mode 0600 in a
0700 directory. Losing the key makes stored secrets unrecoverable, so it is
included in backup guidance (docs). The key is never logged or returned by
any API.
"""
from __future__ import annotations

import base64
import binascii
import logging
import os
import time
from pathlib import Path

from database.database import Database
from security.encryption import KEY_LEN, Cipher

log = logging.getLogger("nexus.secrets")
ENV_KEY = "NEXUS_MASTER_KEY"


class SecretError(RuntimeError):
    pass


def load_or_create_master_key(data_dir: Path) -> bytes:
    env = os.environ.get(ENV_KEY)
    if env:
        try:
            key = base64.b64decode(env, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SecretError(f"{ENV_KEY} is not valid base64") from exc
        if len(key) != KEY_LEN:
            raise SecretError(f"{ENV_KEY} must decode to {KEY_LEN} bytes")
        return key
    sdir = Path(data_dir) / "secrets"
    sdir.mkdir(parents=True, exist_ok=True)
    os.chmod(sdir, 0o700)
    path = sdir / "master.key"
    if path.exists():
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise SecretError(f"{path} permissions {oct(mode)} are too open; expected 0600")
        key = path.read_bytes()
        if len(key) != KEY_LEN:
            raise SecretError(f"{path} is corrupt (expected {KEY_LEN} bytes)")
        return key
    key = os.urandom(KEY_LEN)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    log.info("generated new master key", extra={"ctx": {"path": str(path)}})
    return key


class SecretStore:
    """Named secrets (API tokens etc.) encrypted at rest in the `secrets` table."""

    def __init__(self, db: Database, cipher: Cipher) -> None:
        self.db = db
        self.cipher = cipher

    def set(self, name: str, value: str) -> None:
        if not name or len(name) > 128:
            raise SecretError("invalid secret name")
        blob = self.cipher.encrypt(value, f"secret:{name}")
        self.db.execute("INSERT INTO secrets(name, value_enc, updated_at) VALUES (?,?,?)"
                        " ON CONFLICT(name) DO UPDATE SET value_enc=excluded.value_enc, updated_at=excluded.updated_at",
                        (name, blob, time.time()))

    def get(self, name: str) -> str | None:
        row = self.db.query_one("SELECT value_enc FROM secrets WHERE name = ?", (name,))
        return self.cipher.decrypt_str(row["value_enc"], f"secret:{name}") if row else None

    def delete(self, name: str) -> bool:
        return bool(self.db.execute("DELETE FROM secrets WHERE name = ?", (name,)))

    def names(self) -> list[str]:
        return [r["name"] for r in self.db.query("SELECT name FROM secrets ORDER BY name")]
