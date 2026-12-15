"""NEXUS configuration.

Order of precedence (highest first):
1. Environment variables (NEXUS_*), optionally loaded from `.env`.
2. `config/nexus.yaml`.
3. Built-in defaults below.

Secrets are never stored here; they live in files under the data directory
(see security/secrets.py) or come from the environment.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent


class ConfigError(ValueError):
    """Raised when configuration values are invalid."""


@dataclass
class Settings:
    host: str = "127.0.0.1"
    port: int = 8000
    data_dir: Path = BASE_DIR / "data"
    log_dir: Path = BASE_DIR / "logs"
    db_path: Path = BASE_DIR / "data" / "nexus.db"
    log_level: str = "INFO"
    log_max_bytes: int = 5 * 1024 * 1024
    log_backups: int = 5
    health_interval: int = 15
    retention_days: int = 90
    backup_dir: Path = BASE_DIR / "data" / "backups"
    backup_keep: int = 7
    lan_interface: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if not (1 <= int(self.port) <= 65535):
            raise ConfigError(f"port out of range: {self.port}")
        if self.log_level.upper() not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(f"invalid log_level: {self.log_level}")
        for name in ("health_interval", "retention_days", "backup_keep", "log_backups", "log_max_bytes"):
            if int(getattr(self, name)) <= 0:
                raise ConfigError(f"{name} must be positive")
        if not self.host or any(c.isspace() for c in self.host):
            raise ConfigError("host must be a non-empty address")

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.log_dir, self.backup_dir, self.db_path.parent):
            Path(d).mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass


_PATH_FIELDS = {"data_dir", "log_dir", "db_path", "backup_dir"}
_INT_FIELDS = {"port", "health_interval", "retention_days", "backup_keep", "log_max_bytes", "log_backups"}


def _coerce(name: str, value: Any) -> Any:
    if name in _PATH_FIELDS:
        p = Path(str(value)).expanduser()
        return p if p.is_absolute() else (BASE_DIR / p)
    if name in _INT_FIELDS:
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{name} must be an integer, got {value!r}") from exc
    return str(value) if name != "extra" else value


def load_settings(yaml_path: Path | None = None, env_file: Path | None = None) -> Settings:
    env_file = env_file or BASE_DIR / ".env"
    if env_file.exists():
        load_dotenv(env_file, override=False)

    yaml_path = yaml_path or Path(os.environ.get("NEXUS_CONFIG", BASE_DIR / "config" / "nexus.yaml"))
    raw: dict[str, Any] = {}
    if yaml_path.exists():
        with open(yaml_path, encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        if not isinstance(loaded, dict):
            raise ConfigError(f"{yaml_path} must contain a mapping")
        raw = loaded

    known = {f.name for f in fields(Settings)}
    values: dict[str, Any] = {}
    extra: dict[str, Any] = {}
    for key, val in raw.items():
        (values if key in known and key != "extra" else extra)[key] = val

    for name in known - {"extra"}:
        env_val = os.environ.get(f"NEXUS_{name.upper()}")
        if env_val is not None:
            values[name] = env_val

    settings = Settings(**{k: _coerce(k, v) for k, v in values.items()}, extra=extra)
    # db/backup default to live under a custom data_dir when not set explicitly
    if "data_dir" in values:
        if "db_path" not in values:
            settings.db_path = settings.data_dir / "nexus.db"
        if "backup_dir" not in values:
            settings.backup_dir = settings.data_dir / "backups"
    settings.log_level = settings.log_level.upper()
    settings.validate()
    return settings
