"""Structured (JSON lines) logging with rotation and secret redaction."""
from __future__ import annotations

import json
import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

_SECRET_PATTERNS = [
    # rtsp://user:pass@host -> rtsp://user:***@host
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s]+@", re.I), r"\1***@"),
    # key=value style secrets
    (re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|authkey|private[_-]?key)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2***"),
    # tailscale auth keys
    (re.compile(r"tskey-[A-Za-z0-9-]+"), "tskey-***"),
    # Telegram bot tokens (also inside https://api.telegram.org/bot<token>/... URLs)
    (re.compile(r"(?<![0-9])\d{6,12}:[A-Za-z0-9_-]{30,}"), "***"),
    # map tile paths reveal the area a user looks at (privacy): /api/weather/tile/15/26180/16950.png -> .../tile/*
    (re.compile(r"(/api/weather/tile/)\d+/\d+/\d+(\.png)?"), r"\1*"),
]
# Third-party HTTP client loggers print every request URL at INFO; outgoing URLs can carry secrets (Telegram bot
# token in the path, webhook tokens). Keep them at WARNING.
QUIET_LOGGERS = ("httpx", "httpcore")


def redact(text: str) -> str:
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact(record.getMessage()),
        }
        ctx = getattr(record, "ctx", None)
        if isinstance(ctx, dict):
            entry["ctx"] = json.loads(redact(json.dumps(ctx, default=str)))
        if record.exc_info:
            entry["exc"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry, ensure_ascii=False)


class RedactingConsoleFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup_logging(log_dir: Path, level: str = "INFO", max_bytes: int = 5_242_880, backups: int = 5) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    for h in list(root.handlers):
        if getattr(h, "_nexus", False):
            root.removeHandler(h)
            h.close()
    root.setLevel(level)
    for name in QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)

    file_handler = RotatingFileHandler(log_dir / "nexus.log", maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
    file_handler.setFormatter(JsonFormatter())
    file_handler._nexus = True  # type: ignore[attr-defined]

    console = logging.StreamHandler()
    console.setFormatter(RedactingConsoleFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    console._nexus = True  # type: ignore[attr-defined]

    root.addHandler(file_handler)
    root.addHandler(console)
