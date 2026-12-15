"""MAC vendor (OUI) lookup from the IEEE databases shipped with nmap / arp-scan /
ieee-data. Supports MA-L (24-bit), MA-M (28-bit) and MA-S (36-bit) prefixes.
"""
from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path

log = logging.getLogger("nexus.oui")

OUI_SOURCES = (
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/usr/share/arp-scan/ieee-oui.txt"),
)
_HEX_RE = re.compile(r"^[0-9A-F]{6,9}$")
_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)


def normalize_mac(mac: str) -> str:
    if not mac or not _MAC_RE.match(mac.strip()):
        raise ValueError(f"invalid MAC address: {mac!r}")
    return mac.strip().lower().replace("-", ":")


def is_locally_administered(mac: str) -> bool:
    """True for randomized/private MACs (bit 1 of the first octet)."""
    return bool(int(normalize_mac(mac)[:2], 16) & 0x02)


def is_multicast(mac: str) -> bool:
    return bool(int(normalize_mac(mac)[:2], 16) & 0x01)


class OuiDatabase:
    def __init__(self, sources: tuple[Path, ...] = OUI_SOURCES) -> None:
        self.prefixes: dict[str, str] = {}
        self.source: str | None = None
        for path in sources:
            if path.is_file():
                self._load(path)
        if not self.prefixes:
            log.warning("no OUI database found; vendor lookup unavailable")

    def _load(self, path: Path) -> None:
        added = 0
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip() or line.startswith("#"):
                    continue
                parts = line.strip().split(None, 1)
                if len(parts) != 2:
                    continue
                prefix = parts[0].upper()
                if _HEX_RE.match(prefix) and prefix not in self.prefixes:
                    self.prefixes[prefix] = parts[1].strip()
                    added += 1
        if added:
            self.source = self.source or str(path)
            log.info("loaded %d OUI prefixes from %s", added, path)

    def lookup(self, mac: str) -> str | None:
        try:
            h = normalize_mac(mac).replace(":", "").upper()
        except ValueError:
            return None
        if is_locally_administered(mac):
            return None  # randomized MACs carry no vendor
        for n in (9, 7, 6):
            v = self.prefixes.get(h[:n])
            if v:
                return v
        return None


@lru_cache(maxsize=1)
def default_db() -> OuiDatabase:
    return OuiDatabase()
