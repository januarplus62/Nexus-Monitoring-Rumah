"""Indonesian region codes (Kepmendagri 2025) for BMKG: finds the desa/kelurahan code (adm4) of a location.

The table `wilayah` is filled from weather/data/wilayah.tsv.gz (MIT, github.com/cahyadsn/wilayah) when the file
changes. Matching a reverse-geocoded place to a code is done by name (OpenStreetMap names vs. Kemendagri names) and
is always shown to the user with the full region path, so a wrong guess is visible and can be changed.
"""
from __future__ import annotations

import gzip
import hashlib
import re
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent / "data" / "wilayah.tsv.gz"
VERSION_KEY = "weather.wilayah_version"
_PREFIX = re.compile(r"^(provinsi|daerah istimewa|di|kota adm(inistrasi)?\.?|kota|kabupaten|kab\.?|kecamatan|kec\.?|"
                     r"kelurahan|kel\.?|desa)\s+", re.I)


def norm(name: str | None) -> str:
    n = (name or "").strip().lower()
    for _ in range(2):
        n = _PREFIX.sub("", n)
    return re.sub(r"[^a-z0-9]", "", n)


def _file_version() -> str:
    return hashlib.sha256(DATA.read_bytes()).hexdigest()[:16]


def ensure_loaded(db, settings) -> int:
    """Load the region table if it is empty or the data file changed. Returns the number of rows loaded (0 = none)."""
    version = _file_version()
    have = db.query_one("SELECT COUNT(*) n FROM wilayah")["n"]
    if have and settings.get(VERSION_KEY) == version:
        return 0
    rows = []
    with gzip.open(DATA, "rt", encoding="utf-8") as f:
        for line in f:
            kode, _, nama = line.rstrip("\n").partition("\t")
            if not re.match(r"^\d{2}(\.\d{2}(\.\d{2}(\.\d{4})?)?)?$", kode) or not nama:
                continue
            level = kode.count(".") + 1
            rows.append((kode, nama[:100], level, kode.rsplit(".", 1)[0] if level > 1 else None, norm(nama)))
    with db.transaction() as c:
        c.execute("DELETE FROM wilayah")
        c.executemany("INSERT INTO wilayah(kode, nama, level, parent, norm) VALUES (?,?,?,?,?)", rows)
    settings.set(VERSION_KEY, version)
    return len(rows)


def path(db, kode: str) -> dict[str, Any] | None:
    """Full names of a code and its parents: {kode, desa, kecamatan, kotkab, provinsi, label}."""
    parts = kode.split(".")
    codes = [".".join(parts[:i]) for i in range(1, len(parts) + 1)]
    rows = {r["kode"]: r["nama"] for r in db.query(
        f"SELECT kode, nama FROM wilayah WHERE kode IN ({','.join('?' * len(codes))})", codes)}  # nosec B608
    if kode not in rows:
        return None
    names = [rows.get(c) for c in codes]
    keys = ["provinsi", "kotkab", "kecamatan", "desa"]
    out = {"kode": kode, "level": len(parts), **{keys[i]: names[i] for i in range(len(names))}}
    out["label"] = ", ".join(n for n in reversed(names) if n)
    return out


def children(db, parent: str | None) -> list[dict[str, Any]]:
    if parent is None:
        rows = db.query("SELECT kode, nama, level FROM wilayah WHERE level = 1 ORDER BY nama")
    else:
        if not re.match(r"^\d{2}(\.\d{2}(\.\d{2})?)?$", parent):
            raise ValueError("kode induk tidak valid")
        rows = db.query("SELECT kode, nama, level FROM wilayah WHERE parent = ? ORDER BY nama", (parent,))
    return rows


def search(db, q: str, limit: int = 20) -> list[dict[str, Any]]:
    """Desa/kelurahan whose name contains q (normalised); each with its full path."""
    n = norm(q)
    if len(n) < 3:
        raise ValueError("ketik minimal 3 huruf nama desa/kelurahan")
    rows = db.query("SELECT kode FROM wilayah WHERE level = 4 AND norm LIKE ? ORDER BY (norm = ?) DESC, length(norm), nama"
                    " LIMIT ?", (f"%{n}%", n, limit))
    return [p for p in (path(db, r["kode"]) for r in rows) if p]


def match(db, place: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    """Candidate adm4 codes for a reverse-geocoded place, best first (score in each result)."""
    addr = place.get("address") or {}
    names = []
    for k in ("village", "suburb", "quarter", "neighbourhood", "hamlet", "town"):
        v = norm(addr.get(k))
        if v and v not in names:
            names.append(v)
    if place.get("desa") and norm(place["desa"]) not in names:
        names.insert(0, norm(place["desa"]))
    if not names:
        return []
    prov = norm(place.get("provinsi"))
    provs = [r["kode"] for r in db.query("SELECT kode, norm FROM wilayah WHERE level = 1")
             if prov and (r["norm"] == prov or prov in r["norm"] or r["norm"] in prov)]
    rows = db.query(f"SELECT kode, norm FROM wilayah WHERE level = 4 AND norm IN ({','.join('?' * len(names))})", names)  # nosec B608
    if provs:
        rows = [r for r in rows if r["kode"][:2] in provs]
    kab, kec = norm(place.get("kotkab")), norm(place.get("kecamatan"))
    out = []
    for r in rows:
        p = path(db, r["kode"])
        if not p:
            continue
        score = 10 - names.index(r["norm"])
        if kab and norm(p.get("kotkab")) == kab:
            score += 5
        if kec and norm(p.get("kecamatan")) == kec:
            score += 4
        out.append({**p, "score": score})
    out.sort(key=lambda x: -x["score"])
    return out[:limit]
