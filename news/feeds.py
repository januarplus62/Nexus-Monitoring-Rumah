"""RSS 2.0 / Atom fetching, parsing and categorisation for the news aggregator (no extra packages).

Safety:
* Only http(s) URLs to public internet addresses: hosts resolving to private, loopback, link-local or reserved
  addresses are refused (an administrator-entered feed URL can never be used to probe the LAN). Redirects are
  followed by hand (max MAX_REDIRECTS), each hop checked again.
* Timeout, response size cap (MAX_BYTES), conditional GET (ETag / Last-Modified).
* XML with entity declarations (<!ENTITY ...>) is refused before parsing (no entity expansion attacks);
  the stdlib parser never fetches external resources.
* Only the title, a short plain-text summary and the link are kept. HTML is stripped, nothing is rewritten.
"""
from __future__ import annotations

import asyncio
import hashlib
import html
import ipaddress
import re
import socket
import time
import xml.etree.ElementTree as ET  # nosec B405 - entity declarations are refused before parsing (parse_feed)
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from core import xml_safe
from core.http import client as http_client

USER_AGENT = "NEXUS-News/1 (RSS reader; headlines and links only)"
TIMEOUT = 15.0
MAX_BYTES = 3 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_ITEMS = 60
SUMMARY_MAX = 280
TITLE_MAX = 300

CATEGORIES = ["Breaking News", "Nasional", "Politik", "Ekonomi", "Bisnis", "Teknologi", "Kriminal", "Hukum",
              "Internasional", "Olahraga", "Hiburan", "Kesehatan", "Pendidikan", "Lingkungan"]
TOPICS = CATEGORIES[1:]                     # stored per item; "Breaking News" is a view (recent or marked breaking)


class FeedError(Exception):
    pass


# ------------------------------------------------------------------ URL safety
def check_url(url: str) -> str:
    """Syntax check for a feed/article URL: http(s), a host, no credentials, sane length. Returns it stripped."""
    url = (url or "").strip()
    if len(url) > 2048:
        raise FeedError("URL terlalu panjang")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise FeedError("URL harus diawali http:// atau https:// dan berisi nama host")
    if p.username or p.password:
        raise FeedError("URL tidak boleh berisi username/password")
    if any(c.isspace() for c in url):
        raise FeedError("URL tidak boleh berisi spasi")
    return url


def _public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
                or a.is_unspecified or (a.version == 6 and a.ipv4_mapped and not _public(str(a.ipv4_mapped))))


async def check_public_host(url: str) -> None:
    host = urlsplit(url).hostname or ""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FeedError(f"nama host tidak ditemukan: {host} ({exc.strerror or exc})") from None
    ips = {i[4][0] for i in infos}
    if not ips or not all(_public(ip) for ip in ips):
        raise FeedError(f"host {host} mengarah ke alamat jaringan lokal/khusus; hanya alamat internet publik diizinkan")


def safe_link(url: str | None, base: str = "") -> str | None:
    """An article link that is safe to show: absolute http(s) without credentials, else None."""
    if not url:
        return None
    try:
        return check_url(urljoin(base, url.strip()))
    except FeedError:
        return None


def normalize_url(url: str) -> str:
    """For de-duplication: lower-case host, no fragment, no tracking query, no trailing slash."""
    p = urlsplit(url)
    query = "&".join(q for q in p.query.split("&") if q and not re.match(r"(utm_|fbclid|gclid|ref=|source=)", q, re.I))
    return urlunsplit((p.scheme.lower(), (p.hostname or "").lower(), p.path.rstrip("/") or "/", query, ""))


def url_hash(url: str) -> str:
    return hashlib.sha256(normalize_url(url).encode()).hexdigest()[:32]


# ------------------------------------------------------------------ fetching
@dataclass
class FetchResult:
    status: int
    body: bytes = b""
    etag: str | None = None
    last_modified: str | None = None
    ms: float = 0.0
    final_url: str = ""
    not_modified: bool = False


async def fetch(url: str, etag: str | None = None, last_modified: str | None = None,
                transport: httpx.AsyncBaseTransport | None = None, resolve: bool = True) -> FetchResult:
    url = check_url(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.5"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    t0 = time.perf_counter()
    async with http_client(timeout=httpx.Timeout(TIMEOUT), transport=transport, follow_redirects=False) as c:
        for _ in range(MAX_REDIRECTS + 1):
            if resolve:
                await check_public_host(url)
            try:
                async with c.stream("GET", url, headers=headers) as r:
                    if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                        url = check_url(urljoin(url, r.headers["location"]))
                        continue
                    ms = round((time.perf_counter() - t0) * 1000, 1)
                    if r.status_code == 304:
                        return FetchResult(304, ms=ms, final_url=url, not_modified=True, etag=etag, last_modified=last_modified)
                    if r.status_code != 200:
                        raise FeedError(f"HTTP {r.status_code}" + (" (situs menolak permintaan otomatis)" if r.status_code in (401, 403) else ""))
                    declared = r.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > MAX_BYTES:
                        raise FeedError(f"feed terlalu besar ({int(declared) // 1024} KB, maks. {MAX_BYTES // 1024} KB)")
                    buf = bytearray()
                    async for chunk in r.aiter_bytes():
                        buf += chunk
                        if len(buf) > MAX_BYTES:
                            raise FeedError(f"feed terlalu besar (lebih dari {MAX_BYTES // 1024} KB)")
                    return FetchResult(200, bytes(buf), r.headers.get("etag"), r.headers.get("last-modified"),
                                       round((time.perf_counter() - t0) * 1000, 1), url)
            except httpx.TimeoutException:
                raise FeedError(f"timeout setelah {TIMEOUT:.0f} detik") from None
            except httpx.HTTPError as exc:
                raise FeedError(f"{type(exc).__name__}: {str(exc)[:150] or 'koneksi gagal'}") from None
        raise FeedError(f"terlalu banyak redirect (maks. {MAX_REDIRECTS})")


# ------------------------------------------------------------------ parsing
class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "figcaption"):
            self.skip += 1
        elif tag in ("p", "br", "div", "li"):
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "figcaption") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def plain(text: str | None, limit: int) -> str:
    """HTML -> plain text, whitespace collapsed, cut at a word boundary with an ellipsis."""
    if not text:
        return ""
    p = _Text()
    try:
        p.feed(html.unescape(text) if "&lt;" in text else text)
        p.close()
        out = "".join(p.parts)
    except Exception:
        out = re.sub(r"<[^>]+>", " ", text)
    out = re.sub(r"\s+", " ", html.unescape(out)).strip()
    if len(out) > limit:
        cut = out[:limit].rsplit(" ", 1)[0].rstrip(",.;:-–— ")
        out = (cut or out[:limit]) + "…"
    return out


@dataclass
class Item:
    title: str
    url: str
    summary: str
    published: float | None
    tags: list[str] = field(default_factory=list)
    breaking: bool = False


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(el, name: str):
    for ch in el:
        if _local(ch.tag) == name:
            return ch
    return None


def _children(el, name: str):
    return [ch for ch in el if _local(ch.tag) == name]


def _text(el, name: str) -> str:
    ch = _child(el, name)
    return (ch.text or "").strip() if ch is not None and ch.text else ""


# Indonesian month and day names (e.g. Mongabay: "15 Des 2026 11:33:15 +0000") -> English for the RFC 822 parser
_ID_MONTHS = {"jan": "Jan", "feb": "Feb", "mar": "Mar", "apr": "Apr", "mei": "May", "jun": "Jun", "jul": "Jul",
              "agu": "Aug", "agt": "Aug", "agus": "Aug", "sep": "Sep", "okt": "Oct", "nov": "Nov", "des": "Dec"}
_ID_DAYS = r"(senin|selasa|rabu|kamis|jumat|jum'at|sabtu|minggu|sen|sel|rab|kam|jum|sab|min)"


def parse_date(value: str) -> float | None:
    value = (value or "").strip()
    if not value:
        return None
    value = re.sub(rf"^\s*{_ID_DAYS}\s*,\s*", "", value, flags=re.I)
    value = re.sub(r"(?<=\d )([A-Za-z]{3,8})(?= \d{4})",
                   lambda m: _ID_MONTHS.get(m.group(1).lower(), _ID_MONTHS.get(m.group(1).lower()[:3], m.group(1))), value)
    try:
        d = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        try:
            d = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone(datetime.now().astimezone().utcoffset()))
    return d.timestamp()


BREAKING_RE = re.compile(r"^\s*[\[(]?\s*(breaking(\s+news)?|berita\s+terkini|flash)\s*[\])\-:|]", re.I)


def parse_feed(body: bytes, base_url: str = "") -> list[Item]:
    head = body[:4096].decode("latin-1", "replace")
    if re.search(r"<!ENTITY", head, re.I) or re.search(rb"<!ENTITY", body, re.I):
        raise FeedError("feed berisi deklarasi ENTITY (ditolak demi keamanan)")
    try:
        root = xml_safe.fromstring(body)        # entity scan in the document's own encoding (UTF-16 too)
    except xml_safe.EntityDeclared:
        raise FeedError("feed berisi deklarasi ENTITY (ditolak demi keamanan)") from None
    except ET.ParseError as exc:
        snippet = head.lstrip()[:15].lower()
        hint = " (yang diterima halaman HTML, bukan RSS)" if snippet.startswith(("<!doctype html", "<html")) else ""
        raise FeedError(f"bukan RSS/Atom yang valid: {exc}{hint}") from None
    kind = _local(root.tag).lower()
    out: list[Item] = []
    if kind in ("rss", "rdf"):
        entries = [el for el in root.iter() if _local(el.tag) == "item"]
        for el in entries[:MAX_ITEMS]:
            link = _text(el, "link") or (_text(el, "guid") if (_child(el, "guid") is not None and
                                         _child(el, "guid").get("isPermaLink", "true") != "false") else "")
            desc = _text(el, "description")
            if not plain(desc, 40):                       # description is only an image: use the article text
                desc = _text(el, "encoded")
            out.append(Item(title=plain(_text(el, "title"), TITLE_MAX), url=link, summary=plain(desc, SUMMARY_MAX),
                            published=parse_date(_text(el, "pubDate") or _text(el, "date") or _text(el, "dateTimeWritten")),
                            tags=[(c.text or "").strip() for c in _children(el, "category") if c.text]))
    elif kind == "feed":                                  # Atom
        for el in _children(root, "entry")[:MAX_ITEMS]:
            links = _children(el, "link")
            link = next((l.get("href") for l in links if l.get("rel", "alternate") == "alternate" and l.get("href")),
                        links[0].get("href") if links else "")
            out.append(Item(title=plain(_text(el, "title"), TITLE_MAX), url=link or "",
                            summary=plain(_text(el, "summary") or _text(el, "content"), SUMMARY_MAX),
                            published=parse_date(_text(el, "published") or _text(el, "updated")),
                            tags=[c.get("term") or c.get("label") or "" for c in _children(el, "category")]))
    else:
        if kind == "html":
            raise FeedError("yang diterima halaman HTML, bukan RSS/Atom (URL feed salah atau sudah tidak aktif)")
        raise FeedError(f"format tidak dikenal: <{_local(root.tag)}> (bukan RSS/Atom)")
    clean = []
    for it in out:
        it.url = safe_link(it.url, base_url) or ""
        if not it.title or not it.url:
            continue
        it.breaking = bool(BREAKING_RE.search(it.title)) or any(t.strip().lower() in ("breaking news", "breaking")
                                                                 for t in it.tags)
        it.title = BREAKING_RE.sub("", it.title).strip() or it.title
        clean.append(it)
    return clean


# ------------------------------------------------------------------ categories
# 1. the feed's own category tag, 2. words in the article URL path, 3. keywords in the title, 4. Nasional.
_TAG_MAP = [
    ("Politik", r"politik|pemilu|pilkada|parlemen"), ("Ekonomi", r"ekonomi|finance|keuangan|market|makro|money"),
    ("Bisnis", r"bisnis|business|industri|properti|otomotif|syariah"), ("Teknologi", r"tekno|tech|digital|sains|gadget|inet"),
    ("Kriminal", r"kriminal|crime|kasus|peristiwa"), ("Hukum", r"hukum|law|korupsi"),
    ("Internasional", r"internasional|dunia|global|world|international|asia|mancanegara"),
    ("Olahraga", r"olahraga|sport|bola|sepak|otomotif-sport|motogp|badminton"),
    ("Hiburan", r"hiburan|entertain|seleb|showbiz|celeb|musik|film|lifestyle|gaya-hidup|gayahidup|hype|lifestyle"),
    ("Kesehatan", r"kesehatan|health|sehat"), ("Pendidikan", r"pendidikan|edukasi|education|kampus|sekolah"),
    ("Lingkungan", r"lingkungan|environment|iklim|climate|green|alam"), ("Nasional", r"nasional|national|news|berita|metro|daerah|regional|nusantara"),
]
_TITLE_MAP = [
    ("Hukum", r"\b(kpk|korupsi|pengadilan|hakim|vonis|jaksa|kejagung|kejaksaan|sidang|gugatan|mk|mahkamah|praperadilan|dakwaan|tuntutan)\b"),
    ("Kriminal", r"\b(pembunuh\w*|dibunuh|ditembak|perampok\w*|pencuri\w*|begal|narkoba|sabu|tersangka|ditangkap|penganiaya\w*|pemerkosa\w*|curanmor|tawuran|penipu\w*)\b"),
    ("Politik", r"\b(dpr|mpr|dpd|partai|pilkada|pemilu|capres|cawapres|kabinet|koalisi|oposisi|legislatif|politik\w*|parpol)\b"),
    ("Ekonomi", r"\b(rupiah|inflasi|ihsg|saham|bi rate|suku bunga|apbn|pajak|ekspor|impor|harga (beras|cabai|bbm|emas|minyak)|pertumbuhan ekonomi|ekonomi)\b"),
    ("Bisnis", r"\b(perusahaan|bisnis|startup|emiten|investasi|laba|merger|akuisisi|ipo|bumn)\b"),
    ("Teknologi", r"\b(ai|kecerdasan buatan|aplikasi|smartphone|ponsel|internet|siber|hacker|teknologi|gadget|iphone|android|satelit)\b"),
    ("Olahraga", r"\b(timnas|liga|piala|sepak ?bola|bulu tangkis|badminton|motogp|f1|olimpiade|sea games|gol|pssi|atlet)\b"),
    ("Internasional", r"\b(as|amerika|china|tiongkok|rusia|ukraina|israel|palestina|gaza|iran|eropa|pbb|jepang|korea|malaysia|singapura|asean)\b"),
    ("Hiburan", r"\b(artis|aktor|aktris|selebriti|film|konser|musik|penyanyi|drakor|k-?pop|sinetron|netflix)\b"),
    ("Kesehatan", r"\b(kesehatan|rumah sakit|dokter|penyakit|virus|vaksin|dbd|kanker|stunting|bpjs kesehatan|gizi)\b"),
    ("Pendidikan", r"\b(sekolah|siswa|mahasiswa|guru|kampus|universitas|pendidikan|kurikulum|ujian|beasiswa|snbp|snbt)\b"),
    ("Lingkungan", r"\b(banjir|longsor|gempa|erupsi|kebakaran hutan|karhutla|iklim|sampah|polusi|emisi|hutan|cuaca ekstrem|bmkg)\b"),
]


def categorize(item: Item, default: str = "Nasional") -> str:
    """default: the source's own fallback (e.g. Lingkungan for an environment portal) when nothing matches."""
    for tag in item.tags:
        t = tag.lower()
        for cat, rx in _TAG_MAP:
            if re.search(rx, t) and cat != "Nasional":
                return cat
    # the section of the site only: sub-domain (sport.detik.com, finance.detik.com) and the first path segment
    # (/gaya-hidup/..., /kumparanbisnis/...); never the article slug, whose words would mislead
    p = urlsplit(item.url)
    section = (p.hostname or "").lower().split(".")[0] + " " + p.path.lower().strip("/").split("/")[0]
    for cat, rx in _TAG_MAP:
        if cat != "Nasional" and re.search(rx, section):
            return cat
    title = item.title.lower()
    for cat, rx in _TITLE_MAP:
        if re.search(rx, title):
            return cat
    return default if default in TOPICS else "Nasional"
