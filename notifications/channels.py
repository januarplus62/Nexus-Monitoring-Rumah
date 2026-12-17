"""External notification channels: Telegram Bot API and a generic HTTPS webhook.

Secrets (bot token, webhook URL, signing secret) are passed in at send time from the
SecretStore and are never put in exception messages, logs or API responses: every error
string goes through `_scrub` before it leaves this module.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import re
import time
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any
from urllib.parse import urlsplit

import httpx
from core.http import client as http_client

TELEGRAM_API = "https://api.telegram.org"
TELEGRAM_TOKEN_RE = re.compile(r"^[0-9]{5,16}:[A-Za-z0-9_-]{30,64}$")
TELEGRAM_CHAT_RE = re.compile(r"^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")
TELEGRAM_MAX_TEXT = 4096
TELEGRAM_MAX_CAPTION = 1024
TELEGRAM_MAX_DOCUMENT = 50 * 1024 * 1024
TELEGRAM_MAX_ALBUM = 10
WEBHOOK_MAX_URL = 2048
USER_AGENT = "NEXUS-Notifier/1"

CHANNELS = ("telegram", "webhook", "email")
SECRET_NAMES = {
    "telegram": "notifications.telegram_token",
    "webhook": "notifications.webhook_url",
    "webhook_signing": "notifications.webhook_secret",
    "email": "notifications.email_password",
}
EMAIL_SECURITY = ("starttls", "ssl", "none")
EMAIL_MAX_RECIPIENTS = 10
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


class ChannelError(Exception):
    """A send failed. `retry` tells the delivery queue whether trying again can help."""

    def __init__(self, message: str, retry: bool = True, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry = retry
        self.retry_after = retry_after


@dataclass
class SendResult:
    ok: bool
    detail: str


def _scrub(text: str, *secrets: str | None) -> str:
    out = str(text)
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    return out[:300]


def valid_telegram_token(token: str) -> bool:
    return bool(TELEGRAM_TOKEN_RE.fullmatch(token or ""))


def valid_chat_id(chat_id: str) -> bool:
    return bool(TELEGRAM_CHAT_RE.fullmatch(str(chat_id or "")))


def validate_webhook_url(url: str) -> str:
    """https:// to any host, or http:// only to a private/loopback/CGNAT (VPN) address literal
    (e.g. a self-hosted ntfy/Gotify on the LAN). No user:password@ in the URL."""
    url = (url or "").strip()
    if not url or len(url) > WEBHOOK_MAX_URL or any(c.isspace() for c in url):
        raise ValueError("webhook URL is empty, too long or contains spaces")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ValueError("webhook URL is not valid") from exc
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("webhook URL must start with https:// (or http:// for a private address)")
    if parts.username or parts.password:
        raise ValueError("credentials in the webhook URL are not allowed; use the signing secret")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("webhook URL port is not valid")
    if parts.scheme == "http":
        try:
            ip = ipaddress.ip_address(parts.hostname)
        except ValueError:
            raise ValueError("plain http:// is only allowed to a private IP address; use https://") from None
        if not (ip.is_private or ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10")):
            raise ValueError("plain http:// is only allowed to a private IP address; use https://")
    return url


def webhook_hint(url: str) -> str:
    """What the dashboard may show about a stored webhook URL: scheme and host only
    (paths of Slack/Discord-style webhooks are secrets)."""
    p = urlsplit(url)
    host = p.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    return f"{p.scheme}://{host}{':' + str(p.port) if p.port else ''}/…"


def format_text(n: dict[str, Any], hostname: str) -> str:
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(n["ts"]))
    text = f"[NEXUS · {n['severity'].upper()}] {n['title']}\n{n['message']}\n{when} · {hostname}"
    return text[:TELEGRAM_MAX_TEXT]


def format_digest(items: list[dict[str, Any]], hostname: str) -> str:
    worst = max(items, key=lambda n: ("info", "warning", "critical").index(n["severity"]))["severity"]
    lines = [f"[NEXUS · {worst.upper()}] {len(items)} notifikasi baru"]
    for n in items[:25]:
        lines.append(f"• {time.strftime('%H:%M:%S', time.localtime(n['ts']))} [{n['severity']}] {n['title']}: {n['message']}"[:300])
    if len(items) > 25:
        lines.append(f"… dan {len(items) - 25} lainnya (lihat Notification Center).")
    lines.append(hostname)
    return "\n".join(lines)[:TELEGRAM_MAX_TEXT]


def _status_error(code: int, description: str, retry_after: float | None = None) -> ChannelError:
    # 408/429/5xx are transient; other 4xx mean a configuration problem that retrying cannot fix
    transient = code in (408, 429) or code >= 500
    return ChannelError(f"HTTP {code}: {description}", retry=transient, retry_after=retry_after)


class TelegramChannel:
    name = "telegram"

    def __init__(self, token: str, chat_id: str, timeout: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        if not valid_telegram_token(token):
            raise ValueError("Telegram bot token has an invalid format")
        if not valid_chat_id(chat_id):
            raise ValueError("Telegram chat id must be a number or @channelname")
        self._token = token
        self.chat_id = str(chat_id)
        self.timeout = timeout
        self.transport = transport

    def __repr__(self) -> str:
        return f"TelegramChannel(chat_id={self.chat_id!r}, token=***)"

    async def _call(self, method: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{TELEGRAM_API}/bot{self._token}/{method}"
        try:
            async with http_client(timeout=self.timeout, transport=self.transport,
                                         headers={"User-Agent": USER_AGENT}) as client:
                r = await client.post(url, json=payload or {})
        except httpx.HTTPError as exc:
            raise ChannelError(_scrub(f"{type(exc).__name__}: {exc}", self._token)) from None
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200 and body.get("ok") is True:
            return body.get("result") or {}
        retry_after = (body.get("parameters") or {}).get("retry_after")
        raise _status_error(r.status_code, _scrub(body.get("description") or r.reason_phrase, self._token),
                            float(retry_after) if isinstance(retry_after, (int, float)) else None)

    async def verify(self) -> str:
        """getMe: proves the token is accepted by Telegram. Returns the bot username."""
        me = await self._call("getMe")
        return str(me.get("username") or "")

    async def recent_chats(self) -> list[dict[str, Any]]:
        """Chats that recently wrote to the bot (getUpdates), newest first: id, type and display name only.
        Message texts are not returned. Telegram keeps updates for 24 hours."""
        updates = await self._call("getUpdates", {"timeout": 0, "limit": 100,
                                                  "allowed_updates": ["message", "channel_post", "my_chat_member"]})
        chats: dict[str, dict[str, Any]] = {}
        for u in updates if isinstance(updates, list) else []:
            for key in ("message", "channel_post", "my_chat_member", "edited_message"):
                obj = u.get(key)
                if not isinstance(obj, dict) or not isinstance(obj.get("chat"), dict):
                    continue
                c = obj["chat"]
                name = c.get("title") or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x) or ""
                cid = str(c.get("id"))
                if valid_chat_id(cid):
                    chats[cid] = {"chat_id": cid, "type": c.get("type") or "?", "name": name[:80],
                                  "username": ("@" + c["username"]) if c.get("username") else None,
                                  "date": obj.get("date")}
        return sorted(chats.values(), key=lambda c: c.get("date") or 0, reverse=True)

    async def send_photo(self, jpeg: bytes, caption: str) -> SendResult:
        """sendPhoto (multipart). Telegram limits captions to 1024 characters."""
        url = f"{TELEGRAM_API}/bot{self._token}/sendPhoto"
        try:
            async with http_client(timeout=max(self.timeout, 30.0), transport=self.transport,
                                   headers={"User-Agent": USER_AGENT}) as client:
                r = await client.post(url, data={"chat_id": self.chat_id, "caption": caption[:TELEGRAM_MAX_CAPTION]},
                                      files={"photo": ("nexus.jpg", jpeg, "image/jpeg")})
        except httpx.HTTPError as exc:
            raise ChannelError(_scrub(f"{type(exc).__name__}: {exc}", self._token)) from None
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200 and body.get("ok") is True:
            return SendResult(True, f"photo message_id {(body.get('result') or {}).get('message_id')}")
        retry_after = (body.get("parameters") or {}).get("retry_after")
        raise _status_error(r.status_code, _scrub(body.get("description") or r.reason_phrase, self._token),
                            float(retry_after) if isinstance(retry_after, (int, float)) else None)

    def for_chat(self, chat_id: str) -> "TelegramChannel":
        """The same bot, sending to another chat."""
        return TelegramChannel(self._token, chat_id, timeout=self.timeout, transport=self.transport)

    async def send_album(self, photos: list[tuple[bytes, str]]) -> SendResult:
        """sendMediaGroup (multipart): 2-10 JPEG photos as one album, each with its own caption.
        A single photo goes through sendPhoto (Telegram albums need at least two items)."""
        if not photos:
            raise ChannelError("no photos to send", retry=False)
        if len(photos) > TELEGRAM_MAX_ALBUM:
            raise ChannelError(f"an album holds at most {TELEGRAM_MAX_ALBUM} photos", retry=False)
        if len(photos) == 1:
            return await self.send_photo(*photos[0])
        media = [{"type": "photo", "media": f"attach://p{i}", "caption": cap[:TELEGRAM_MAX_CAPTION]}
                 for i, (_, cap) in enumerate(photos)]
        files = {f"p{i}": (f"nexus-{i}.jpg", jpeg, "image/jpeg") for i, (jpeg, _) in enumerate(photos)}
        url = f"{TELEGRAM_API}/bot{self._token}/sendMediaGroup"
        try:
            async with http_client(timeout=max(self.timeout, 90.0), transport=self.transport,
                                   headers={"User-Agent": USER_AGENT}) as client:
                r = await client.post(url, data={"chat_id": self.chat_id, "media": json.dumps(media)}, files=files)
        except httpx.HTTPError as exc:
            raise ChannelError(_scrub(f"{type(exc).__name__}: {exc}", self._token)) from None
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200 and body.get("ok") is True:
            return SendResult(True, f"album of {len(photos)} photos")
        retry_after = (body.get("parameters") or {}).get("retry_after")
        raise _status_error(r.status_code, _scrub(body.get("description") or r.reason_phrase, self._token),
                            float(retry_after) if isinstance(retry_after, (int, float)) else None)

    async def send_albums(self, albums: list[list[tuple[bytes, str]]], gap: float = 1.5) -> tuple[int, str | None]:
        """Several albums in a row with a pause between them (Telegram flood limits). A 429 is waited out once.
        Returns (albums sent, error of the album that failed or None). A chat that refuses the first album is
        not tried again for the rest; a later failure only skips that album."""
        sent, error = 0, None
        for n, photos in enumerate(albums, 1):
            if n > 1 and gap:
                await asyncio.sleep(gap)
            try:
                try:
                    await self.send_album(photos)
                except ChannelError as exc:
                    if exc.retry_after is None or exc.retry_after > 30:
                        raise
                    await asyncio.sleep(exc.retry_after + 0.5)
                    await self.send_album(photos)
                sent += 1
            except ChannelError as exc:
                error = f"album {n}/{len(albums)}: {exc}"[:300]
                if not sent:
                    break
        return sent, error

    async def send_document(self, content: bytes, filename: str, caption: str,
                            media_type: str = "application/octet-stream") -> SendResult:
        """sendDocument (multipart). Bots may upload files up to 50 MB."""
        if len(content) > TELEGRAM_MAX_DOCUMENT:
            raise ChannelError(f"file is {len(content)} bytes; Telegram bots may send at most 50 MB", retry=False)
        url = f"{TELEGRAM_API}/bot{self._token}/sendDocument"
        try:
            async with http_client(timeout=max(self.timeout, 60.0), transport=self.transport,
                                   headers={"User-Agent": USER_AGENT}) as client:
                r = await client.post(url, data={"chat_id": self.chat_id, "caption": caption[:TELEGRAM_MAX_CAPTION]},
                                      files={"document": (filename, content, media_type)})
        except httpx.HTTPError as exc:
            raise ChannelError(_scrub(f"{type(exc).__name__}: {exc}", self._token)) from None
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200 and body.get("ok") is True:
            return SendResult(True, f"document message_id {(body.get('result') or {}).get('message_id')}")
        retry_after = (body.get("parameters") or {}).get("retry_after")
        raise _status_error(r.status_code, _scrub(body.get("description") or r.reason_phrase, self._token),
                            float(retry_after) if isinstance(retry_after, (int, float)) else None)

    async def get_updates(self, offset: int | None, timeout: int) -> list[dict[str, Any]]:
        """Long poll for new messages (outbound HTTPS only: no port is opened). Needs self.timeout > timeout."""
        payload: dict[str, Any] = {"timeout": int(timeout), "limit": 50, "allowed_updates": ["message"]}
        if offset is not None:
            payload["offset"] = int(offset)
        result = await self._call("getUpdates", payload)
        return result if isinstance(result, list) else []

    async def send_to(self, chat_id: str, text: str, reply_markup: dict[str, Any] | None = None) -> SendResult:
        if not valid_chat_id(str(chat_id)):
            raise ChannelError("invalid chat id", retry=False)
        payload: dict[str, Any] = {"chat_id": str(chat_id), "text": text[:TELEGRAM_MAX_TEXT],
                                   "disable_web_page_preview": True}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        res = await self._call("sendMessage", payload)
        return SendResult(True, f"message_id {res.get('message_id')}")

    async def set_commands(self, commands: list[tuple[str, str]]) -> None:
        """The command menu Telegram shows next to the message box."""
        await self._call("setMyCommands", {"commands": [{"command": c, "description": d[:256]} for c, d in commands]})

    async def send(self, text: str) -> SendResult:
        res = await self._call("sendMessage", {"chat_id": self.chat_id, "text": text[:TELEGRAM_MAX_TEXT],
                                               "disable_web_page_preview": True})
        return SendResult(True, f"message_id {res.get('message_id')}")


class WebhookChannel:
    """POST application/json. With a signing secret the receiver can verify
    X-Nexus-Signature = "sha256=" + HMAC_SHA256(secret, "<X-Nexus-Timestamp>.<raw body>")."""
    name = "webhook"

    def __init__(self, url: str, signing_secret: str | None = None, timeout: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._url = validate_webhook_url(url)
        self._secret = signing_secret or None
        self.timeout = timeout
        self.transport = transport

    def __repr__(self) -> str:
        return f"WebhookChannel(url={webhook_hint(self._url)!r})"

    @staticmethod
    def signature(secret: str, ts: str, body: bytes) -> str:
        return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()

    async def post(self, payload: dict[str, Any]) -> SendResult:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT, "X-Nexus-Timestamp": ts}
        if self._secret:
            headers["X-Nexus-Signature"] = self.signature(self._secret, ts, body)
        try:
            # redirects are not followed: a redirect could carry the payload somewhere unintended
            async with http_client(timeout=self.timeout, transport=self.transport,
                                         follow_redirects=False) as client:
                r = await client.post(self._url, content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise ChannelError(_scrub(f"{type(exc).__name__}: {exc}", self._url, self._secret)) from None
        if 200 <= r.status_code < 300:
            return SendResult(True, f"HTTP {r.status_code}")
        retry_after = r.headers.get("retry-after")
        raise _status_error(r.status_code, _scrub(r.reason_phrase or "", self._url, self._secret),
                            float(retry_after) if retry_after and retry_after.isdigit() else None)

    async def send(self, text: str, notifications: list[dict[str, Any]] | None = None,
                   hostname: str = "") -> SendResult:
        return await self.post({"source": "nexus", "host": hostname, "text": text,
                                "notifications": [{k: n.get(k) for k in ("id", "ts", "category", "severity", "title",
                                                                         "message", "source")}
                                                  for n in notifications or []]})


# --------------------------------------------------------------------------- e-mail (SMTP)
def _private_literal(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback


def validate_email_settings(host: str, port: int, security: str, username: str, from_addr: str,
                            to: list[str]) -> None:
    """Raises ValueError. Plain SMTP without TLS is allowed only to a private/loopback IP literal (a LAN relay)."""
    if not HOST_RE.fullmatch(host or "") and not _private_literal(host or ""):
        try:
            ipaddress.ip_address(host or "")
        except ValueError:
            raise ValueError("SMTP host is not a valid host name or IP address") from None
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("SMTP port must be 1-65535")
    if security not in EMAIL_SECURITY:
        raise ValueError("SMTP security must be starttls, ssl or none")
    if security == "none" and not _private_literal(host):
        raise ValueError("SMTP without TLS is only allowed to a private IP address; use starttls or ssl")
    if len(username or "") > 254 or any(c in (username or "") for c in "\r\n"):
        raise ValueError("SMTP username is not valid")
    if not EMAIL_RE.fullmatch(from_addr or ""):
        raise ValueError("sender address is not a valid e-mail address")
    if not to or len(to) > EMAIL_MAX_RECIPIENTS or not all(EMAIL_RE.fullmatch(t or "") for t in to):
        raise ValueError(f"recipients: 1-{EMAIL_MAX_RECIPIENTS} valid e-mail addresses")


class EmailChannel:
    """SMTP with STARTTLS or implicit TLS (certificate verified). The password comes from the SecretStore."""
    name = "email"

    def __init__(self, host: str, port: int, security: str, username: str, password: str | None, from_addr: str,
                 to: list[str], timeout: float = 20.0, smtp_factory=None) -> None:
        validate_email_settings(host, port, security, username, from_addr, to)
        self.host, self.port, self.security = host, port, security
        self.username, self._password = username or "", password or ""
        self.from_addr, self.to = from_addr, list(to)
        self.timeout = timeout
        self._factory = smtp_factory           # tests inject a fake smtplib.SMTP / SMTP_SSL

    def __repr__(self) -> str:
        return f"EmailChannel(host={self.host!r}, port={self.port}, security={self.security!r}, to={len(self.to)})"

    def _message(self, subject: str, text: str) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = " ".join(subject.split())[:200]
        msg["From"] = self.from_addr
        msg["To"] = ", ".join(self.to)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=self.from_addr.rsplit("@", 1)[1])
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content(text)
        return msg

    def _deliver(self, msg: EmailMessage) -> str:
        import smtplib
        import ssl
        ctx = ssl.create_default_context()
        if self._factory is not None:
            server = self._factory(self)
        elif self.security == "ssl":
            server = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=ctx)
        else:
            server = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
        try:
            server.ehlo()
            if self.security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            if self.username:
                server.login(self.username, self._password)
            refused = server.send_message(msg)
        finally:
            try:
                server.quit()
            except Exception:
                pass
        return f"sent to {len(self.to) - len(refused or {})}/{len(self.to)} recipient(s)"

    async def send(self, text: str, notifications: list[dict[str, Any]] | None = None,
                   hostname: str = "") -> SendResult:
        import smtplib
        items = notifications or []
        if len(items) == 1:
            subject = f"[NEXUS · {items[0]['severity'].upper()}] {items[0]['title']}"
        elif items:
            subject = f"[NEXUS] {len(items)} notifikasi baru"
        else:
            subject = "[NEXUS] Notifikasi"
        if hostname:
            subject += f" — {hostname}"
        msg = self._message(subject, text)
        try:
            detail = await asyncio.to_thread(self._deliver, msg)
        except smtplib.SMTPAuthenticationError:
            raise ChannelError("SMTP login rejected (check username/password)", retry=False) from None
        except (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused) as exc:
            raise ChannelError(_scrub(f"SMTP refused the sender/recipients: {exc}", self._password), retry=False) from None
        except smtplib.SMTPNotSupportedError as exc:
            raise ChannelError(_scrub(f"SMTP server does not support this: {exc}", self._password), retry=False) from None
        except smtplib.SMTPResponseException as exc:
            raise ChannelError(_scrub(f"SMTP {exc.smtp_code}: {exc.smtp_error!r}", self._password),
                               retry=exc.smtp_code < 500) from None
        except (smtplib.SMTPException, OSError) as exc:
            raise ChannelError(_scrub(f"{type(exc).__name__}: {exc}", self._password)) from None
        return SendResult(True, detail)
