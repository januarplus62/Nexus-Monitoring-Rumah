"""Cloudflare Access application-token validation (origin side).

Follows https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/ :
token from the `Cf-Access-Jwt-Assertion` header, RS256 signature checked with
the key whose `kid` matches, taken from https://<team>.cloudflareaccess.com/cdn-cgi/access/certs ;
`iss` must equal the team domain, `aud` must contain the application's AUD tag,
`exp` in the future and `nbf` not in the future.

Implemented with `cryptography` only (no JWT library). Access is an extra layer
in front of NEXUS: a valid Access token never replaces the NEXUS login.
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers
from core.http import client as http_client

log = logging.getLogger("nexus.cf_access")

TEAM_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$")
AUD_RE = re.compile(r"^[0-9a-f]{64}$")
LEEWAY_S = 60
KEYS_TTL_S = 3600
REFETCH_MIN_S = 60


class AccessError(Exception):
    pass


def _b64url(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _int(data: str) -> int:
    return int.from_bytes(_b64url(data), "big")


def valid_team_domain(value: str) -> str:
    value = (value or "").strip().lower()
    value = value.removeprefix("https://").rstrip("/")
    if not TEAM_RE.fullmatch(value):
        raise AccessError("team domain must look like <team-name>.cloudflareaccess.com")
    return value


def valid_aud(value: str) -> str:
    value = (value or "").strip().lower()
    if not AUD_RE.fullmatch(value):
        raise AccessError("the Application Audience (AUD) tag is 64 hexadecimal characters")
    return value


@dataclass
class AccessIdentity:
    email: str | None
    sub: str | None
    exp: float


class AccessVerifier:
    def __init__(self, team_domain: str, aud: str, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.team = valid_team_domain(team_domain)
        self.aud = valid_aud(aud)
        self.issuer = f"https://{self.team}"
        self.transport = transport
        self._keys: dict[str, RSAPublicKey] = {}
        self._fetched = 0.0
        self._lock = asyncio.Lock()

    async def _refresh(self, force: bool = False) -> None:
        async with self._lock:
            now = time.time()
            if self._keys and not force and now - self._fetched < KEYS_TTL_S:
                return
            if force and now - self._fetched < REFETCH_MIN_S:
                return                                   # unknown kid floods must not hammer Cloudflare
            try:
                async with http_client(timeout=8, transport=self.transport) as c:
                    r = await c.get(f"{self.issuer}/cdn-cgi/access/certs")
                r.raise_for_status()
                keys = {}
                for k in r.json().get("keys", []):
                    if k.get("kty") == "RSA" and k.get("kid") and k.get("n") and k.get("e"):
                        keys[k["kid"]] = RSAPublicNumbers(_int(k["e"]), _int(k["n"])).public_key()
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                self._fetched = now                      # back off before the next attempt
                raise AccessError(f"cannot load Cloudflare Access keys: {type(exc).__name__}") from None
            if not keys:
                raise AccessError("Cloudflare Access published no RSA keys")
            self._keys, self._fetched = keys, now

    async def verify(self, token: str | None, now: float | None = None) -> AccessIdentity:
        if not token:
            raise AccessError("missing Cf-Access-Jwt-Assertion")
        parts = token.split(".")
        if len(parts) != 3 or len(token) > 8192:
            raise AccessError("malformed Access token")
        try:
            header = json.loads(_b64url(parts[0]))
            claims = json.loads(_b64url(parts[1]))
            signature = _b64url(parts[2])
        except ValueError:
            raise AccessError("malformed Access token") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise AccessError("malformed Access token")
        if header.get("alg") != "RS256":
            raise AccessError("Access token must be RS256")
        kid = header.get("kid")
        await self._refresh()
        if kid not in self._keys:
            await self._refresh(force=True)
        key = self._keys.get(kid)
        if key is None:
            raise AccessError("Access token signed with an unknown key")
        try:
            key.verify(signature, f"{parts[0]}.{parts[1]}".encode(), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise AccessError("invalid Access token signature") from None
        now = time.time() if now is None else now
        if claims.get("iss") != self.issuer:
            raise AccessError("Access token issued by another team")
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if self.aud not in auds:
            raise AccessError("Access token is for another application (aud)")
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or exp < now - LEEWAY_S:
            raise AccessError("Access token expired")
        nbf = claims.get("nbf")
        if isinstance(nbf, (int, float)) and nbf > now + LEEWAY_S:
            raise AccessError("Access token not valid yet")
        email = claims.get("email") if isinstance(claims.get("email"), str) else None
        return AccessIdentity(email=email, sub=claims.get("sub"), exp=float(exp))


@dataclass
class CloudflarePolicy:
    """Runtime policy for requests arriving through the Cloudflare Tunnel origin listener."""
    access_required: bool = True
    verifier: AccessVerifier | None = None
    allow_camera_streams: bool = False

    @classmethod
    def from_config(cls, cfg: dict[str, Any], transport=None) -> "CloudflarePolicy":
        verifier = None
        if cfg.get("access_team_domain") and cfg.get("access_aud"):
            verifier = AccessVerifier(cfg["access_team_domain"], cfg["access_aud"], transport)
        return cls(access_required=cfg.get("access_required", True) is not False, verifier=verifier,
                   allow_camera_streams=cfg.get("allow_camera_streams") is True)

    def describe(self) -> dict[str, Any]:
        return {"access_required": self.access_required, "access_configured": self.verifier is not None,
                "team_domain": self.verifier.team if self.verifier else None,
                "allow_camera_streams": self.allow_camera_streams}
