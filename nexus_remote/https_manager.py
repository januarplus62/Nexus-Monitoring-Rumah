"""Direct HTTPS adapter (observation layer).

Validates the configured certificate (dates, hostname, key match), that a TLS
listener answers locally, and tries the public URL. Reaching the public URL
from inside the LAN can fail because of missing NAT hairpinning even when it
works from outside, so that case is a WARNING, never a PASS. NEXUS never opens
router ports itself.
"""
from __future__ import annotations

import datetime as dt
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID, NameOID

from nexus_remote.base import (FAIL, NOT_CONFIGURED, PASS, WARNING, AdapterStatus, DependencyInfo, RemoteAdapter,
                               TestResult, summarize)
from nexus_remote.connection_health import nexus_health


def certificate_report(cert_file: Path, key_file: Path | None, hostname: str | None,
                       now: dt.datetime | None = None) -> list[TestResult]:
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        cert = x509.load_pem_x509_certificate(Path(cert_file).read_bytes())
    except (OSError, ValueError) as exc:
        return [TestResult("certificate", FAIL, "TLS certificate loads", "valid PEM", "unreadable", str(exc)[:200])]
    out = []
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    days = (na - now).days
    valid = nb <= now <= na
    out.append(TestResult("certificate", PASS if valid and days >= 14 else (WARNING if valid else FAIL),
                          "certificate within validity period", "valid, >= 14 days left",
                          f"valid {nb.date()} .. {na.date()} ({days} days left)",
                          recommendation="" if days >= 14 else "renew the certificate"))
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    cn = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    issuer = cert.issuer.rfc4514_string()
    self_signed = cert.issuer == cert.subject
    if hostname:
        names = sans or cn
        match = any(n == hostname or (n.startswith("*.") and hostname.split(".", 1)[-1] == n[2:]) for n in names)
        out.append(TestResult("hostname", PASS if match else FAIL, "certificate matches hostname", hostname,
                              ", ".join(names) or "no names"))
    out.append(TestResult("issuer", WARNING if self_signed else PASS, "certificate issued by a trusted CA",
                          "public CA", issuer + (" (self-signed)" if self_signed else "")))
    if key_file:
        try:
            key = serialization.load_pem_private_key(Path(key_file).read_bytes(), password=None)
            match = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) \
                == cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            out.append(TestResult("key_match", PASS if match else FAIL, "private key matches certificate", "match",
                                  "match" if match else "mismatch"))
        except (OSError, ValueError, TypeError) as exc:
            out.append(TestResult("key_match", FAIL, "private key matches certificate", "match", "unreadable",
                                  type(exc).__name__))  # never include key material
    return out


class HttpsAdapter(RemoteAdapter):
    method = "https"
    title = "Direct HTTPS"
    full_network = False

    async def dependencies(self) -> DependencyInfo:
        return DependencyInfo(True, None, ssl.OPENSSL_VERSION, notes=["uses Python/OpenSSL; no extra package"])

    async def status(self, nexus_port: int, nexus_host: str) -> AdapterStatus:
        st = AdapterStatus(self.method, NOT_CONFIGURED)
        url = self.config.get("public_url")
        cert, key = self.config.get("cert_file"), self.config.get("key_file")
        st.details = {"public_url": url, "cert_file": cert, "key_file": key, "full_network": False,
                      "note": "requires a public IP (no CGNAT), router port forwarding and a valid certificate"}
        if not url or not cert:
            st.error = "no public URL / certificate configured"
            return st
        host = urlparse(url).hostname
        st.tests.extend(certificate_report(Path(cert), Path(key) if key else None, host))
        local_port = int(self.config.get("local_tls_port", nexus_port))
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # local listener check only; cert validated above
        local = await nexus_health(f"https://127.0.0.1:{local_port}", verify=ctx)
        local.name = "local_tls"
        st.tests.append(local)
        ext = await nexus_health(url)
        ext.name = "public_url"
        if ext.status != PASS:
            ext.status = WARNING
            ext.recommendation = ("not reachable from inside the LAN; this can be NAT hairpinning — verify from a "
                                  "mobile network. NEXUS never opens router ports automatically.")
        st.tests.append(ext)
        st.addresses = [host] if host else []
        st.authenticated = True
        st.state = summarize(st.tests, {t.name for t in st.tests if t.name in ("certificate", "hostname", "key_match",
                                                                              "local_tls")})
        if st.state == "CONNECTED" and ext.status != PASS:
            st.state = "DEGRADED"
        st.latency_ms = ext.duration_ms
        return st

    def access_urls(self, status: AdapterStatus, port: int, scheme: str = "https", host: str = "127.0.0.1") -> list[str]:
        return [self.config["public_url"]] if self.config.get("public_url") else []

    def guide(self) -> list[str]:
        return [
            "Check the router's WAN IP: a 100.64.0.0/10 or private address means CGNAT — Direct HTTPS will not work.",
            "Obtain a certificate for a domain pointing to the public IP (e.g. Let's Encrypt).",
            "Forward one TCP port on the router to this server's NEXUS TLS port (manual step; NEXUS never does this).",
            "Configure cert_file, key_file and public_url in NEXUS; enable HTTPS on the NEXUS listener.",
            "Restrict the firewall to the HTTPS port only; never forward RTSP (554) or other camera ports.",
        ]

    def safe_config(self) -> dict[str, Any]:
        return {k: v for k, v in self.config.items() if k in ("public_url", "cert_file", "key_file", "local_tls_port")}
