"""TLS / SSL certificate & metadata scraper — pure standard library.

Retrieves the server certificate (works even for expired/self-signed certs),
the negotiated TLS version and cipher, and extracts subject, issuer, SANs,
validity window and a SHA-256 fingerprint. SAN hostnames become subdomain
entities, so this doubles as a subdomain source.

Passive in OSINT terms (it only completes a TLS handshake, like a browser), but
it does contact the target directly — tagged ``touches-target``.
"""
from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from osint.core import (
    BasePlugin,
    EntityType,
    IOType,
    Permission,
    PluginContext,
    PluginMeta,
    RateLimit,
)
from osint.core.types import Entity


def _decode_pem(pem: str) -> dict[str, Any]:
    """Decode a PEM cert to a dict without third-party libs.

    Uses the stdlib's own (semi-private) decoder so we can read details of certs
    that wouldn't pass validation. Falls back to ``{}`` if unavailable.
    """
    import os
    import tempfile

    try:
        from ssl import _ssl  # type: ignore
    except ImportError:  # pragma: no cover
        return {}
    tmp = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    try:
        tmp.write(pem)
        tmp.close()
        return _ssl._test_decode_cert(tmp.name)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001  # pragma: no cover
        return {}
    finally:
        os.unlink(tmp.name)


def _flatten(rdn: Any) -> dict[str, str]:
    """Flatten the nested ((('commonName','x'),), ...) RDN structure to a dict."""
    out: dict[str, str] = {}
    for part in rdn or ():
        for k, v in part:
            out[k] = v
    return out


def parse_certificate(der: bytes, pem: str, version: str = "",
                      cipher: tuple | None = None) -> dict[str, Any]:
    """Turn a raw certificate into a tidy summary dict."""
    cert = _decode_pem(pem)
    subject = _flatten(cert.get("subject"))
    issuer = _flatten(cert.get("issuer"))
    sans = [v for (t, v) in cert.get("subjectAltName", ()) if t == "DNS"]
    not_after = cert.get("notAfter", "")
    days_left = None
    if not_after:
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            days_left = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    return {
        "subject_cn": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "sans": sans,
        "not_before": cert.get("notBefore", ""),
        "not_after": not_after,
        "days_left": days_left,
        "serial": cert.get("serialNumber", ""),
        "sha256": hashlib.sha256(der).hexdigest() if der else "",
        "tls_version": version,
        "cipher": cipher[0] if cipher else "",
    }


def fetch_certificate(host: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any]:
    """Blocking TLS handshake → certificate summary. Accepts invalid certs."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            der = ss.getpeercert(binary_form=True) or b""
            version = ss.version() or ""
            cipher = ss.cipher()
    pem = ssl.DER_cert_to_PEM_cert(der) if der else ""
    return parse_certificate(der, pem, version, cipher)


class TlsScanPlugin(BasePlugin):
    meta = PluginMeta(
        name="tls_scan",
        version="1.0.0",
        author="osint-platform",
        description="Scrape the TLS certificate (subject, issuer, SANs, validity, "
                    "fingerprint) and negotiated protocol/cipher.",
        category="certificates",
        inputs=[IOType(EntityType.DOMAIN), IOType(EntityType.HOST),
                IOType(EntityType.SUBDOMAIN)],
        outputs=[IOType(EntityType.CERTIFICATE), IOType(EntityType.SUBDOMAIN)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=4, concurrency=4),
        passive=True,
        config_schema={"port": {"type": "int", "default": 443}},
        tags=["certificates", "tls", "touches-target"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        port = int(ctx.config.get("port", 443))
        try:
            info = await asyncio.to_thread(
                fetch_certificate, target.value, port, ctx.settings.http_timeout
            )
        except (OSError, ssl.SSLError) as e:
            ctx.log(f"TLS scan failed: {e}", "warn")
            return

        cert = ctx.emit_entity(
            EntityType.CERTIFICATE, info["sha256"] or f"{target.value}:{port}",
            confidence=0.9, label=info["subject_cn"] or target.value,
            subject_cn=info["subject_cn"], issuer=info["issuer"],
            not_after=info["not_after"], days_left=info["days_left"],
            tls_version=info["tls_version"], cipher=info["cipher"],
        )
        ctx.link(target, cert, "presents_certificate")

        for san in info["sans"]:
            san = san.lstrip("*.").lower()
            if san and san != target.value:
                etype = (EntityType.SUBDOMAIN if san.endswith(target.value)
                         else EntityType.DOMAIN)
                d = ctx.emit_entity(etype, san, confidence=0.7, tags=["san"])
                ctx.link(cert, d, "covers")

        expiry = (f"expires in {info['days_left']}d"
                  if info["days_left"] is not None else "expiry unknown")
        ctx.set_data("certificate", info)
        ctx.add_evidence(
            "tls_certificate",
            f"{info['tls_version']} · issuer {info['issuer'] or '?'} · "
            f"{len(info['sans'])} SANs · {expiry}",
            entity=cert,
        )
