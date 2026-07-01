"""Subdomain discovery via Certificate Transparency logs (crt.sh).

Every publicly-trusted TLS certificate is logged to CT, which makes it a rich,
entirely passive source of subdomains and historical certificate data — we query
a third party (crt.sh) and never touch the target itself.
"""
from __future__ import annotations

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

_CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"


class CrtShPlugin(BasePlugin):
    meta = PluginMeta(
        name="crtsh",
        version="1.0.0",
        author="osint-platform",
        description="Discover subdomains & certificates from Certificate "
                    "Transparency logs (crt.sh).",
        category="certificates",
        inputs=[IOType(EntityType.DOMAIN)],
        outputs=[IOType(EntityType.SUBDOMAIN), IOType(EntityType.CERTIFICATE)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=1, concurrency=1),  # be kind to crt.sh
        passive=True,
        tags=["certificates", "subdomains", "passive"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        try:
            certs = await ctx.http_json(
                _CRTSH.format(domain=target.value), cache_ttl=43_200
            )
        except Exception as e:  # noqa: BLE001
            ctx.log(f"crt.sh query failed: {e}", "warn")
            return

        names: set[str] = set()
        issuers: set[str] = set()
        for cert in certs:
            issuers.add(cert.get("issuer_name", ""))
            for name in (cert.get("name_value", "") or "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name and name.endswith(target.value) and name != target.value:
                    names.add(name)

        for sub in sorted(names):
            ent = ctx.emit_entity(EntityType.SUBDOMAIN, sub, confidence=0.75,
                                  tags=["ct-log"])
            ctx.link(target, ent, "has_subdomain")

        ctx.set_data("subdomains", sorted(names))
        ctx.set_data("certificate_count", len(certs))
        ctx.add_evidence(
            "certificate_transparency",
            f"{len(names)} subdomains across {len(certs)} certs ({len(issuers)} issuers)",
            entity=target, url=_CRTSH.format(domain=target.value),
        )
