"""Domain registration data via RDAP (the modern, structured successor to WHOIS).

RDAP returns clean JSON, so there's no fragile port-43 text parsing. We extract
registrar, key dates, status and nameservers, and record the raw response as
evidence for traceability.
"""
from __future__ import annotations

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

_RDAP = "https://rdap.org/domain/"


class WhoisPlugin(BasePlugin):
    meta = PluginMeta(
        name="whois",
        version="1.0.0",
        author="osint-platform",
        description="Registration data (registrar, dates, status, nameservers) "
                    "via RDAP.",
        category="whois",
        inputs=[IOType(EntityType.DOMAIN)],
        outputs=[IOType(EntityType.ORG), IOType(EntityType.DOMAIN)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=2, concurrency=2),
        passive=True,
        tags=["whois", "rdap", "passive"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        try:
            data = await ctx.http_json(f"{_RDAP}{target.value}", cache_ttl=86_400)
        except Exception as e:  # noqa: BLE001
            ctx.log(f"RDAP lookup failed: {e}", "warn")
            return

        events = {e.get("eventAction"): e.get("eventDate")
                  for e in data.get("events", [])}
        registrar = self._registrar(data)
        summary = {
            "registrar": registrar,
            "registered": events.get("registration"),
            "expires": events.get("expiration"),
            "updated": events.get("last changed"),
            "status": data.get("status", []),
        }
        target.attrs.update({k: v for k, v in summary.items() if v})
        ctx.set_data("whois", summary)
        ctx.add_evidence("rdap", f"RDAP record for {target.value}",
                         entity=target, url=f"{_RDAP}{target.value}", raw=summary)

        if registrar:
            org = ctx.emit_entity(EntityType.ORG, registrar, confidence=0.8,
                                  role="registrar")
            ctx.link(target, org, "registered_via")

        for ns in data.get("nameservers", []):
            name = (ns.get("ldhName") or "").lower().rstrip(".")
            if name:
                d = ctx.emit_entity(EntityType.DOMAIN, name, confidence=0.7,
                                    role="nameserver")
                ctx.link(target, d, "delegated_to")

    @staticmethod
    def _registrar(data: dict[str, Any]) -> str:
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                for item in ent.get("vcardArray", [[], []])[1]:
                    if item and item[0] == "fn":
                        return item[3]
        return ""
