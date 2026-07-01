"""DNS resolution via DNS-over-HTTPS.

Using DoH (dns.google) means we get A/AAAA/MX/NS/TXT/CNAME/SOA records with only
the standard library — no ``dnspython`` dependency — and the query rides over
HTTPS to a third-party resolver rather than touching the target. Falls back to
the stdlib resolver for A records if DoH is unavailable.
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

_DOH = "https://dns.google/resolve"
_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]


class DnsPlugin(BasePlugin):
    meta = PluginMeta(
        name="dns",
        version="1.0.0",
        author="osint-platform",
        description="Resolve A/AAAA/MX/NS/TXT/CNAME/SOA/CAA records over DNS-over-HTTPS.",
        category="dns",
        inputs=[IOType(EntityType.DOMAIN), IOType(EntityType.SUBDOMAIN)],
        outputs=[IOType(EntityType.IP), IOType(EntityType.DOMAIN)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=10, concurrency=8),
        passive=True,
        tags=["dns", "passive"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        host = target.value
        records: dict[str, list[str]] = {}
        for rtype in _RECORD_TYPES:
            answers = await self._query(ctx, host, rtype)
            if answers:
                records[rtype] = answers
            for data in answers:
                self._emit(ctx, target, rtype, data)

        if not records:  # DoH gave nothing — try the stdlib resolver for A
            for ip in await ctx.resolve_a(host):
                records.setdefault("A", []).append(ip)
                ent = ctx.emit_entity(EntityType.IP, ip, confidence=0.85)
                ctx.link(target, ent, "resolves_to")

        ctx.set_data("records", records)
        ctx.add_evidence(
            "dns", f"{sum(len(v) for v in records.values())} records for {host}",
            entity=target,
        )

    async def _query(self, ctx: PluginContext, host: str, rtype: str) -> list[str]:
        try:
            data = await ctx.http_json(f"{_DOH}?name={host}&type={rtype}")
        except Exception:  # noqa: BLE001 - resolver hiccup shouldn't abort the run
            return []
        return [a["data"].strip() for a in data.get("Answer", [])
                if a.get("type") and "data" in a]

    def _emit(self, ctx: PluginContext, target: Entity, rtype: str, data: str) -> None:
        if rtype in ("A", "AAAA"):
            ip = ctx.emit_entity(EntityType.IP, data, confidence=0.85,
                                 record=rtype)
            ctx.link(target, ip, "resolves_to")
        elif rtype == "MX":
            host = data.split()[-1].rstrip(".")
            mx = ctx.emit_entity(EntityType.DOMAIN, host, confidence=0.7,
                                 role="mail_server")
            ctx.link(target, mx, "mail_handled_by")
        elif rtype == "NS":
            ns = ctx.emit_entity(EntityType.DOMAIN, data.rstrip("."),
                                 confidence=0.7, role="nameserver")
            ctx.link(target, ns, "delegated_to")
        elif rtype == "CNAME":
            cn = ctx.emit_entity(EntityType.DOMAIN, data.rstrip("."),
                                 confidence=0.7)
            ctx.link(target, cn, "aliases")
        elif rtype == "TXT":
            ctx.add_evidence("dns_txt", data[:300], entity=target)
