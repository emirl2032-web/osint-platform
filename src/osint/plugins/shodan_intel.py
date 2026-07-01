"""Shodan threat-intelligence lookup (passive, needs an API key).

Queries Shodan's host API for an IP and emits open ports, services, org/ISP,
hostnames and known CVEs. Set a key with ``SHODAN_API_KEY`` (env) or in
``~/.osint/config.json`` under ``secrets``. No key → the plugin is skipped.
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

_HOST = "https://api.shodan.io/shodan/host/{ip}?key={key}"


class ShodanPlugin(BasePlugin):
    meta = PluginMeta(
        name="shodan",
        version="1.0.0",
        author="osint-platform",
        description="Shodan host lookup: ports, services, org, hostnames, CVEs.",
        category="threat-intel",
        inputs=[IOType(EntityType.IP)],
        outputs=[IOType(EntityType.PORT), IOType(EntityType.SERVICE),
                 IOType(EntityType.CVE), IOType(EntityType.ORG)],
        permissions=[Permission.NETWORK, Permission.CREDENTIALS],
        rate_limit=RateLimit(per_second=1, concurrency=2),
        passive=True,
        config_schema={"api_key_env": {"type": "str", "default": "SHODAN_API_KEY"}},
        tags=["threat-intel", "shodan", "passive", "api-key"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        key = ctx.secret("SHODAN_API_KEY")
        if not key:
            ctx.log("no SHODAN_API_KEY configured — skipping", "warn")
            return
        try:
            data = await ctx.http_json(_HOST.format(ip=target.value, key=key),
                                       cache_ttl=3_600)
        except Exception as e:  # noqa: BLE001
            ctx.log(f"Shodan lookup failed: {e}", "warn")
            return

        if data.get("org"):
            org = ctx.emit_entity(EntityType.ORG, data["org"], confidence=0.8,
                                  role="hosting")
            ctx.link(target, org, "hosted_by")
        for host in data.get("hostnames", []):
            d = ctx.emit_entity(EntityType.DOMAIN, host, confidence=0.7)
            ctx.link(target, d, "resolves_from")
        for port in data.get("ports", []):
            p = ctx.emit_entity(EntityType.PORT, f"{target.value}:{port}",
                                confidence=0.85, number=port)
            ctx.link(target, p, "has_open_port")
        for cve in (data.get("vulns") or []):
            v = ctx.emit_entity(EntityType.CVE, cve.upper(), confidence=0.7)
            ctx.link(target, v, "potentially_vulnerable_to")
        ctx.set_data("shodan", {
            "org": data.get("org"), "os": data.get("os"),
            "ports": data.get("ports", []),
            "vulns": list(data.get("vulns") or []),
            "country": data.get("country_name"),
        })
        ctx.add_evidence(
            "shodan",
            f"{len(data.get('ports', []))} ports, "
            f"{len(data.get('vulns') or [])} CVEs · {data.get('org', '?')}",
            entity=target, url=f"https://www.shodan.io/host/{target.value}",
        )
