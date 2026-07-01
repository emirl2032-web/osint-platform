"""VirusTotal reputation lookup (passive, needs an API key).

Looks up a file hash, domain, IP or URL via the VirusTotal v3 API and emits a
reputation summary (how many engines flagged it) plus related indicators. Set
``VT_API_KEY`` (env) or in config ``secrets``. No key → skipped.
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

_BASE = "https://www.virustotal.com/api/v3"
_PATHS = {
    EntityType.HASH: "files/{v}",
    EntityType.DOMAIN: "domains/{v}",
    EntityType.IP: "ip_addresses/{v}",
}


class VirusTotalPlugin(BasePlugin):
    meta = PluginMeta(
        name="virustotal",
        version="1.0.0",
        author="osint-platform",
        description="VirusTotal reputation for a hash, domain or IP.",
        category="threat-intel",
        inputs=[IOType(EntityType.HASH), IOType(EntityType.DOMAIN),
                IOType(EntityType.IP)],
        outputs=[IOType(EntityType.VULNERABILITY)],
        permissions=[Permission.NETWORK, Permission.CREDENTIALS],
        rate_limit=RateLimit(per_minute=4, concurrency=1),   # free tier: 4/min
        passive=True,
        tags=["threat-intel", "virustotal", "passive", "api-key"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        key = ctx.secret("VT_API_KEY")
        if not key:
            ctx.log("no VT_API_KEY configured — skipping", "warn")
            return
        path = _PATHS.get(target.type)
        if not path:
            return
        url = f"{_BASE}/{path.format(v=target.value)}"
        try:
            data = await ctx.http_json(url, headers={"x-apikey": key},
                                       cache_ttl=3_600)
        except Exception as e:  # noqa: BLE001
            ctx.log(f"VirusTotal lookup failed: {e}", "warn")
            return

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        verdict = ("malicious" if malicious >= 3 else
                   "suspicious" if malicious or suspicious else "clean")
        target.attrs.update({
            "vt_malicious": malicious, "vt_total": total, "vt_verdict": verdict,
            "vt_reputation": attrs.get("reputation"),
        })
        if verdict != "clean":
            v = ctx.emit_entity(
                EntityType.VULNERABILITY,
                f"VT:{verdict}:{target.value}", confidence=0.7,
                detections=malicious, engines=total,
            )
            ctx.link(target, v, "flagged_by_virustotal")
        ctx.set_data("virustotal", {
            "verdict": verdict, "malicious": malicious, "suspicious": suspicious,
            "total_engines": total, "reputation": attrs.get("reputation"),
        })
        ctx.add_evidence(
            "virustotal",
            f"{verdict}: {malicious}/{total} engines flagged {target.value}",
            entity=target,
            url=f"https://www.virustotal.com/gui/search/{target.value}",
        )
