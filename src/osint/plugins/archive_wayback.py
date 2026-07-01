"""Internet Archive (Wayback Machine) toolkit.

Passive historical intelligence: snapshot inventory via the CDX API, first/last
seen, status-code history, and pointers to archived captures for diffing or
recovering deleted pages. All queries hit archive.org, never the live target.
"""
from __future__ import annotations

from collections import Counter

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

_CDX = ("http://web.archive.org/cdx/search/cdx?url={url}&output=json"
        "&fl=timestamp,original,statuscode,mimetype,digest&collapse=digest&limit={limit}")


class WaybackPlugin(BasePlugin):
    meta = PluginMeta(
        name="wayback",
        version="1.0.0",
        author="osint-platform",
        description="Inventory Wayback Machine snapshots; first/last seen, status "
                    "history, and capture URLs for diffing or recovering pages.",
        category="archive",
        inputs=[IOType(EntityType.DOMAIN), IOType(EntityType.URL),
                IOType(EntityType.SUBDOMAIN)],
        outputs=[IOType(EntityType.SNAPSHOT)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=1, concurrency=2),
        passive=True,
        config_schema={"limit": {"type": "int", "default": 200}},
        tags=["archive", "history", "passive"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        limit = int(ctx.config.get("limit", 200))
        url = target.value
        try:
            rows = await ctx.http_json(
                _CDX.format(url=url, limit=limit), cache_ttl=43_200
            )
        except Exception as e:  # noqa: BLE001
            ctx.log(f"wayback query failed: {e}", "warn")
            return
        if not rows or len(rows) < 2:
            ctx.add_evidence("wayback", f"No snapshots for {url}", entity=target)
            return

        header, *records = rows  # first row is the column header
        statuses: Counter[str] = Counter()
        first_ts = records[0][0]
        last_ts = records[-1][0]
        for _ts, _original, status, *_rest in records:
            statuses[status] += 1
        sample = records[: min(10, len(records))]
        for ts, original, status, *_rest in sample:
            snap_url = f"https://web.archive.org/web/{ts}/{original}"
            snap = ctx.emit_entity(
                EntityType.SNAPSHOT, snap_url, confidence=0.9,
                timestamp=ts, status=status,
            )
            ctx.link(target, snap, "archived_as")

        ctx.set_data("snapshots", {
            "count": len(records),
            "first": first_ts,
            "last": last_ts,
            "status_codes": dict(statuses),
        })
        ctx.add_evidence(
            "wayback",
            f"{len(records)} snapshots from {first_ts} to {last_ts}",
            entity=target, url=f"https://web.archive.org/web/*/{url}",
        )
