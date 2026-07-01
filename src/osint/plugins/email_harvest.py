"""Email & host harvesting for a domain (theHarvester-style, key-free).

Fetches a handful of the domain's own public pages (homepage, /contact, /about,
…) and extracts published email addresses and linked hostnames. Uses only
public pages the site serves to visitors — passive collection, but it does fetch
from the target, so it's tagged ``touches-target``. For deeper harvesting, pair
with the ``crtsh`` (subdomains) and ``shodan`` (key) plugins.
"""
from __future__ import annotations

import re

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

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PAGES = ["", "/contact", "/contact-us", "/about", "/about-us", "/team",
          "/imprint", "/privacy"]


class EmailHarvestPlugin(BasePlugin):
    meta = PluginMeta(
        name="email_harvest",
        version="1.0.0",
        author="osint-platform",
        description="Harvest published email addresses from a domain's public "
                    "pages (contact/about/etc.).",
        category="domains",
        inputs=[IOType(EntityType.DOMAIN)],
        outputs=[IOType(EntityType.EMAIL)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=3, concurrency=4),
        passive=True,
        config_schema={"pages": {"type": "list", "default": _PAGES}},
        tags=["domains", "email", "harvest", "touches-target"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        base = target.value
        pages = ctx.config.get("pages", _PAGES)
        found: dict[str, set[str]] = {}
        for path in pages:
            for scheme in ("https", "http"):
                url = f"{scheme}://{base}{path}"
                try:
                    resp = await ctx.http_get(url, cache_ttl=3_600)
                except Exception:  # noqa: BLE001
                    continue
                if resp.status >= 400:
                    continue
                for email in _EMAIL.findall(resp.text):
                    email = email.lower()
                    if email.endswith((".png", ".jpg", ".gif", ".webp", ".svg")):
                        continue
                    found.setdefault(email, set()).add(url)
                break  # https worked (or http fell through) — don't double-fetch

        internal, external = [], []
        for email in sorted(found):
            ent = ctx.emit_entity(EntityType.EMAIL, email, confidence=0.75,
                                  tags=["harvested"])
            ctx.link(target, ent, "publishes_email")
            (internal if email.split("@")[-1].endswith(base) else external
             ).append(email)
            ctx.add_evidence("email_harvest", f"found {email}",
                             entity=ent, url=sorted(found[email])[0])

        ctx.set_data("emails", {"internal": internal, "external": external,
                                "total": len(found)})
        ctx.add_evidence(
            "email_harvest",
            f"Harvested {len(found)} email(s) across {len(pages)} pages",
            entity=target,
        )
