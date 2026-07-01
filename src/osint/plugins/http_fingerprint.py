"""Website fingerprinting from a single page fetch.

Inspects HTTP response headers and HTML for signatures of frontend/backend
frameworks, CMSs, CDNs, WAFs, analytics and JS libraries, and grades the site's
security headers.

NOTE ON POSTURE: unlike the DNS/crt.sh/RDAP/Wayback plugins (which query third
parties), this plugin makes **one direct GET to the target's own homepage** —
the same request any browser makes. That is still passive OSINT, but it is the
only built-in default plugin that contacts the target, so it's tagged
``touches-target`` for transparency.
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

# (label, category, header-name-or-None, regex-against-header-or-body)
_HEADER_SIGS = [
    ("Cloudflare", "cdn", "server", r"cloudflare"),
    ("Cloudflare", "cdn", "cf-ray", r"."),
    ("Fastly", "cdn", "x-served-by", r"cache-"),
    ("Akamai", "cdn", "x-akamai-transformed", r"."),
    ("Amazon CloudFront", "cdn", "via", r"cloudfront"),
    ("Vercel", "hosting", "server", r"vercel"),
    ("Netlify", "hosting", "server", r"netlify"),
    ("GitHub Pages", "hosting", "server", r"github\.com|github pages"),
    ("nginx", "server", "server", r"nginx"),
    ("Apache", "server", "server", r"apache"),
    ("Microsoft IIS", "server", "server", r"iis|microsoft"),
    ("Express", "backend", "x-powered-by", r"express"),
    ("PHP", "backend", "x-powered-by", r"php"),
    ("ASP.NET", "backend", "x-powered-by", r"asp\.net"),
    ("AWS WAF", "waf", "x-amzn-waf-action", r"."),
    ("Cloudflare WAF", "waf", "cf-mitigated", r"."),
    ("Sucuri", "waf", "x-sucuri-id", r"."),
    ("Varnish", "cache", "x-varnish", r"."),
]

_BODY_SIGS = [
    ("WordPress", "cms", r"wp-content|wp-includes|/wp-json"),
    ("Drupal", "cms", r"Drupal\.settings|/sites/default/files"),
    ("Joomla", "cms", r"/media/jui/|Joomla!"),
    ("Shopify", "cms", r"cdn\.shopify\.com|Shopify\."),
    ("React", "frontend", r"data-reactroot|react\.production\.min\.js|__REACT"),
    ("Next.js", "frontend", r"/_next/static|__NEXT_DATA__"),
    ("Vue.js", "frontend", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?\.min\.js"),
    ("Angular", "frontend", r"ng-version|angular(?:\.min)?\.js"),
    ("Svelte", "frontend", r"svelte-[0-9a-z]+"),
    ("jQuery", "javascript", r"jquery(?:-\d|\.min)?\.js"),
    ("Bootstrap", "frontend", r"bootstrap(?:\.min)?\.(?:css|js)"),
    ("Tailwind CSS", "frontend", r"tailwind"),
    ("Google Analytics", "analytics", r"google-analytics\.com|gtag\(|GoogleAnalytics"),
    ("Google Tag Manager", "analytics", r"googletagmanager\.com"),
    ("Segment", "analytics", r"cdn\.segment\.com"),
    ("Cloudflare Turnstile", "security", r"challenges\.cloudflare\.com/turnstile"),
]

_SECURITY_HEADERS = [
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy",
]


class HttpFingerprintPlugin(BasePlugin):
    meta = PluginMeta(
        name="http_fingerprint",
        version="1.0.0",
        author="osint-platform",
        description="Identify frontend/backend frameworks, CMS, CDN, WAF, "
                    "analytics & JS libraries; grade security headers.",
        category="technologies",
        inputs=[IOType(EntityType.DOMAIN), IOType(EntityType.URL),
                IOType(EntityType.SUBDOMAIN)],
        outputs=[IOType(EntityType.TECHNOLOGY)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=2, concurrency=4),
        passive=True,
        tags=["technologies", "fingerprint", "touches-target"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        url = target.value
        if not re.match(r"^https?://", url):
            url = f"https://{url}"
        try:
            resp = await ctx.http_get(url, record_evidence=True, cache_ttl=3_600)
        except Exception as e:  # noqa: BLE001
            ctx.log(f"fetch failed: {e}", "warn")
            return

        headers = resp.headers
        body = resp.text[:200_000]  # cap body inspection
        detected: dict[str, str] = {}

        for label, category, header, pattern in _HEADER_SIGS:
            hay = headers.get(header, "") if header else ""
            if hay and re.search(pattern, hay, re.I):
                detected[label] = category
        for label, category, pattern in _BODY_SIGS:
            if re.search(pattern, body, re.I):
                detected[label] = category

        for label, category in detected.items():
            tech = ctx.emit_entity(EntityType.TECHNOLOGY, label, confidence=0.7,
                                   category=category)
            ctx.link(target, tech, "uses", category=category)

        present = [h for h in _SECURITY_HEADERS if h in headers]
        missing = [h for h in _SECURITY_HEADERS if h not in headers]
        grade = self._grade(len(present))
        ctx.set_data("security_headers", {
            "present": present, "missing": missing, "grade": grade,
        })
        ctx.set_data("technologies", detected)
        ctx.set_data("response", {
            "status": resp.status,
            "server": headers.get("server", ""),
            "final_url": resp.url,
        })
        ctx.add_evidence(
            "fingerprint",
            f"{len(detected)} technologies; security headers grade {grade} "
            f"({len(present)}/{len(_SECURITY_HEADERS)})",
            entity=target, url=resp.url,
        )

    @staticmethod
    def _grade(present: int) -> str:
        return ["F", "E", "D", "C", "B", "A", "A+"][min(present, 6)]
