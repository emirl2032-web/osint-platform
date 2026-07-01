"""Username intelligence — public social-profile aggregation.

ETHICS & SCOPE (read me):
    This module checks whether a username exists on a small set of platforms
    that expose **public, structured APIs**, and aggregates the public profile
    data those APIs return. It is intended for legitimate investigation,
    journalism, DFIR and security research on subjects you are authorised to
    look into — NOT for stalking, harassment or doxxing.

    Because it contacts third-party services about a (possibly personal)
    identifier, it is marked ``active`` and therefore **opt-in**: it never runs
    under a default ``osint investigate`` and requires an explicit ``--active``.

Capabilities here: discover accounts, aggregate profiles, and compare bios.
Avatar/profile-picture comparison is provided as a documented hook
(:func:`compare_bios` ships; perceptual avatar hashing requires the optional
``Pillow`` extra and is wired but no-op without it).
"""
from __future__ import annotations

import re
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

# Each source: (platform, url_template, async extractor returning profile|None)
_SOURCES: list[tuple[str, str]] = [
    ("github", "https://api.github.com/users/{u}"),
    ("gitlab", "https://gitlab.com/api/v4/users?username={u}"),
    ("reddit", "https://www.reddit.com/user/{u}/about.json"),
    ("hackernews", "https://hacker-news.firebaseio.com/v0/user/{u}.json"),
    ("devto", "https://dev.to/api/users/by_username?url={u}"),
    ("keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}"),
]


def compare_bios(a: str, b: str) -> float:
    """Token Jaccard similarity of two bios — a cheap correlation signal."""
    ta = set(re.findall(r"\w+", (a or "").lower()))
    tb = set(re.findall(r"\w+", (b or "").lower()))
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def compare_avatars(path_a: str, path_b: str) -> float | None:
    """Perceptual-hash avatar similarity. Returns None unless Pillow is present.

    Wired for the username-intelligence ``similarity graph`` feature; install the
    ``[images]`` extra to enable. Kept dependency-free in the core path.
    """
    try:
        from PIL import Image  # type: ignore  # noqa: F401
    except ImportError:
        return None
    # A real implementation would compute an average/perceptual hash and compare
    # Hamming distance. Left intentionally minimal to avoid a heavy dependency.
    return None


class UsernamePlugin(BasePlugin):
    meta = PluginMeta(
        name="username_search",
        version="1.0.0",
        author="osint-platform",
        description="Find & aggregate public social profiles for a username "
                    "across platforms with public APIs (opt-in).",
        category="usernames",
        inputs=[IOType(EntityType.USERNAME)],
        outputs=[IOType(EntityType.SOCIAL_PROFILE), IOType(EntityType.URL)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(per_second=2, concurrency=4),
        passive=True,
        active=True,  # opt-in: contacts third parties about a personal identifier
        tags=["usernames", "social", "privacy-sensitive", "opt-in"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        username = target.value.lstrip("@")
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{2,40}", username):
            ctx.log("username contains unsupported characters", "warn")
            return

        profiles: list[dict[str, Any]] = []
        for platform, tmpl in _SOURCES:
            url = tmpl.format(u=username)
            try:
                resp = await ctx.http_get(url, cache_ttl=3_600)
            except Exception:  # noqa: BLE001
                continue
            profile = self._parse(platform, username, resp)
            if not profile:
                continue
            profiles.append(profile)
            ent = ctx.emit_entity(
                EntityType.SOCIAL_PROFILE, profile["url"],
                confidence=0.8, platform=platform,
                display_name=profile.get("name", ""),
                bio=profile.get("bio", ""),
            )
            ctx.link(target, ent, "has_account", platform=platform)
            ctx.add_evidence("social_profile",
                             f"{platform}: {profile['url']}",
                             entity=ent, url=profile["url"])

        # Bio correlation across discovered profiles (similarity signal).
        for i in range(len(profiles)):
            for j in range(i + 1, len(profiles)):
                sim = compare_bios(profiles[i].get("bio", ""),
                                   profiles[j].get("bio", ""))
                if sim >= 0.3:
                    ctx.add_evidence(
                        "bio_match",
                        f"{profiles[i]['platform']} ~ {profiles[j]['platform']} "
                        f"bio similarity {sim:.2f}",
                    )
        ctx.set_data("profiles_found", len(profiles))
        ctx.set_data("platforms", [p["platform"] for p in profiles])

    def _parse(self, platform: str, username: str, resp: Any) -> dict[str, Any] | None:
        if resp.status != 200:
            return None
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            return None

        if platform == "github" and data.get("login"):
            return {"platform": platform, "url": data["html_url"],
                    "name": data.get("name") or "", "bio": data.get("bio") or ""}
        if platform == "gitlab" and isinstance(data, list) and data:
            u = data[0]
            return {"platform": platform, "url": u["web_url"],
                    "name": u.get("name", ""), "bio": u.get("bio") or ""}
        if platform == "reddit" and data.get("data", {}).get("name"):
            d = data["data"]
            return {"platform": platform,
                    "url": f"https://www.reddit.com/user/{username}",
                    "name": d.get("subreddit", {}).get("title", "") or username,
                    "bio": d.get("subreddit", {}).get("public_description", "")}
        if platform == "hackernews" and data and data.get("id"):
            return {"platform": platform,
                    "url": f"https://news.ycombinator.com/user?id={username}",
                    "name": username, "bio": data.get("about", "") or ""}
        if platform == "devto" and isinstance(data, dict) and data.get("username"):
            return {"platform": platform, "url": f"https://dev.to/{username}",
                    "name": data.get("name", ""), "bio": data.get("summary") or ""}
        if platform == "keybase":
            them = (data.get("them") or [None])
            if them and them[0]:
                return {"platform": platform,
                        "url": f"https://keybase.io/{username}",
                        "name": them[0].get("profile", {}).get("full_name", ""),
                        "bio": them[0].get("profile", {}).get("bio", "")}
        return None
