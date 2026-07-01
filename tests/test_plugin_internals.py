"""Cover the real network helpers in PluginContext against a local server, plus
the rate limiter, exec-plugin gating, and the username parsers."""
from __future__ import annotations

import asyncio
import json
import threading

import pytest

from osint.api.server import make_server
from osint.core import Cache, Settings, all_plugins
from osint.core.errors import PermissionDenied
from osint.core.plugin import PluginContext, Response
from osint.core.ratelimit import PluginLimiter, TokenBucket
from osint.core.types import Entity, RateLimit


def _ctx(settings, tmp_path, meta=None):
    meta = meta or all_plugins()["dns"].meta
    return PluginContext(Entity("domain", "x"), settings,
                         Cache(tmp_path, settings.cache_ttl),
                         PluginLimiter(RateLimit()), meta)


def test_http_get_against_local_server(tmp_path):
    httpd = make_server("127.0.0.1", 0, Settings(offline=True, home=tmp_path))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    try:
        ctx = _ctx(Settings(offline=False, home=tmp_path, cache_ttl=60), tmp_path)

        async def go():
            r1 = await ctx.http_get(f"http://127.0.0.1:{port}/health",
                                    record_evidence=True)
            assert r1.status == 200 and r1.json()["status"] == "ok"
            assert r1.from_cache is False
            r2 = await ctx.http_get(f"http://127.0.0.1:{port}/health")
            assert r2.from_cache is True          # served from cache
            data = await ctx.http_json(f"http://127.0.0.1:{port}/plugins")
            assert "plugins" in data
        asyncio.run(go())
        assert any(e.kind == "http_response" for e in ctx.result.evidence)
    finally:
        httpd.shutdown()


def test_http_get_offline_denied(tmp_path):
    ctx = _ctx(Settings(offline=True, home=tmp_path, cache_ttl=0), tmp_path)
    with pytest.raises(PermissionDenied):
        asyncio.run(ctx.http_get("http://127.0.0.1:1/health"))


def test_http_get_bad_host_raises_plugin_error(tmp_path):
    from osint.core.errors import PluginError
    ctx = _ctx(Settings(offline=False, home=tmp_path, cache_ttl=0), tmp_path)
    with pytest.raises(PluginError):
        asyncio.run(ctx.http_get("http://nonexistent.invalid.tld./x"))


def test_resolve_helpers(tmp_path):
    ctx = _ctx(Settings(offline=False, home=tmp_path, cache_ttl=0), tmp_path)
    ips = asyncio.run(ctx.resolve_a("localhost"))
    assert isinstance(ips, list)
    ptr = asyncio.run(ctx.resolve_ptr("127.0.0.1"))
    assert ptr is None or isinstance(ptr, str)


def test_token_bucket_limits():
    async def go():
        tb = TokenBucket(rate_per_sec=1000, capacity=2)
        for _ in range(5):
            await tb.acquire()  # should not hang
        unlimited = TokenBucket(rate_per_sec=0)
        await unlimited.acquire()
    asyncio.run(go())


def test_plugin_limiter_slot():
    async def go():
        lim = PluginLimiter(RateLimit(per_second=100, concurrency=2, burst=2))
        async with lim.slot():
            pass
    asyncio.run(go())


def test_exec_plugin_requires_permission(tmp_path):
    from osint.core.registry import load_manifest
    manifest = tmp_path / "plugin.json"
    manifest.write_text(json.dumps({
        "name": "needs_perm", "version": "1.0.0", "author": "t",
        "inputs": ["domain"], "command": ["true"]}))
    cls = load_manifest(manifest)
    ctx = _ctx(Settings(offline=False, home=tmp_path, cache_ttl=0,
                        allow_subprocess=False), tmp_path, meta=cls.meta)
    result = asyncio.run(cls()._execute(ctx))
    assert result.skipped and "subprocess" in result.skipped


def test_load_exec_plugins_directory(tmp_path):
    from osint.core.registry import load_exec_plugins
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "plugin.json").write_text(json.dumps({
        "name": "dir_exec", "version": "1.0.0", "author": "t",
        "inputs": ["domain"], "command": ["true"]}))
    loaded = load_exec_plugins(tmp_path)
    assert "dir_exec" in loaded


def _username_ctx(tmp_path):
    cls = all_plugins()["username_search"]
    return PluginContext(Entity("username", "octocat"),
                         Settings(offline=False, home=tmp_path, cache_ttl=0),
                         Cache(tmp_path, 0), PluginLimiter(cls.meta.rate_limit),
                         cls.meta)


def test_username_all_platforms(tmp_path):
    ctx = _username_ctx(tmp_path)

    fixtures = {
        "api.github.com": {"login": "octocat", "html_url": "https://github.com/octocat",
                           "name": "Octo", "bio": "loves open source code"},
        "gitlab.com": [{"web_url": "https://gitlab.com/octocat", "name": "Octo",
                        "bio": "loves open source code"}],
        "reddit.com": {"data": {"name": "octocat", "subreddit":
                       {"title": "Octo", "public_description": "open source code"}}},
        "hacker-news": {"id": "octocat", "about": "open source code"},
        "dev.to": {"username": "octocat", "name": "Octo", "summary": "open source code"},
        "keybase.io": {"them": [{"profile": {"full_name": "Octo",
                       "bio": "open source code"}}]},
    }

    async def fake_get(url, **kw):
        for needle, payload in fixtures.items():
            if needle in url:
                return Response(url, 200, {}, json.dumps(payload))
        return Response(url, 404, {}, "")

    ctx.http_get = fake_get
    asyncio.run(all_plugins()["username_search"]().run(ctx.target, ctx))
    platforms = set(ctx.result.data["platforms"])
    assert {"github", "gitlab", "reddit", "hackernews", "devto", "keybase"} <= platforms
    assert any(e.kind == "bio_match" for e in ctx.result.evidence)


def test_compare_bios_and_avatars():
    from osint.plugins.username_search import compare_avatars, compare_bios
    assert compare_bios("open source code", "open source code") == 1.0
    assert compare_bios("", "x") == 0.0
    assert 0 < compare_bios("loves open source", "open source rocks") < 1
    assert compare_avatars("a.png", "b.png") is None  # Pillow not installed
