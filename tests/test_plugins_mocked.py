"""Unit-test the network plugins by mocking the HTTP boundary.

Each plugin only touches the network through its :class:`PluginContext`, so we
swap ``ctx.http_json`` / ``ctx.http_get`` for canned fixtures and assert on the
entities/edges/evidence the plugin emits. This exercises the real parsing logic
with zero network access.
"""
from __future__ import annotations

import asyncio
import json

from osint.core import Cache, Settings, all_plugins, discover
from osint.core.plugin import PluginContext, Response
from osint.core.ratelimit import PluginLimiter
from osint.core.types import Entity

discover()


def make_ctx(plugin_name: str, target: Entity, tmp_path) -> PluginContext:
    cls = all_plugins()[plugin_name]
    settings = Settings(offline=False, home=tmp_path, cache_ttl=0,
                        allow_subprocess=True)
    return PluginContext(target, settings, Cache(tmp_path, 0),
                         PluginLimiter(cls.meta.rate_limit), cls.meta)


def run(plugin_name: str, ctx: PluginContext) -> None:
    cls = all_plugins()[plugin_name]
    asyncio.run(cls().run(ctx.target, ctx))


def _resp(url: str, status: int, body: str, headers=None) -> Response:
    return Response(url=url, status=status, headers=headers or {}, text=body)


# --------------------------------------------------------------------------- #
def test_dns(tmp_path):
    target = Entity("domain", "example.com")
    ctx = make_ctx("dns", target, tmp_path)

    async def fake_json(url, **kw):
        if "type=A" in url:
            return {"Answer": [{"type": 1, "data": "93.184.216.34"}]}
        if "type=MX" in url:
            return {"Answer": [{"type": 15, "data": "10 mail.example.com."}]}
        if "type=NS" in url:
            return {"Answer": [{"type": 2, "data": "a.iana-servers.net."}]}
        return {}

    ctx.http_json = fake_json
    run("dns", ctx)
    values = {e.value for e in ctx.result.entities}
    assert "93.184.216.34" in values
    assert "mail.example.com" in values
    assert "a.iana-servers.net" in values


def test_crtsh(tmp_path):
    target = Entity("domain", "example.com")
    ctx = make_ctx("crtsh", target, tmp_path)

    async def fake_json(url, **kw):
        return [{"issuer_name": "Let's Encrypt",
                 "name_value": "api.example.com\n*.example.com\nexample.com"}]

    ctx.http_json = fake_json
    run("crtsh", ctx)
    subs = {e.value for e in ctx.result.entities if e.type == "subdomain"}
    assert "api.example.com" in subs
    assert "example.com" not in subs  # the apex itself is excluded


def test_wayback(tmp_path):
    target = Entity("domain", "example.com")
    ctx = make_ctx("wayback", target, tmp_path)

    async def fake_json(url, **kw):
        return [["timestamp", "original", "statuscode", "mimetype", "digest"],
                ["20200101000000", "http://example.com/", "200", "text/html", "A"],
                ["20210101000000", "http://example.com/", "200", "text/html", "B"]]

    ctx.http_json = fake_json
    run("wayback", ctx)
    assert ctx.result.data["snapshots"]["count"] == 2
    assert ctx.result.data["snapshots"]["first"] == "20200101000000"


def test_whois(tmp_path):
    target = Entity("domain", "example.com")
    ctx = make_ctx("whois", target, tmp_path)

    async def fake_json(url, **kw):
        return {
            "events": [{"eventAction": "registration", "eventDate": "1995-08-14"}],
            "entities": [{"roles": ["registrar"], "vcardArray":
                          [[], [["version", {}, "text", "4.0"],
                                ["fn", {}, "text", "RegCo Inc"]]]}],
            "nameservers": [{"ldhName": "a.iana-servers.net"}],
            "status": ["active"],
        }

    ctx.http_json = fake_json
    run("whois", ctx)
    orgs = {e.value for e in ctx.result.entities if e.type == "org"}
    assert "RegCo Inc" in orgs
    assert target.attrs.get("registrar") == "RegCo Inc"


def test_http_fingerprint(tmp_path):
    target = Entity("domain", "example.com")
    ctx = make_ctx("http_fingerprint", target, tmp_path)

    async def fake_get(url, **kw):
        return _resp(url, 200,
                     "<html>wp-content react.production.min.js gtag(</html>",
                     headers={"server": "nginx", "x-powered-by": "Express",
                              "strict-transport-security": "max-age=1",
                              "content-security-policy": "default-src 'self'"})

    ctx.http_get = fake_get
    run("http_fingerprint", ctx)
    techs = {e.value for e in ctx.result.entities if e.type == "technology"}
    assert {"nginx", "Express", "WordPress", "React"} <= techs
    assert ctx.result.data["security_headers"]["grade"] in ("D", "C", "B", "A", "A+")


def test_username_search(tmp_path):
    target = Entity("username", "octocat")
    ctx = make_ctx("username_search", target, tmp_path)

    async def fake_get(url, **kw):
        if "api.github.com" in url:
            return _resp(url, 200, json.dumps({
                "login": "octocat", "html_url": "https://github.com/octocat",
                "name": "The Octocat", "bio": "I am a cat that codes"}))
        return _resp(url, 404, "")

    ctx.http_get = fake_get
    run("username_search", ctx)
    profiles = [e for e in ctx.result.entities if e.type == "social_profile"]
    assert any("github.com/octocat" in p.value for p in profiles)
    assert ctx.result.data["profiles_found"] == 1


def test_exec_plugin_roundtrip(tmp_path):
    """A polyglot plugin invoked as a subprocess speaking the JSON protocol."""
    import sys

    from osint.core.registry import load_manifest

    script = (
        "import sys, json; data = json.load(sys.stdin); "
        "print(json.dumps({'entities': [{'type': 'ip', 'value': '203.0.113.9'}], "
        "'data': {'echoed': data['target']['value']}}))"
    )
    manifest = tmp_path / "plugin.json"
    manifest.write_text(json.dumps({
        "name": "echo_exec", "version": "1.0.0", "author": "t",
        "inputs": ["domain"], "outputs": ["ip"],
        "command": [sys.executable, "-c", script],
    }))
    cls = load_manifest(manifest)
    target = Entity("domain", "example.com")
    ctx = make_ctx("echo_exec", target, tmp_path)
    asyncio.run(cls().run(target, ctx))
    assert any(e.value == "203.0.113.9" for e in ctx.result.entities)
    assert ctx.result.data["echoed"] == "example.com"
