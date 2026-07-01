"""Additional targeted tests to exercise remaining branches."""
from __future__ import annotations

import asyncio
import json
import threading
import urllib.error

import pytest

from osint.api.server import make_server
from osint.cli.main import main
from osint.core import Cache, Settings, _miniyaml, all_plugins
from osint.core.plugin import PluginContext
from osint.core.ratelimit import PluginLimiter
from osint.core.types import Entity, RateLimit
from osint.sdk import RemoteClient


# --------------------------------------------------------------------------- #
# DNS: CNAME/TXT branches and the stdlib fallback path
# --------------------------------------------------------------------------- #
def _dns_ctx(tmp_path):
    cls = all_plugins()["dns"]
    return PluginContext(Entity("domain", "example.com"),
                         Settings(offline=False, home=tmp_path, cache_ttl=0),
                         Cache(tmp_path, 0), PluginLimiter(RateLimit()), cls.meta)


def test_dns_cname_txt(tmp_path):
    ctx = _dns_ctx(tmp_path)

    async def fake_json(url, **kw):
        if "type=CNAME" in url:
            return {"Answer": [{"type": 5, "data": "cdn.example.net."}]}
        if "type=TXT" in url:
            return {"Answer": [{"type": 16, "data": "v=spf1 include:_spf"}]}
        return {}

    ctx.http_json = fake_json
    asyncio.run(all_plugins()["dns"]().run(ctx.target, ctx))
    assert any(e.value == "cdn.example.net" for e in ctx.result.entities)
    assert any(e.kind == "dns_txt" for e in ctx.result.evidence)


def test_dns_fallback_resolver(tmp_path):
    ctx = _dns_ctx(tmp_path)

    async def empty_json(url, **kw):
        return {}

    async def fake_resolve(host):
        return ["198.51.100.7"]

    ctx.http_json = empty_json
    ctx.resolve_a = fake_resolve
    asyncio.run(all_plugins()["dns"]().run(ctx.target, ctx))
    assert any(e.value == "198.51.100.7" for e in ctx.result.entities)


# --------------------------------------------------------------------------- #
# mini-yaml edge cases
# --------------------------------------------------------------------------- #
def test_miniyaml_inline_map_and_list():
    assert _miniyaml.loads("m: {a: 1, b: 2}") == {"m": {"a": 1, "b": 2}}
    assert _miniyaml.loads("x: []") == {"x": []}
    assert _miniyaml.loads("- a\n- b\n- 3") == ["a", "b", 3]


def test_miniyaml_quoted_colon_and_floats():
    assert _miniyaml.loads('k: "a: b"') == {"k": "a: b"}
    assert _miniyaml.loads("pi: 3.14\nflag: false") == {"pi": 3.14, "flag": False}


def test_miniyaml_empty():
    assert _miniyaml.loads("") is None
    assert _miniyaml.loads("# only a comment\n") is None


# --------------------------------------------------------------------------- #
# CLI: remaining commands offline
# --------------------------------------------------------------------------- #
def test_cli_workflow_run(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_HOME", str(tmp_path))
    assert main(["workflow", "run", "ioc-triage", "1.2.3.4 evil[.]com",
                 "--offline"]) == 0
    assert "steps" in capsys.readouterr().out


def test_cli_archive_offline(capsys):
    assert main(["archive", "example.com", "--offline"]) == 0


def test_cli_ioc_json(capsys, tmp_path):
    f = tmp_path / "i.txt"
    f.write_text("1.2.3.4 evil[.]com")
    assert main(["ioc", str(f), "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["stats"]["entities"] >= 1


def test_cli_investigate_json_stdout(capsys):
    assert main(["investigate", "1.2.3.4 bad[.]com", "--type", "text",
                 "--offline", "-f", "json"]) == 0
    assert "stats" in capsys.readouterr().out


def test_cli_report_md(capsys, tmp_path):
    run = tmp_path / "r.json"
    main(["investigate", "evil[.]com", "--type", "text", "--offline", "-o", str(run)])
    capsys.readouterr()
    assert main(["report", str(run), "-f", "md"]) == 0
    assert "# OSINT" in capsys.readouterr().out


def test_cli_bad_command_returns_error(capsys):
    with pytest.raises(SystemExit):
        main(["investigate"])


# --------------------------------------------------------------------------- #
# API: 404s, templates, investigation fetch
# --------------------------------------------------------------------------- #
def test_api_branches(tmp_path):
    httpd = make_server("127.0.0.1", 0, Settings(offline=True, home=tmp_path, cache_ttl=0))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    try:
        api = RemoteClient(f"http://127.0.0.1:{port}")
        assert "templates" in api._request("GET", "/workflows/templates")
        with pytest.raises(urllib.error.HTTPError):
            api._request("GET", "/plugins/ghost")
        with pytest.raises(urllib.error.HTTPError):
            api._request("GET", "/investigations/ghost")
        saved = api.investigate("acme.com 1.1.1.1", type="text", save=True)
        fetched = api.investigation(saved["investigation_id"])
        assert "graph" in fetched
    finally:
        httpd.shutdown()
