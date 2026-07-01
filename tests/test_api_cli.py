"""API route logic and CLI smoke tests — no sockets, no network."""
from __future__ import annotations

from osint.api.server import App, _match
from osint.cli.main import build_parser, main
from osint.core import Settings


def _app(tmp_path) -> App:
    return App(Settings(offline=True, home=tmp_path, cache_ttl=0))


def test_route_matcher():
    routes = {("GET", "/plugins/{name}"): lambda *a: None}
    handler, params = _match("/plugins/dns", routes, "GET")
    assert handler is not None and params == {"name": "dns"}
    handler, _ = _match("/plugins/dns", routes, "POST")
    assert handler is None


def test_app_list_plugins(tmp_path):
    app = _app(tmp_path)
    out = app.list_plugins(None, {}, {})
    assert len(out["plugins"]) >= 7


def test_app_investigate_and_persist(tmp_path):
    app = _app(tmp_path)
    out = app.investigate(None, {}, {"target": "1.2.3.4 evil[.]com",
                                     "type": "text", "save": True})
    assert "investigation_id" in out
    assert out["stats"]["entities"] >= 2
    listed = app.list_investigations(None, {"limit": 10, "offset": 0}, {})
    assert listed["total"] == 1


def test_app_search(tmp_path):
    app = _app(tmp_path)
    app.investigate(None, {}, {"target": "acme.com host", "type": "text", "save": True})
    hits = app.search(None, {}, {"query": "acme"})
    assert "hits" in hits


def test_cli_parser_builds():
    p = build_parser()
    args = p.parse_args(["investigate", "example.com", "--offline"])
    assert args.target == "example.com" and args.offline is True


def test_cli_plugins_returns_zero(capsys):
    assert main(["plugins"]) == 0
    assert "installed" in capsys.readouterr().out


def test_cli_workflow_templates(capsys):
    assert main(["workflow", "templates"]) == 0
    assert "domain-recon" in capsys.readouterr().out


def test_cli_completions(capsys):
    assert main(["completions", "zsh"]) == 0
    assert "compdef" in capsys.readouterr().out
