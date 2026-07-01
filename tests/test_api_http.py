"""End-to-end HTTP test: a real stdlib server in a thread, driven by the SDK's
RemoteClient. Covers routing, auth, JSON I/O and the HTTP client."""
from __future__ import annotations

import threading
import urllib.error

import pytest

from osint.api.server import make_server
from osint.core import Settings
from osint.sdk import RemoteClient


def _serve(settings):
    httpd = make_server("127.0.0.1", 0, settings)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    return httpd, port


def test_open_api_flow(tmp_path):
    httpd, port = _serve(Settings(offline=True, home=tmp_path, cache_ttl=0))
    try:
        api = RemoteClient(f"http://127.0.0.1:{port}")
        assert api.health()["status"] == "ok"
        assert len(api.plugins()) >= 7
        res = api.investigate("1.2.3.4 and evil[.]com", type="text", save=True)
        assert res["stats"]["entities"] >= 2
        assert api.investigations()["total"] == 1
        assert "hits" in api.search("evil")
        wf = api.run_workflow("ioc-triage", "9.9.9.9 host bad[.]com")
        assert wf["stats"]["entities"] >= 2
    finally:
        httpd.shutdown()


def test_api_key_enforced(tmp_path):
    settings = Settings(offline=True, home=tmp_path, cache_ttl=0,
                        secrets={"OSINT_API_KEY": "s3cret"})
    httpd, port = _serve(settings)
    try:
        nokey = RemoteClient(f"http://127.0.0.1:{port}")
        with pytest.raises(urllib.error.HTTPError) as exc:
            nokey.investigate("x", type="text")
        assert exc.value.code == 401
        withkey = RemoteClient(f"http://127.0.0.1:{port}", api_key="s3cret")
        assert withkey.investigate("1.2.3.4", type="text")["stats"]["entities"] >= 1
    finally:
        httpd.shutdown()


def test_404(tmp_path):
    httpd, port = _serve(Settings(offline=True, home=tmp_path, cache_ttl=0))
    try:
        api = RemoteClient(f"http://127.0.0.1:{port}")
        with pytest.raises(urllib.error.HTTPError) as exc:
            api._request("GET", "/nonexistent")
        assert exc.value.code == 404
    finally:
        httpd.shutdown()
