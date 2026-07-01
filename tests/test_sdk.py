from osint.core import Settings
from osint.sdk import OsintClient, RemoteClient
from tests.conftest import SAMPLE_TEXT


def test_sdk_investigate_and_report(tmp_path):
    client = OsintClient(Settings(offline=True, home=tmp_path, cache_ttl=0))
    result = client.investigate(SAMPLE_TEXT, entity_type="text")
    assert result.graph.stats()["entities"] > 5
    md = client.report(result, "md")
    assert "# OSINT Investigation" in md


def test_sdk_persist_and_search(tmp_path):
    client = OsintClient(Settings(offline=True, home=tmp_path, cache_ttl=0))
    result = client.investigate("acme.com host 9.9.9.9", entity_type="text")
    inv = client.save(result, name="case")
    assert any(i["id"] == inv for i in client.investigations())
    assert client.search("acme")
    assert len(client.load(inv).entities) >= 1


def test_sdk_run_workflow_template(tmp_path):
    client = OsintClient(Settings(offline=True, home=tmp_path, cache_ttl=0))
    run = client.run_workflow("ioc-triage", "1.2.3.4 and evil[.]com")
    assert run.graph.stats()["entities"] >= 2


def test_sdk_plugins(tmp_path):
    client = OsintClient(Settings(offline=True, home=tmp_path, cache_ttl=0))
    assert len(client.plugins()) >= 7


def test_remote_client_constructs():
    api = RemoteClient("http://127.0.0.1:9/", api_key="k")
    assert api.base == "http://127.0.0.1:9" and api.api_key == "k"
