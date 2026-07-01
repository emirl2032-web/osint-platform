import json

import pytest

from osint.core import Engine, Settings
from osint.reporting import render, write_report
from tests.conftest import SAMPLE_TEXT


@pytest.fixture
def result(tmp_path):
    eng = Engine(Settings(offline=True, home=tmp_path, cache_ttl=0))
    return eng.investigate_sync(SAMPLE_TEXT, entity_type="text")


def test_json(result):
    data = json.loads(render(result, "json"))
    assert data["stats"]["entities"] > 0


def test_csv(result):
    out = render(result, "csv")
    assert out.startswith("kind,type,value")
    assert "entity" in out


def test_markdown(result):
    md = render(result, "md")
    assert "# OSINT Investigation" in md
    assert "## Entities" in md


def test_html_has_inline_svg(result):
    html = render(result, "html")
    assert "<svg" in html and "</svg>" in html
    assert "<!doctype html>" in html.lower()


def test_write_report_infers_format(tmp_path, result):
    p = write_report(result, tmp_path / "r.html")
    assert p.exists() and "<svg" in p.read_text()


def test_unknown_format(result):
    with pytest.raises(ValueError):
        render(result, "xml")
