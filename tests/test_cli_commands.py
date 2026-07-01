"""Offline CLI command tests through the public ``main`` entry point."""
from __future__ import annotations

import json

from osint.cli.main import main


def test_investigate_table(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_HOME", str(tmp_path))
    code = main(["investigate", "9.9.9.9 and evil[.]com CVE-2021-44228",
                 "--type", "text", "--offline"])
    out = capsys.readouterr().out
    assert code == 0
    assert "summary" in out and "entities" in out


def test_investigate_json_output(capsys, tmp_path):
    out_file = tmp_path / "run.json"
    code = main(["investigate", "1.2.3.4 host bad[.]com", "--type", "text",
                 "--offline", "-o", str(out_file)])
    assert code == 0 and out_file.exists()
    data = json.loads(out_file.read_text())
    assert data["stats"]["entities"] >= 2


def test_investigate_save_and_search(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_HOME", str(tmp_path))
    assert main(["investigate", "acme.com 8.8.8.8", "--type", "text",
                 "--offline", "--save", "--name", "case"]) == 0
    capsys.readouterr()
    assert main(["search", "acme"]) == 0
    assert "acme" in capsys.readouterr().out.lower()


def test_ioc_from_file(capsys, tmp_path):
    f = tmp_path / "report.txt"
    f.write_text("beacon to evil[.]com and 45.33.32.156, md5 "
                 "44d88612fea8a8f36de82e1278abb02f")
    assert main(["ioc", str(f)]) == 0
    out = capsys.readouterr().out
    assert "domain" in out and "hash" in out


def test_report_render(capsys, tmp_path):
    run = tmp_path / "run.json"
    main(["investigate", "evil[.]com 1.2.3.4", "--type", "text",
          "--offline", "-o", str(run)])
    capsys.readouterr()
    html = tmp_path / "out.html"
    assert main(["report", str(run), "-o", str(html)]) == 0
    assert "<svg" in html.read_text()


def test_workflow_show(capsys):
    assert main(["workflow", "show", "domain-recon"]) == 0
    assert "steps:" in capsys.readouterr().out


def test_plugins_info(capsys):
    assert main(["plugins", "info", "ioc_extract"]) == 0
    assert "ioc_extract" in capsys.readouterr().out


def test_unknown_plugin_info(capsys):
    assert main(["plugins", "info", "does_not_exist"]) == 1


def test_fastapi_guard_without_dependency():
    """Without the api extra installed, build_app raises a helpful error."""
    import pytest

    from osint.api.fastapi_app import build_app
    try:
        import fastapi  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError, match="FastAPI is not installed"):
            build_app()
