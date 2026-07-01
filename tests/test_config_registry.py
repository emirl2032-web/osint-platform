import json

from osint.core import Permission, Settings, find_for
from osint.core.registry import load_manifest


def test_capability_gate_offline():
    s = Settings(offline=True)
    assert not s.grants(Permission.NETWORK)
    assert s.grants(Permission.FILESYSTEM_READ)


def test_capability_gate_subprocess_default_off():
    assert Settings().grants(Permission.SUBPROCESS) is False
    assert Settings(allow_subprocess=True).grants(Permission.SUBPROCESS) is True


def test_settings_save_load_omits_secrets(tmp_path):
    s = Settings(home=tmp_path, user_agent="custom-ua/9",
                 secrets={"OSINT_API_KEY": "hunter2"})
    path = s.save()
    raw = json.loads(path.read_text())
    assert "secrets" not in raw  # secrets must never be serialised
    again = Settings.load(path)
    assert again.user_agent == s.user_agent


def test_find_for_matches_inputs():
    names = {c.meta.name for c in find_for("domain")}
    assert {"dns", "whois", "crtsh"} <= names
    assert "ioc_extract" not in names  # ioc accepts text/file, not domain


def test_ioc_accepts_wildcard_text():
    assert any(c.meta.name == "ioc_extract" for c in find_for("text"))


def test_load_exec_manifest(tmp_path):
    manifest = tmp_path / "plugin.json"
    manifest.write_text(json.dumps({
        "name": "hello_exec", "version": "1.0.0", "author": "t",
        "inputs": ["domain"], "outputs": ["ip"], "command": ["true"],
    }))
    cls = load_manifest(manifest)
    assert cls.meta.name == "hello_exec"
    assert Permission.SUBPROCESS in cls.meta.permissions
    assert "polyglot" in cls.meta.tags
