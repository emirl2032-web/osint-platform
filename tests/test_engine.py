from osint.core import Engine
from tests.conftest import SAMPLE_TEXT


def test_offline_runs_only_ioc(offline_settings):
    eng = Engine(offline_settings)
    res = eng.investigate_sync(SAMPLE_TEXT, entity_type="text")
    assert res.plugins_run == ["ioc_extract"]
    assert res.graph.stats()["entities"] > 5


def test_offline_skips_network_plugins(offline_settings):
    eng = Engine(offline_settings)
    res = eng.investigate_sync("example.com")  # domain -> network plugins only
    assert res.plugins_run == [] or all("permission" in r for r in res.skipped.values())
    assert "dns" in res.skipped


def test_active_plugins_require_optin(offline_settings):
    eng = Engine(offline_settings)
    selected = [c.meta.name for c in eng.select_plugins("username", active=False)]
    assert "username_search" not in selected
    selected_active = [c.meta.name for c in eng.select_plugins("username", active=True)]
    assert "username_search" in selected_active


def test_include_exclude(offline_settings):
    eng = Engine(offline_settings)
    chosen = [c.meta.name for c in eng.select_plugins("domain", exclude=["dns"])]
    assert "dns" not in chosen


def test_fault_isolation(offline_settings):
    """A throwing plugin must not crash the run."""
    from osint.core import BasePlugin, EntityType, IOType, PluginMeta
    from osint.core.plugin import PLUGIN_REGISTRY

    class Boom(BasePlugin):
        meta = PluginMeta(name="_boom", version="0", author="t",
                          inputs=[IOType(EntityType.TEXT)], permissions=[])

        async def run(self, target, ctx):
            raise RuntimeError("kaboom")

    try:
        eng = Engine(offline_settings)
        res = eng.investigate_sync("hello", entity_type="text")
        boom = next(r for r in res.results if r.plugin == "_boom")
        assert boom.ok is False and boom.errors
    finally:
        PLUGIN_REGISTRY.pop("_boom", None)
