"""Example 2 — write and run a custom plugin in ~15 lines.

Subclassing BasePlugin auto-registers the plugin. Here we add an offline plugin
that flags domains whose name contains a high-risk keyword — no network needed.

    python examples/02_custom_plugin.py
"""
from osint.core import (
    BasePlugin,
    Engine,
    EntityType,
    IOType,
    PluginMeta,
    Settings,
)

RISKY = ("login", "secure", "verify", "wallet", "update", "account")


class RiskyKeywordPlugin(BasePlugin):
    meta = PluginMeta(
        name="risky_keyword",
        version="1.0.0",
        author="example <you@example.com>",
        description="Flag domains containing phishing-adjacent keywords.",
        category="heuristics",
        inputs=[IOType(EntityType.DOMAIN), IOType(EntityType.SUBDOMAIN)],
        outputs=[IOType(EntityType.TECHNOLOGY)],
        permissions=[],          # pure offline analysis — no capabilities needed
        passive=True,
    )

    async def run(self, target, ctx) -> None:
        hits = [k for k in RISKY if k in target.value.lower()]
        if hits:
            flag = ctx.emit_entity("risk_flag", f"keywords:{','.join(hits)}",
                                   confidence=0.6)
            ctx.link(target, flag, "flagged_for")
            ctx.add_evidence("heuristic",
                             f"{target.value} matched risky keywords {hits}",
                             entity=target)


if __name__ == "__main__":
    engine = Engine(Settings(offline=True))
    result = engine.investigate_sync("secure-login-update.example.com",
                                     entity_type="domain")
    print("Plugins run:", result.plugins_run)
    for e in result.graph.entities.values():
        print(" ", e.type, e.value)
    for ev in result.graph.evidence.values():
        print("evidence:", ev.summary)
