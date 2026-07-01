# Contributing

Thanks for helping build the Linux of OSINT. Contributions of all sizes are
welcome — new plugins, bug fixes, docs, and ideas.

## Quick start

```bash
git clone https://github.com/osint-platform/osint-platform
cd osint-platform
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"        # core has zero deps; dev adds pytest/ruff/mypy
pytest                          # run the suite (offline, deterministic)
osint plugins                   # confirm the CLI works
```

The **core runs on a clean Python 3.10+ with no third-party packages**. Keep it
that way: anything that needs a library belongs behind an optional extra and must
degrade gracefully when the library is absent.

## Writing a plugin (the 30-second version)

Drop a module in `src/osint/plugins/`. Subclassing `BasePlugin` auto-registers it.

```python
from osint.core import (BasePlugin, PluginMeta, IOType, EntityType,
                        Permission, PluginContext)

class MyPlugin(BasePlugin):
    meta = PluginMeta(
        name="my_plugin", version="1.0.0", author="you <you@example.com>",
        description="What it does.",
        inputs=[IOType(EntityType.DOMAIN)],
        outputs=[IOType(EntityType.IP)],
        permissions=[Permission.NETWORK],   # declare what you need
        passive=True,                        # active probing? set active=True
    )

    async def run(self, target, ctx: PluginContext) -> None:
        data = await ctx.http_json(f"https://api.example/{target.value}")
        ip = ctx.emit_entity(EntityType.IP, data["ip"], confidence=0.8)
        ctx.link(target, ip, "resolves_to")
        ctx.add_evidence("lookup", f"resolved {target.value}", entity=target)
```

Then `osint plugins info my_plugin` and `osint investigate example.com --include my_plugin`.

See [docs/plugin-guide.md](docs/plugin-guide.md) for the full SDK, polyglot
(Rust/Go/JS/WASM) plugins, rate limits, config and secrets.

## Standards

- **Passive by default.** New plugins must default to passive collection of
  public data. Intrusive behaviour requires `active=True`. See [SECURITY.md](SECURITY.md).
- **Tests.** Add tests; we keep coverage at/above 90%. Network plugins should be
  tested by mocking `ctx.http_get` / `ctx.http_json` (see `tests/test_plugins_mocked.py`).
- **Style.** `ruff check src tests` and `ruff format`. Type hints encouraged;
  `mypy src/osint/core` should stay clean.
- **Commits & PRs.** Small, focused PRs. Describe the source you query and its
  ToS/rate-limit considerations.

## Code of Conduct

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
