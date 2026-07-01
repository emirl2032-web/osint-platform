# Plugin guide

A plugin declares what it consumes, what it produces, and what it needs — then
emits entities, edges and evidence into a context. **Subclassing `BasePlugin`
auto-registers it**; there is no registry file to edit.

## Anatomy

```python
from osint.core import (BasePlugin, PluginMeta, IOType, EntityType,
                        Permission, RateLimit, PluginContext)

class MyPlugin(BasePlugin):
    meta = PluginMeta(
        name="my_plugin",                    # unique id (used in --include/--exclude)
        version="1.0.0",
        author="you <you@example.com>",
        description="One line about what it does.",
        category="dns",
        inputs=[IOType(EntityType.DOMAIN)],  # what it accepts (use "*" for any)
        outputs=[IOType(EntityType.IP)],     # what it can produce
        permissions=[Permission.NETWORK],    # gated capabilities
        rate_limit=RateLimit(per_second=5, concurrency=4),
        passive=True,                        # active probing? passive=True, active=True
        config_schema={"limit": {"type": "int", "default": 100}},
        tags=["dns", "passive"],
    )

    async def run(self, target, ctx: PluginContext) -> None:
        data = await ctx.http_json(f"https://api.example/{target.value}")
        for ip in data["ips"]:
            node = ctx.emit_entity(EntityType.IP, ip, confidence=0.85)
            ctx.link(target, node, "resolves_to")
        ctx.add_evidence("lookup", f"{len(data['ips'])} IPs for {target.value}",
                         entity=target, url="https://api.example/...")
        ctx.set_data("raw", data)            # arbitrary structured output
```

Drop it in `src/osint/plugins/` (or any importable module you load yourself) and:

```bash
osint plugins info my_plugin
osint investigate example.com --include my_plugin
```

## The context API (`PluginContext`)

| Call | Purpose |
|------|---------|
| `ctx.emit_entity(type, value, confidence=…, **attrs)` | add a node (deduped) |
| `ctx.link(a, b, type, **attrs)` | add a typed edge |
| `ctx.add_evidence(kind, summary, entity=…, url=…, raw=…)` | record provenance |
| `await ctx.http_get(url, cache_ttl=…, record_evidence=…)` | gated, rate-limited GET |
| `await ctx.http_json(url)` | GET + parse JSON |
| `await ctx.resolve_a(host)` / `resolve_ptr(ip)` | stdlib DNS helpers |
| `ctx.config` | this plugin's config dict |
| `ctx.secret(key)` | read an API key (config or env) |
| `ctx.set_data(key, value)` | attach structured output to the result |
| `ctx.log(msg, level)` | emit a log event |

Network access **only** happens through the context, so capability gating and
rate limiting are enforced for you. If the operator is offline, `http_*` raises
`PermissionDenied` and the engine records the plugin as skipped.

## Rate limits, config & secrets

- **Rate limit**: `RateLimit(per_second=…, per_minute=…, concurrency=…, burst=…)`.
  Be kind to free community services.
- **Config**: declare `config_schema`; users set values per plugin in
  `~/.osint/config.json` under `plugins.<name>`. Read via `ctx.config`.
- **Secrets**: never hard-code keys. `ctx.secret("SOME_API_KEY")` reads from
  `secrets` in config or the environment. Secrets are never serialised into
  reports or saved config.

## Posture: passive vs active

Default to **passive** collection of public data. If your plugin probes, scans,
brute-forces, or authenticates against the target, set `active=True`. Active
plugins never run under a plain `osint investigate` — the operator must pass
`--active`. This is enforced in the engine. See [SECURITY.md](../SECURITY.md).

## Testing a plugin

Mock the HTTP boundary — don't hit the network in tests:

```python
import asyncio, json
from osint.core import Cache, Settings
from osint.core.plugin import PluginContext, Response
from osint.core.ratelimit import PluginLimiter
from osint.core.types import Entity

def test_my_plugin(tmp_path):
    ctx = PluginContext(Entity("domain", "example.com"),
                        Settings(home=tmp_path, cache_ttl=0),
                        Cache(tmp_path, 0), PluginLimiter(MyPlugin.meta.rate_limit),
                        MyPlugin.meta)
    async def fake_json(url, **kw): return {"ips": ["1.2.3.4"]}
    ctx.http_json = fake_json
    asyncio.run(MyPlugin().run(ctx.target, ctx))
    assert any(e.value == "1.2.3.4" for e in ctx.result.entities)
```

See `tests/test_plugins_mocked.py` for the built-ins.

## Polyglot plugins (Rust / Go / JS / WASM)

Any executable that speaks the JSON-over-stdio protocol can be a plugin — no
Python required. See [`plugins/examples/`](../plugins/examples/) and the
[architecture doc](architecture.md). Briefly: ship a `plugin.json` manifest and a
binary that reads `{"target":…,"config":…}` on stdin and writes
`{"entities":…,"edges":…,"evidence":…,"data":…}` on stdout. Loaded with
`load_exec_plugins(dir)`; requires the `subprocess` capability (opt-in).
