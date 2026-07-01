# Developer guide

## Repository layout

```
osint-platform/
├── src/osint/
│   ├── core/         # engine, plugin SDK, registry, graph, db, workflow (zero deps)
│   ├── plugins/      # built-in plugins (self-registering)
│   ├── cli/          # argparse CLI + ANSI styling + completions
│   ├── api/          # stdlib REST server + optional FastAPI/GraphQL + OpenAPI
│   ├── sdk/          # in-process + HTTP Python SDK
│   └── reporting/    # json / csv / md / html renderers
├── apps/web/         # zero-build web console (+ production app roadmap)
├── packages/sdk-js/  # JavaScript SDK
├── plugins/examples/ # polyglot (node, shell) plugin examples
├── tests/            # pytest suite (offline, deterministic, ≥90% coverage)
├── examples/         # runnable usage examples
└── docs/             # this documentation
```

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make help            # see all targets
```

## Workflow

```bash
make test            # pytest
make cov             # coverage (HTML report in htmlcov/)
make lint            # ruff
make fmt             # ruff format
make typecheck       # mypy on core
```

### Testing philosophy

- The suite is **fully offline and deterministic** — no test hits the public
  internet. Network plugins are tested by mocking `ctx.http_get`/`ctx.http_json`;
  the API is tested with a real stdlib server on an ephemeral port in a thread.
- Keep coverage **≥ 90%**. `make cov` and `--cov-fail-under=85` in CI.
- Prefer the engine's sync wrappers (`investigate_sync`, `run_sync`) or
  `asyncio.run` in tests so no async test plugin is needed.

## Design rules

1. **The core imports nothing outside the standard library.** Optional features
   live behind extras and must degrade gracefully (try/except ImportError with a
   helpful message or a no-op).
2. **Passive by default.** New collection defaults to passive; active behaviour is
   opt-in via `active=True` and enforced by the engine.
3. **Provenance everywhere.** Emit `evidence` for claims so output is auditable.
4. **No import cycles.** Direction is `types → cache/ratelimit/errors → plugin →
   registry → engine → workflow`; `core/__init__` is the only aggregator.

## Releasing

1. Update `CHANGELOG.md` and the version in `pyproject.toml` and
   `src/osint/__init__.py`.
2. `make test lint` green.
3. Tag `vX.Y.Z`; CI builds and (optionally) publishes.

## Adding a data source

Most contributions are new plugins — see the [plugin guide](plugin-guide.md).
Note the source's ToS and rate limits in your PR, and add mocked tests.
