# Architecture

osint-platform is a layered monorepo. The **core is pure standard library** so it
runs on a clean Python 3.10+ with zero installs; every richer capability (pretty
CLI, FastAPI, GraphQL, YAML via PyYAML, image hashing) is an *optional extra* that
the platform degrades gracefully without.

```
                        ┌─────────────────────────────────────────────┐
        apps/           │  CLI    Web console    Desktop (roadmap)     │
                        └───────┬───────────────┬─────────────────────┘
                                │               │
                        ┌───────▼───────┐ ┌─────▼──────┐
        interfaces      │  REST API     │ │  SDKs      │  (Python in-proc + HTTP,
                        │  GraphQL(opt) │ │            │   JavaScript)
                        └───────┬───────┘ └─────┬──────┘
                                │               │
        ┌───────────────────────▼───────────────▼────────────────────┐
        │                         core/                               │
        │                                                             │
        │   Engine ──┬── Registry ──── Plugins (native + polyglot)    │
        │            │                                                │
        │            ├── Workflow runner (DAG, concurrent levels)     │
        │            ├── Rate limiter · Cache · Capability gate       │
        │            └── Graph  ◄──►  Store (SQLite + FTS5)           │
        │                  │                                          │
        │                  └──► Reporting (json / csv / md / html)    │
        └─────────────────────────────────────────────────────────────┘
                                │
                        ┌───────▼────────┐
        data sources    │ DNS · RDAP ·   │   passive, public, third-party
                        │ crt.sh · Wayback│   (http_fingerprint touches target)
                        └────────────────┘
```

## Layers

| Layer | Package | Responsibility |
|-------|---------|----------------|
| Interfaces | `apps/`, `api/`, `sdk/` | CLI, web, REST/GraphQL, Python/JS SDKs |
| Orchestration | `core/engine.py`, `core/workflow.py` | concurrency, retries, DAGs, expansion |
| Plugin system | `core/plugin.py`, `core/registry.py` | the SDK, auto-registration, polyglot bridge |
| Domain model | `core/graph.py`, `core/types.py` | entities, edges, evidence, algorithms |
| Persistence | `core/database.py`, `core/cache.py` | SQLite store + FTS, content cache |
| Cross-cutting | `core/config.py`, `core/ratelimit.py` | capability gate, throttling |
| Output | `reporting/` | JSON / CSV / Markdown / HTML reports |

## The data model

Everything reduces to three records (`core/types.py`):

- **Entity** — a node (`type`, `value`, `confidence`, `attrs`, `source`, `tags`).
  Ids are **content-addressed**: `sha1(type:value)`. The same observation from two
  plugins converges on one node, so dedup/merge is free.
- **Edge** — a directed, typed, confidence-weighted relationship.
- **Evidence** — a provenance record tying a claim back to its source (plugin,
  URL, timestamp, raw payload). This is what makes output defensible.

A **Graph** is a collection of these plus algorithms (neighbours, connected
components, label-propagation clustering, filtering, Cytoscape/D3 export).

## The capability gate (how "passive by default" is enforced)

`core/config.py::Settings.grants()` is the single chokepoint. Plugins **declare**
the permissions they need (`network`, `fs_read`, `subprocess`, …) and a posture
(`passive` vs `active`). The engine:

1. skips any plugin whose declared permission isn't granted (e.g. all network
   plugins under `--offline`), recording an explicit reason;
2. skips `active` plugins unless `--active` is passed;
3. runs everything else concurrently, isolating exceptions so one bad plugin
   can't crash a run.

The only sanctioned way for a plugin to reach the network is through its
`PluginContext`, so gating and rate limiting are centrally enforced rather than
trusted to each plugin.

## Concurrency

The engine is `asyncio`-native. Blocking I/O (sockets, `urllib`) runs in a thread
pool via `asyncio.to_thread`, so the event loop never blocks. Each plugin has its
own token-bucket + concurrency semaphore (`core/ratelimit.py`). The workflow
runner topologically sorts steps and runs each dependency *level* concurrently.

## Extension points

- **New plugin** — subclass `BasePlugin` (auto-registers). See the
  [plugin guide](plugin-guide.md).
- **New language** — ship a `plugin.json` + a binary that speaks the
  JSON-over-stdio protocol (`core/registry.py::ExecPlugin`).
- **New storage backend** — implement the `Store` surface (a PostgreSQL backend
  is a drop-in; the SQLite one is the reference).
- **New report format** — add a branch in `reporting/report.py::render`.

## Why pure-stdlib core

Investigators run this on locked-down forensic boxes, air-gapped networks, and
random laptops. A core with zero dependencies installs and runs everywhere,
starts fast, and has a tiny supply-chain surface — which matters a lot for a
security tool. Optional extras buy nicety, never capability.
