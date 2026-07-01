<div align="center">

# osint-platform

**The Linux of OSINT** — a local-first, privacy-first, plugin-based intelligence
framework for investigators, journalists, DFIR analysts, and security researchers.

[![CI](https://github.com/osint-platform/osint-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/osint-platform/osint-platform/actions)
[![License: MIT](https://img.shields.io/badge/license-MIT-22d3ee.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-6366f1.svg)](pyproject.toml)
[![Coverage 90%](https://img.shields.io/badge/coverage-90%25-10b981.svg)](#testing)
[![Zero dependencies](https://img.shields.io/badge/core%20deps-0-f59e0b.svg)](#why-its-different)

*Passive by default · async core · zero-dependency core · runs air-gapped*

</div>

---

```bash
pip install osint-platform        # the core has ZERO third-party dependencies
osint investigate example.com     # passive recon, concurrently, in seconds
```

```
┌──────────────────────────────────┐
│ investigate · example.com        │
└──────────────────────────────────┘
  ✓ http_fingerprint   1 entities · 385ms
  ✓ whois              3 entities · 921ms
  ✓ dns                7 entities · 2214ms
  ✓ wayback           10 entities · 4481ms
── summary ───────────────────────────────
  entities         20
  relationships    19
  breakdown        10 snapshot, 4 ip, 4 domain, 1 org, 1 technology
```

## Why it's different

- **Zero-dependency core.** The whole engine — plugin system, async executor,
  graph, SQLite store, workflow DAG, reporting, REST API — runs on a clean Python
  3.10+ with **no `pip install`**. Critical for locked-down forensic boxes and a
  tiny supply-chain surface. Niceties (rich CLI, FastAPI, GraphQL) are optional
  extras that the platform degrades gracefully without.
- **Passive by default, enforced in code.** Active/intrusive plugins are skipped
  unless you pass `--active`. A capability gate refuses any network/subprocess
  access you haven't enabled. `--offline` means *offline*.
- **Provenance everywhere.** Every entity and claim carries a source (which
  plugin, which URL, when) — output you can defend in journalism, DFIR, and legal
  contexts.
- **Local-first.** One portable SQLite file. Nothing leaves your machine except
  the specific public sources a plugin queries.
- **Genuinely extensible.** Add a Python plugin by subclassing one class. Add a
  Rust/Go/JS/WASM plugin by shipping a binary that speaks one JSON protocol.

## Install

It's a terminal program. Pick whichever you like — after any of them you'll have
an `osint` command on your `$PATH`.

**Clone & install (works today):**

```bash
git clone https://github.com/osint-platform/osint-platform
cd osint-platform
./install.sh                 # uses pipx if present, else pip --user
# optional extras (pretty CLI, API, GraphQL, YAML):  ./install.sh all
```

**With pipx or pip directly:**

```bash
pipx install osint-platform        # isolated, recommended
# or
pip install osint-platform         # core has ZERO third-party dependencies
```

**Homebrew** (once a release is tagged — formula in
[`packaging/homebrew/`](packaging/homebrew/osint-platform.rb)):

```bash
brew tap osint-platform/tap
brew install osint-platform
```

**No install at all** (run straight from a clone):

```bash
PYTHONPATH=src python3 -m osint help
```

## Quickstart

```bash
osint help                                    # ⭐ overview of every command
osint investigate example.com                 # passive footprint
osint investigate example.com -o report.html  # self-contained HTML report
osint ioc incident-notes.txt                  # offline IOC triage (handles defanged)
cat alert.log | osint ioc -                   # …or from a pipe
osint plugins                                 # see everything it can do
osint workflow run domain-recon example.com   # a reusable multi-step pipeline
osint <command> --help                        # detailed help for one command

# security toolkit (active — only on hosts you're authorized to test)
osint scan 192.168.1.10                       # port scan + banners + OS guess
sudo osint sniff -i en0 --proto tcp --allow-raw   # packet capture & traffic stats
osint intel 8.8.8.8                           # Shodan / VirusTotal (needs API keys)
```

> **Security toolkit:** `scan`, `sniff`, and `intel` add Kali-style active recon,
> packet analysis, and threat intelligence on top of the passive core — gated
> behind `--active`/`--allow-raw` with an authorization reminder. See
> [docs/security-toolkit.md](docs/security-toolkit.md).

Prefer a UI? `osint serve` starts a local REST API, and
[`apps/web/index.html`](apps/web/index.html) is an optional zero-build web console
that talks to it — but the CLI is the main event.

### As a library

```python
from osint.sdk import OsintClient

osint = OsintClient()
result = osint.investigate("example.com")
print(result.graph.stats())                       # entities, edges, components…
for sub in result.graph.filter(types=["subdomain"]).entities.values():
    print(sub.value)

osint.report(result, "html")                      # or save to the local DB
```

## What's inside

| Capability | Module |
|---|---|
| **DNS** (A/AAAA/MX/NS/TXT/CNAME/SOA over DoH) | `plugins/dns` |
| **WHOIS / registration** (RDAP) | `plugins/whois` |
| **Subdomains & certificates** (Certificate Transparency) | `plugins/crtsh` |
| **Website fingerprinting** (frameworks, CMS, CDN, WAF, security headers) | `plugins/http_fingerprint` |
| **Internet Archive** (snapshots, status history) | `plugins/wayback` |
| **IOC extraction** (IPs, domains, URLs, emails, hashes, CVEs, wallets, phones; defang-aware) | `plugins/ioc_extract` |
| **Username / social aggregation** (public APIs, opt-in) | `plugins/username_search` |
| **Investigation graph** (merge/dedup, clustering, layouts, Cytoscape/D3) | `core/graph` |
| **Workflow engine** (DAG, concurrent levels, YAML/JSON, templates) | `core/workflow` |
| **Local database** (SQLite + FTS5 full-text search) | `core/database` |
| **Reporting** (JSON / CSV / Markdown / HTML with inline SVG graph) | `reporting/` |
| **REST API** (auth, rate limit, pagination, OpenAPI) + optional GraphQL | `api/` |
| **CLI** + **Python SDK** + **JavaScript SDK** + **web console** | `cli/`, `sdk/`, `packages/`, `apps/` |
| **Polyglot plugins** (Rust/Go/JS/WASM via JSON-over-stdio) | `core/registry` |

## Project status — honest edition

This is a **real, runnable foundation**, not a pile of stubs. The table marks
exactly what's implemented and tested vs. what's scaffolded as roadmap, because a
security tool that overstates itself is worse than useless.

| Status | Area |
|--------|------|
| ✅ **Implemented & tested** | Core engine, plugin SDK, registry, graph + algorithms, SQLite store + FTS, workflow DAG engine, capability gate, rate limiter, cache |
| ✅ **Implemented & tested** | 7 plugins (dns, whois, crtsh, http_fingerprint, wayback, ioc_extract, username_search) |
| ✅ **Implemented & tested** | Polyglot exec-plugin bridge (node + shell examples run end-to-end) |
| ✅ **Implemented & tested** | CLI (9 commands, completions), zero-dep REST API + OpenAPI, Python SDK (in-proc + HTTP), reporting (json/csv/md/html) |
| ✅ **Implemented** | Zero-build web console (dashboard, investigate, interactive graph, plugins, API explorer) |
| 🟡 **Optional extra** | FastAPI app + Swagger UI, GraphQL endpoint (need `[api]`/`[graphql]`) |
| 🟡 **Alpha** | JavaScript SDK |
| 🟦 **Roadmap** | Production Next.js + shadcn/ui app, visual drag-and-drop workflow builder, desktop app (Tauri), PDF reports (needs `weasyprint`), browser-artifact & GitHub-intelligence plugins, PostgreSQL backend |

Roadmap items have clear seams: the workflow format the visual builder will emit
already runs; the REST/GraphQL APIs the production UI needs already exist; the
PostgreSQL backend is a drop-in for the SQLite `Store`.

## Architecture

A layered monorepo with a pure-stdlib core; interfaces (CLI/API/SDK/web) sit on
top, plugins and data sources below. See **[docs/architecture.md](docs/architecture.md)**
for the full picture and data model.

```
apps (cli · web · desktop*)  →  api (rest · graphql*) · sdk (py · js)
                              →  core (engine · plugins · workflow · graph · db)
                              →  passive public sources (dns · rdap · crt.sh · wayback)
                                  (* = roadmap / optional)
```

## Documentation

| | |
|---|---|
| [User guide](docs/user-guide.md) | install & first investigation |
| [CLI reference](docs/cli.md) | every command |
| [Plugin guide](docs/plugin-guide.md) | write Python & polyglot plugins |
| [Workflow guide](docs/workflow-guide.md) | DAG pipelines |
| [API reference](docs/api.md) | REST, GraphQL, SDKs |
| [Architecture](docs/architecture.md) | how it fits together |
| [Developer guide](docs/developer-guide.md) | contribute |

## Testing

```bash
pip install -e ".[dev]"
pytest --cov=src/osint        # 122 tests, 90% coverage, fully offline
```

The suite never touches the public internet: network plugins are tested by
mocking the HTTP boundary, and the API is tested against a real stdlib server on
an ephemeral port. See the [developer guide](docs/developer-guide.md).

## Responsible use

Built for **legitimate** OSINT: security research, DFIR, incident response,
threat intel, journalism, academic research, and authorised bug-bounty recon.
Passive collection of public data is the default and is enforced in code. Please
read **[SECURITY.md](SECURITY.md)** — and comply with applicable laws, the terms
of service of sources you query, and any authorisation requirements for your
target.

## Contributing

PRs welcome — especially new plugins. Subclass one class and you're registered.
See **[CONTRIBUTING.md](CONTRIBUTING.md)** and the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © osint-platform contributors. 100% open source.
