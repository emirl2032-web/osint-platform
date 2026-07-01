# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [0.2.0] — 2026-06-29

Security toolkit expansion — active recon, network analysis & threat intel, built
on the same engine/graph/DB/reporting/API as the passive core.

### Added
- **Port scanner** (`osint scan`): concurrent TCP-connect scan with banner
  grabbing, service detection and a basic OS guess; optional SYN scan via scapy.
  Also a gated `port_scan` plugin that feeds open ports into the graph.
- **Packet capture** (`osint sniff`): unified async stream over tshark / scapy /
  Linux raw-socket backends; protocol filtering, IP/MAC tracking, live summary
  stats.
- **TLS/SSL scraper** (`tls_scan`): certificate subject/issuer/SAN/validity/
  fingerprint + negotiated TLS version & cipher (pure stdlib; reads invalid certs).
- **Threat intel**: `shodan` and `virustotal` plugins (`osint intel`), API-key gated.
- **Email harvester** (`email_harvest`): theHarvester-style scrape of a domain's
  public pages.
- **CLI**: new `scan`, `sniff`, `intel`, `menu` commands; `osint help` overview;
  `osint version`; bare `osint` shows help. Shell completions updated.
- **Capability gate**: new `RAW_SOCKET` permission + `--allow-raw`; active modules
  remain opt-in and print an authorization reminder.
- **Install**: `install.sh` (pipx or a zero-dep launcher) and a Homebrew formula.
- New optional `scan` extra (scapy); capture also works via external `tshark`.

### Notes
- 152 tests, 85% coverage. The core remains zero-dependency and passive by default.

## [0.1.0] — 2026-06-27

The first public release: a runnable, passive-by-default OSINT foundation.

### Added
- **Core engine** (zero dependencies): content-addressed entity graph, async
  investigation engine with concurrency, retries, caching, capability gating and
  fault isolation.
- **Universal Plugin SDK**: self-registering Python plugins with declared
  inputs/outputs/permissions/rate-limits, plus a polyglot **exec-plugin bridge**
  (JSON-over-stdio) so Rust/Go/JS/WASM binaries can be plugins.
- **Built-in plugins**: `dns` (DoH), `whois` (RDAP), `crtsh` (Certificate
  Transparency), `http_fingerprint`, `wayback`, `ioc_extract` (offline),
  `username_search` (opt-in).
- **Workflow engine**: dependency-graph (DAG) pipelines with concurrent levels,
  YAML/JSON load/save (dependency-free YAML subset), and built-in templates.
- **Local database**: single-file SQLite store with full-text search (FTS5).
- **Reporting**: JSON, CSV, Markdown and self-contained HTML (inline SVG graph).
- **CLI**: `investigate`, `plugins`, `workflow`, `search`, `archive`, `ioc`,
  `report`, `serve`, `completions` — colourful, progress-aware, stdlib-only.
- **REST API**: zero-dependency stdlib server (auth, rate limiting, pagination,
  CORS, OpenAPI) plus an optional FastAPI app and GraphQL endpoint.
- **SDKs**: in-process and HTTP Python SDK; alpha JavaScript SDK.
- **Web console**: zero-build single-file dashboard (investigate, interactive
  graph, plugins, API explorer).
- **Tests**: 122 tests, 90% coverage, fully offline and deterministic.

### Security
- Passive-by-default posture enforced in code; active plugins are opt-in.
- Capability gating for network, filesystem and subprocess access.
