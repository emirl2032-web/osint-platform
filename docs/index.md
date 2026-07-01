# Documentation

osint-platform — a local-first, privacy-first, plugin-based OSINT framework.

## Start here

- **[User guide](user-guide.md)** — install and run your first investigation
- **[CLI reference](cli.md)** — every command and flag

## Build with it

- **[Security toolkit](security-toolkit.md)** — port scanning, packet capture, threat intel (active, opt-in)
- **[Plugin guide](plugin-guide.md)** — write Python or polyglot plugins
- **[Workflow guide](workflow-guide.md)** — reusable DAG pipelines (YAML/JSON)
- **[API reference](api.md)** — REST, GraphQL, and the SDKs

## Understand it

- **[Architecture](architecture.md)** — layers, data model, capability gate
- **[Developer guide](developer-guide.md)** — repo layout, testing, releasing
- **[Security & responsible use](../SECURITY.md)** — posture and ethics

## Maturity at a glance

| Area | Status |
|------|--------|
| Core engine, plugin SDK, graph, DB, workflows | ✅ implemented, tested |
| Plugins: dns, whois, crtsh, fingerprint, wayback, ioc, usernames | ✅ implemented |
| Polyglot plugin bridge (Rust/Go/JS/WASM via JSON-stdio) | ✅ implemented |
| CLI, REST API, Python SDK, reporting (json/csv/md/html) | ✅ implemented |
| Web console (zero-build) | ✅ implemented |
| JavaScript SDK | 🟡 alpha |
| GraphQL, FastAPI app | 🟡 optional extra |
| Production Next.js app, visual workflow builder, desktop (Tauri), PDF | 🟦 roadmap |

See the [README](../README.md) for the full status table and rationale.
