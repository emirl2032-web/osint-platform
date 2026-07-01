# Web console

Two layers, by design:

## 1. `index.html` — the working, zero-build console (shipped)

Open [`index.html`](index.html) in any browser, point it at a running API, done.
No bundler, no CDN, no `npm install`. It talks to `osint serve` and gives you:

- **Dashboard** — instance overview (plugin / investigation counts)
- **Investigate** — run passive recon, see stats, an interactive force-directed
  graph (drag nodes), an entities table, and evidence with source links
- **Graph Explorer** — explore the last result's graph
- **Plugins** — browse installed modules
- **API Explorer** — craft and send requests
- **Settings** — API URL + key (stored in `localStorage`; everything stays local)

```bash
osint serve                          # terminal 1
python -m webbrowser apps/web/index.html   # or just open the file
```

## 2. The production app (roadmap)

A richer app is planned with the stack from the spec — kept honest here as
*not-yet-built* rather than faked:

- **Next.js** (App Router) + **React**
- **Tailwind CSS** + **shadcn/ui** + **Framer Motion**
- **Cytoscape.js** for large-graph rendering with automatic layouts & clustering
- A visual **drag-and-drop Workflow Builder** (each node = one workflow step; it
  serialises to the exact YAML/JSON the engine already runs — see
  [`core/workflow.py`](../../src/osint/core/workflow.py))
- Reports, Investigations browser, and an embedded API/GraphQL explorer

The REST + GraphQL APIs the production app needs already exist, so it is a UI
project on top of a stable backend — contributions welcome (see the issue
tracker).
