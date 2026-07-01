# @osint-platform/sdk

JavaScript / TypeScript SDK for the [osint-platform](../../) REST API. Zero
dependencies; works in the browser and Node 18+.

> **Status: alpha.** Tracks the REST API surface. The in-process Python SDK is
> the most complete; this client speaks to a running `osint serve`.

## Install

```bash
npm install @osint-platform/sdk
```

## Usage

```js
import { OsintClient } from "@osint-platform/sdk";

const osint = new OsintClient({ baseUrl: "http://127.0.0.1:8787", apiKey: "…" });

const res = await osint.investigate("example.com", { save: true });
console.log(res.stats);                 // { entities, edges, evidence, ... }

const plugins = await osint.plugins();
console.log(plugins.map((p) => p.name));

const hits = await osint.search("example");
```

Start the API first:

```bash
osint serve            # http://127.0.0.1:8787
```

## API

| Method | Endpoint |
|--------|----------|
| `health()` | `GET /health` |
| `plugins()` / `plugin(name)` | `GET /plugins` |
| `investigate(target, opts)` | `POST /investigate` |
| `investigations(opts)` / `investigation(id)` | `GET /investigations` |
| `search(query)` | `POST /search` |
| `workflowTemplates()` / `runWorkflow(wf, target)` | `/workflows/*` |

Errors throw `OsintApiError` with a `.status`.
