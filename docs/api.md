# API reference

Start the server:

```bash
osint serve                 # http://127.0.0.1:8787
```

By default this is the **zero-dependency stdlib server**. If `fastapi` + `uvicorn`
are installed (`pip install 'osint-platform[api]'`) you also get Swagger UI at
`/docs` and a GraphQL endpoint at `/graphql`.

## Auth, limits, CORS

- **Auth**: set an API key (`OSINT_API_KEY` env or `secrets.OSINT_API_KEY` in
  config). When set, send it as `X-API-Key`. With no key configured the server is
  open — intended for localhost only.
- **Rate limiting**: per-client token bucket (HTTP 429 on overflow).
- **Pagination**: list endpoints accept `?limit` and `?offset`.
- **CORS**: enabled, so the static web console can call the API from `file://`.
- **OpenAPI**: `GET /openapi.json`.

## REST endpoints

| Method | Path | Body / query | Returns |
|--------|------|--------------|---------|
| GET | `/health` | — | `{status}` |
| GET | `/plugins` | — | `{plugins: [meta…]}` |
| GET | `/plugins/{name}` | — | plugin meta |
| POST | `/investigate` | `{target, type?, depth?, include?, exclude?, active?, save?}` | result |
| GET | `/investigations` | `?limit&offset` | paginated list |
| GET | `/investigations/{id}` | — | `{investigation, graph}` |
| POST | `/search` | `{query}` | `{hits}` |
| GET | `/workflows/templates` | — | `{templates}` |
| POST | `/workflows/run` | `{workflow, target}` | run result |

### Example

```bash
curl -s localhost:8787/plugins | jq '.plugins[].name'

curl -s -X POST localhost:8787/investigate \
  -H 'Content-Type: application/json' \
  -d '{"target":"example.com","save":true}' | jq '.stats'
```

## GraphQL (optional)

With the `graphql` extra installed, `POST /graphql`:

```graphql
query {
  plugins { name version passive }
  investigate(target: "example.com") { entities edges evidence }
}
```

## SDKs

- **Python (in-process)** — `from osint.sdk import OsintClient`. Full access to
  the engine, graph and DB without a server.
- **Python (HTTP)** — `from osint.sdk import RemoteClient`.
- **JavaScript** — [`@osint-platform/sdk`](../packages/sdk-js/).
