# Polyglot plugin examples

osint-platform is language-agnostic. Any executable that speaks the JSON line
protocol can be a plugin — no Python required. This is how Rust, Go, JavaScript,
and WASM plugins plug in.

## The protocol

The host sends one JSON object on **stdin** and reads one JSON object from
**stdout**:

```jsonc
// stdin
{ "target": { "type": "ip", "value": "1.1.1.1", "attrs": {} }, "config": {} }

// stdout
{
  "entities": [ { "type": "domain", "value": "one.one.one.one", "confidence": 0.8 } ],
  "edges":    [ { "source_id": "…", "target_id": "…", "type": "resolves_to" } ],
  "evidence": [ { "kind": "reverse_dns", "summary": "…", "url": null } ],
  "data":     { "anything": "useful" }
}
```

A plugin is described by a `plugin.json` manifest sitting next to its binary.

## Running them

External plugins require the **subprocess** capability (off by default — running
third-party binaries is a trust decision):

```bash
# load every plugin.json under a directory, then investigate
osint investigate 1.1.1.1 \
  --allow-subprocess \
  --include reverse_dns_node
```

Or from Python:

```python
from osint.core import Settings, Engine, load_exec_plugins
load_exec_plugins("plugins/examples")          # registers reverse_dns_node, domain_length_sh
eng = Engine(Settings(allow_subprocess=True))
print(eng.investigate_sync("example.com", include=["domain_length_sh"]).graph.stats())
```

## Examples here

| Directory | Runtime | Needs |
|-----------|---------|-------|
| [`reverse-dns-node/`](reverse-dns-node/) | Node.js | `node`, network |
| [`domain-length-sh/`](domain-length-sh/) | POSIX shell | `sh` (offline) |

Write your Rust/Go plugin the same way: read stdin, print the JSON result, ship a
`plugin.json` with `"command": ["./your-binary"]`.
