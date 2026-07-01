# Workflow guide

A workflow is a reusable, dependency-aware investigation pipeline — a DAG of
steps. Independent steps at the same level run **concurrently**; results flow
into one shared graph. Workflows are plain YAML or JSON, so they're reviewable,
diffable and shareable, and they map 1:1 onto the visual builder (each node = one
step).

## Format

```yaml
name: domain-recon-plus
version: 1.0.0
description: Passive footprint with second-hop subdomain fingerprinting.
active: false                 # may this workflow run active plugins?
steps:
  - id: dns                   # unique step id
    plugin: dns               # plugin name (see `osint plugins`)
    input: $target            # feed the seed target
  - id: certs
    plugin: crtsh
    input: $target
  - id: subdomain_fp
    plugin: http_fingerprint
    input: $certs             # consume the OUTPUT of the `certs` step…
    input_type: subdomain     # …filtered to just subdomain entities
    retries: 2
```

### Inputs

- `input: $target` — run the plugin on the seed target.
- `input: $some_step` — run the plugin on every entity produced by `some_step`.
  This implicitly adds a dependency on `some_step`.
- `input_type: <type>` — only feed upstream outputs of this entity type.

### Execution order

Steps are topologically sorted into levels; each level runs concurrently. Cycles
and unknown dependencies are rejected by `Workflow.validate()`.

## Running

```bash
# a file
osint workflow run examples/03_domain_recon.yaml example.com -o report.html

# a built-in template
osint workflow run domain-recon example.com
osint workflow templates            # list templates
osint workflow show domain-recon    # print a template as YAML
```

From Python / the SDK:

```python
from osint.sdk import OsintClient
run = OsintClient().run_workflow("examples/03_domain_recon.yaml", "example.com")
print(run.graph.stats())
```

## Built-in templates

| Template | What it does |
|----------|--------------|
| `domain-recon` | DNS, WHOIS, certs, fingerprint, archive + subdomain fingerprint |
| `ioc-triage` | Extract IOCs from text, then resolve the discovered domains |

## Caching, retries, scheduling

- **Caching** is automatic (`~/.osint/cache`); re-running a workflow is cheap and
  avoids re-hitting public sources. `Settings.cache_ttl = 0` disables it.
- **Retries** per step via `retries:` (transient errors back off exponentially).
- **Scheduling**: workflows are ordinary commands — schedule them with `cron`,
  `systemd` timers, CI, or any orchestrator. (A built-in scheduler is on the
  roadmap.)

## Import / export

`Workflow.from_file(path)` and `wf.save(path)` handle both `.yaml` and `.json`.
YAML works out of the box via a bundled dependency-free subset parser; install
the `yaml` extra (PyYAML) for full YAML.
