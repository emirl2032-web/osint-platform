# Examples

| File | What it shows | Network? |
|------|---------------|----------|
| [01_investigate.py](01_investigate.py) | In-process SDK, offline IOC triage, HTML report | No |
| [02_custom_plugin.py](02_custom_plugin.py) | Write & run a custom plugin in ~15 lines | No |
| [03_domain_recon.yaml](03_domain_recon.yaml) | A YAML workflow (DAG with a second hop) | Yes |
| [04_rest_api.py](04_rest_api.py) | Drive the REST API from the SDK | Yes (local API) |

Run from the repo root with the package importable (`pip install -e .` or
`PYTHONPATH=src`):

```bash
python examples/01_investigate.py
python examples/02_custom_plugin.py
osint workflow run examples/03_domain_recon.yaml example.com -o report.html
```

Polyglot (non-Python) plugin examples live in
[`../plugins/examples/`](../plugins/examples/).
