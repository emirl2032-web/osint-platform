# User guide

## Install

```bash
pip install osint-platform            # core: zero dependencies
pip install 'osint-platform[all]'     # + pretty CLI, FastAPI, GraphQL, YAML, images
```

From source:

```bash
git clone https://github.com/osint-platform/osint-platform
cd osint-platform && pip install -e .
```

The core needs only **Python 3.10+**. Nothing else is required to investigate.

## Your first investigation

```bash
osint investigate example.com
```

This runs the passive plugins concurrently — DNS (over HTTPS), WHOIS (RDAP),
Certificate Transparency (crt.sh), HTTP fingerprinting, and the Wayback Machine —
and prints a summary: entities found, relationships, and evidence with sources.

Save it and search later:

```bash
osint investigate example.com --save --name "acme recon"
osint search "acme"
```

Produce a shareable report (self-contained HTML with an inline graph — opens
offline, no internet needed):

```bash
osint investigate example.com -o report.html
```

## Offline / DFIR triage

Everything works air-gapped. Extract indicators from a report or memory string —
including *defanged* ones (`hxxp`, `evil[.]com`):

```bash
osint ioc incident-notes.txt
cat alert.json | osint ioc -
osint investigate "$(cat notes.txt)" --type text --offline -o triage.html
```

## Posture & privacy

- **Passive by default.** Only `--active` enables intrusive plugins (e.g.
  username/social aggregation, which contacts third-party sites).
- **Local-first.** Data lives in `~/.osint/osint.db`. Nothing leaves your machine
  except the specific public sources a plugin queries.
- `--offline` guarantees no network access at all.

See [SECURITY.md](../SECURITY.md) for responsible-use guidance.

## The web console

```bash
osint serve                                  # start the API
python -m webbrowser apps/web/index.html     # open the console
```

## Where things live

| Path | What |
|------|------|
| `~/.osint/osint.db` | your investigations (SQLite) |
| `~/.osint/cache/` | response cache |
| `~/.osint/config.json` | settings (override with `OSINT_HOME`) |

## Next steps

- [CLI reference](cli.md) · [Workflow guide](workflow-guide.md)
- [Write a plugin](plugin-guide.md) · [REST/GraphQL API](api.md)
