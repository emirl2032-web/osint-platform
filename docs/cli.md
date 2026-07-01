# CLI reference

```
osint <command> [options]
```

Global: `--version`. Most commands accept the capability flags `--offline`,
`--active`, `--allow-subprocess`.

## investigate

```
osint investigate <target> [options]
```

Run passive recon. The target type is auto-detected (domain, ip, url, email,
username, hash, cve) or set with `--type`.

| Option | Description |
|--------|-------------|
| `-t, --type` | force the entity type |
| `-d, --depth N` | expansion depth (BFS over discovered entities; default 1) |
| `--include a,b` | only run these plugins |
| `--exclude c` | skip these plugins |
| `-f, --format` | `table` (default), `json`, `md`, `html`, `csv` |
| `-o, --output PATH` | write a report (format inferred from extension) |
| `--save` | persist to the local DB |
| `--name` | investigation name (with `--save`) |
| `--active` | enable active/opt-in plugins |
| `--offline` | disable all network access |

```bash
osint investigate example.com
osint investigate example.com -o report.html
osint investigate report.txt --type file          # IOC triage of a file
osint investigate alice --type username --active   # opt-in social aggregation
```

## plugins

```bash
osint plugins                # list installed plugins
osint plugins info dns       # inspect one
```

## workflow

```bash
osint workflow templates                     # list built-in templates
osint workflow show domain-recon             # print as YAML
osint workflow run domain-recon example.com  # run a template
osint workflow run pipeline.yaml example.com -o out.html
```

## search / archive / ioc

```bash
osint search "acme"                  # full-text search saved investigations
osint archive example.com            # Wayback snapshot summary
osint ioc suspicious.txt             # extract IOCs from a file
cat log.txt | osint ioc -            # …or stdin
osint ioc data.txt -f json
```

## report

```bash
osint report run.json -f html -o report.html   # render a saved run.json
osint report run.json -f md                     # to stdout
```

## serve

```bash
osint serve --host 127.0.0.1 --port 8787
```

Starts the REST API (zero-dependency stdlib server, or FastAPI if installed).

## completions

```bash
osint completions zsh   >> ~/.zshrc
osint completions bash  >> ~/.bashrc
osint completions fish  > ~/.config/fish/completions/osint.fish
```

## Tips

- `NO_COLOR=1` disables colour; output is auto-plain when piped.
- `OSINT_HOME` relocates the data dir (default `~/.osint`).
- `OSINT_OFFLINE=1` / `OSINT_ALLOW_ACTIVE=1` override posture (useful in CI).
