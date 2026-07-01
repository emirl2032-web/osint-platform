# Security toolkit (Kali-style modules)

The toolkit extends the passive OSINT core with **active** reconnaissance,
network analysis and threat-intelligence — without changing the architecture.
Everything that fits the "target → entities" model is just another **plugin** and
flows into the same graph, database, reporting and REST API. Packet capture, the
one streaming operation, lives in its own `capture/` subsystem.

> ⚠️ **Authorization.** Port scanning, service probing and packet capture are only
> legal against systems you own or are explicitly authorized to test. These
> features are opt-in (`--active` / `--allow-raw`) and print a reminder. See
> [SECURITY.md](../SECURITY.md).

## How the new modules interface with the old ones

```
                 same engine · same graph · same DB · same reports · same API
   ┌──────────────────────────────────────────────────────────────────────┐
   │  Plugins (target → entities)                                          │
   │    passive (existing):  dns whois crtsh http_fingerprint wayback …    │
   │    NEW passive:         tls_scan  email_harvest  shodan  virustotal   │
   │    NEW active (opt-in):  port_scan                                    │
   └──────────────────────────────────────────────────────────────────────┘
   ┌──────────────────────────────────────────────────────────────────────┐
   │  capture/  (streaming — NOT a plugin)   →  osint sniff                │
   │    backends: tshark | scapy | raw sockets                            │
   └──────────────────────────────────────────────────────────────────────┘
```

Because the new scanners are plugins, they compose with everything that already
exists: `osint investigate <host> --active` runs `port_scan` + `tls_scan`
alongside DNS/WHOIS/etc. and merges open ports, certificates and CVEs into one
graph you can export to HTML/JSON or query over the API. Workflows can chain
them (e.g. crt.sh subdomains → TLS scan each).

## New modules

| Module | Command / how to run | Posture | Notes |
|--------|----------------------|---------|-------|
| **port_scan** | `osint scan <host>` or `investigate --active` | active | TCP-connect, banners, service + OS guess; `--syn` via scapy |
| **tls_scan** | auto on domains; `investigate` | passive | cert subject/issuer/SAN/validity/fingerprint, TLS version/cipher |
| **email_harvest** | `investigate --include email_harvest` | passive | scrapes a domain's own contact/about pages |
| **shodan** | `osint intel <ip>` | passive | needs `SHODAN_API_KEY` |
| **virustotal** | `osint intel <hash/ip/domain>` | passive | needs `VT_API_KEY` |
| **username_search** | `investigate <user> --active` | active | public-API social profiles (Sherlock-style) |
| **capture** (sniff) | `sudo osint sniff -i en0 --allow-raw` | raw | tshark/scapy/raw; live stats |

## Commands

```bash
# Port scan (only your own / authorized hosts)
osint scan 192.168.1.10                 # top ports
osint scan 10.0.0.5 -p 1-1024           # range
osint scan host --syn                    # SYN scan (needs scapy + root)
osint scan host -o scan.json             # save results

# Packet capture & traffic analysis
sudo osint sniff -i en0 --allow-raw                 # live, until Ctrl-C
sudo osint sniff -i eth0 --proto tcp -c 500 --allow-raw
sudo osint sniff --duration 30 --quiet --allow-raw  # 30s, summary only

# Threat intel (set keys first)
export SHODAN_API_KEY=...   VT_API_KEY=...
osint intel 8.8.8.8
osint intel 44d88612fea8a8f36de82e1278abb02f

# Everything, with active modules, in one graph
osint investigate scanme.example.com --active -o report.html

# Interactive menu
osint menu
```

## New dependencies

The core stays **zero-dependency**. The toolkit adds *optional* extras:

| Need | Install | Required for |
|------|---------|--------------|
| Packet capture (recommended) | `brew install wireshark` / `apt install tshark` | `osint sniff` (tshark backend) |
| SYN scan + scapy capture | `pip install 'osint-platform[scan]'` (scapy) + root | `osint scan --syn`, scapy sniff backend |
| Raw-socket capture | none (stdlib) — Linux + root only | `osint sniff --backend raw` |
| Shodan / VirusTotal | none — just API keys | `osint intel` |

Port scanning, TLS scraping, email harvesting and threat-intel lookups need **no
extra packages** — they're pure standard library. Run `osint sniff` with no
backend installed and it tells you exactly what to install.
