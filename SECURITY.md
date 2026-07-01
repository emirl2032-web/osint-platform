# Security & Responsible Use

osint-platform is built for **legitimate** open-source intelligence work:
security research, DFIR, incident response, threat intelligence, investigative
journalism, academic research, and bug-bounty reconnaissance on assets you are
authorised to assess.

## Design principles that enforce this

These are enforced in code, not just policy:

- **Passive by default.** The default `osint investigate` only performs passive
  collection of publicly available information. Plugins that probe, scan, or
  authenticate must declare `active=True` and are skipped unless the operator
  passes `--active`.
- **Capability gating.** Every plugin declares the permissions it needs
  (`network`, `fs_read`, `subprocess`, …). The engine refuses any capability the
  operator hasn't enabled. `--offline` disables all network access; running
  external/polyglot plugins requires `--allow-subprocess`.
- **Source tracking.** Every entity and claim carries provenance (which plugin,
  which URL, when). Findings are meant to be verified, not trusted blindly.
- **Local-first.** Data stays on your machine in a single SQLite file. Nothing
  is sent anywhere except the specific public sources a plugin queries.
- **Rate limiting.** Built-in throttling keeps us a good citizen of the free
  community services (crt.sh, RDAP, the Wayback Machine) the platform relies on.

## What this project will not help you do

We do not accept contributions whose primary purpose is stalking, harassment,
doxxing of private individuals, credential stuffing, unauthorised access,
denial-of-service, mass surveillance, or evading detection for malicious ends.
The `username_search` module is intentionally limited to platforms with public
APIs and is opt-in for exactly this reason.

You are responsible for complying with the laws of your jurisdiction, the terms
of service of the sources you query, and any applicable authorisation
requirements before investigating a target.

## Reporting a vulnerability

Please report security issues privately to **security@osint-platform.dev**
(placeholder) rather than opening a public issue. We aim to acknowledge within
72 hours. Include a description, reproduction steps, and impact. We support
coordinated disclosure and will credit reporters who wish to be named.
