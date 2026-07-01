"""Example 1 — run an investigation with the in-process SDK.

    python examples/01_investigate.py
"""
from osint.sdk import OsintClient

# Offline IOC triage (no network) — always works.
client = OsintClient(offline=True)
text = """
    Beacon to hxxp://malware[.]example[.]com from 185.220.101.5,
    operator admin@bad-domain.com, exploiting CVE-2021-44228.
"""
result = client.investigate(text, entity_type="text")
print("Stats:", result.graph.stats())
for ent in result.graph.entities.values():
    print(f"  {ent.type:14} {ent.value}  ({ent.confidence_label})")

# Render a self-contained HTML report.
from osint.reporting import write_report
write_report(result, "ioc-report.html", title="IOC Triage")
print("\nWrote ioc-report.html")

# --- Passive domain recon (needs network) -------------------------------------
# online = OsintClient()                       # network enabled by default
# recon = online.investigate("example.com")    # runs dns/whois/crtsh/wayback/...
# print(recon.graph.stats())
