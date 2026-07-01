"""IOC extraction — pull indicators of compromise out of text or files.

Fully offline and deterministic: a good first module to try, and the backbone of
DFIR triage. Understands *defanged* indicators (``hxxp``, ``1.2.3[.]4``,
``evil[dot]com``) which is how IOCs are shared in reports and threat intel.

The pure function :func:`extract_iocs` is reusable on its own (SDK/tests);
the plugin wraps it to emit graph entities with provenance.
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from osint.core import (
    BasePlugin,
    EntityType,
    IOType,
    Permission,
    PluginContext,
    PluginMeta,
    RateLimit,
)
from osint.core.types import Entity

# --------------------------------------------------------------------------- #
# Patterns
# --------------------------------------------------------------------------- #
_PATTERNS: dict[str, re.Pattern[str]] = {
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "ipv6": re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "url": re.compile(r"\bhttps?://[^\s\"'<>)\]]+", re.I),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[A-Za-z]{2,24}\b"
    ),
    "md5": re.compile(r"\b[A-Fa-f0-9]{32}\b"),
    "sha1": re.compile(r"\b[A-Fa-f0-9]{40}\b"),
    "sha256": re.compile(r"\b[A-Fa-f0-9]{64}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "btc": re.compile(r"\b(?:bc1[a-z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "eth": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "phone": re.compile(r"(?<!\d)\+?\d[\d\s().\-]{7,16}\d(?!\d)"),
    "filepath": re.compile(
        r"(?:[A-Za-z]:\\[^\s\"'<>|]+|/(?:[\w.\-]+/){2,}[\w.\-]+)"
    ),
}

# Map detector keys to graph entity types.
_TYPE_MAP = {
    "ipv4": EntityType.IP, "ipv6": EntityType.IP, "email": EntityType.EMAIL,
    "url": EntityType.URL, "domain": EntityType.DOMAIN, "md5": EntityType.HASH,
    "sha1": EntityType.HASH, "sha256": EntityType.HASH, "cve": EntityType.CVE,
    "btc": EntityType.CRYPTO_WALLET, "eth": EntityType.CRYPTO_WALLET,
    "phone": EntityType.PHONE, "filepath": EntityType.FILE,
}

# Common false-positive TLDs from file extensions, so "report.pdf" isn't a domain.
_FILE_EXT_TLDS = {
    "png", "jpg", "jpeg", "gif", "pdf", "doc", "docx", "xls", "xlsx", "zip",
    "exe", "dll", "js", "css", "html", "py", "json", "txt", "md", "csv",
}


def refang(text: str) -> str:
    """Undo common defanging so indicators match."""
    repl = {
        "hxxp": "http", "hXXp": "http", "[.]": ".", "(.)": ".", "{.}": ".",
        "[dot]": ".", "(dot)": ".", " dot ": ".", "[:]": ":", "[://]": "://",
        "[at]": "@", "(at)": "@", " at ": "@", "\\.": ".",
    }
    for k, v in repl.items():
        text = text.replace(k, v)
    return text


def _valid_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def _looks_like_file(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower()
    return tld in _FILE_EXT_TLDS


# Indicators whose digits would otherwise produce phone false-positives. We mask
# them out of the text before matching phone numbers.
_MASK_BEFORE_PHONE = ["url", "email", "ipv4", "ipv6", "md5", "sha1", "sha256",
                      "cve", "eth", "btc"]


def extract_iocs(text: str, *, do_refang: bool = True) -> dict[str, list[str]]:
    """Extract and validate indicators. Returns ``{ioc_type: [values...]}``."""
    if do_refang:
        text = refang(text)

    found: dict[str, set[str]] = {}
    for key, pattern in _PATTERNS.items():
        # Phone is the noisiest type; match it last against a text with the
        # higher-confidence indicators removed so we don't capture their digits.
        haystack = text
        if key == "phone":
            for mask in _MASK_BEFORE_PHONE:
                haystack = _PATTERNS[mask].sub(" ", haystack)

        for m in pattern.findall(haystack):
            value = m if isinstance(m, str) else m[0]
            value = value.strip().rstrip(".,);:'\"")
            if not value:
                continue
            if key == "ipv4" and not _valid_ipv4(value):
                continue
            if key == "domain":
                if _looks_like_file(value) or value.replace(".", "").isdigit():
                    continue
                value = value.lower()
            if key == "email":
                value = value.lower()
            if key == "phone":
                if value.count(".") >= 2 or _valid_ipv4(value.strip("+")):
                    continue
                digits = re.sub(r"\D", "", value)
                if not (8 <= len(digits) <= 15):
                    continue
            found.setdefault(_TYPE_MAP[key], set()).add(value)

    return {k: sorted(v) for k, v in found.items()}


class IocExtractPlugin(BasePlugin):
    meta = PluginMeta(
        name="ioc_extract",
        version="1.0.0",
        author="osint-platform",
        description="Extract & validate IPs, domains, URLs, emails, hashes, "
                    "CVEs, wallets, phones and file paths from text or files.",
        category="ioc",
        inputs=[IOType(EntityType.TEXT, "raw text"),
                IOType(EntityType.FILE, "path to a user-provided file")],
        outputs=[IOType(EntityType.IP), IOType(EntityType.DOMAIN),
                 IOType(EntityType.URL), IOType(EntityType.EMAIL),
                 IOType(EntityType.HASH), IOType(EntityType.CVE),
                 IOType(EntityType.CRYPTO_WALLET), IOType(EntityType.PHONE),
                 IOType(EntityType.FILE)],
        permissions=[Permission.FILESYSTEM_READ],
        rate_limit=RateLimit(concurrency=8),
        passive=True,
        tags=["dfir", "triage", "offline"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        if target.type == EntityType.FILE:
            path = Path(target.value)
            if not path.exists():
                ctx.log(f"file not found: {path}", "warn")
                return
            text = path.read_text(errors="replace")
            source_label = str(path)
        else:
            text = target.value
            source_label = "input text"

        iocs = extract_iocs(text)
        total = 0
        for etype, values in iocs.items():
            for value in values:
                ent = ctx.emit_entity(etype, value, confidence=0.7, tags=["ioc"])
                ctx.link(target, ent, "contains")
                total += 1
        ctx.add_evidence(
            "ioc_extraction",
            f"Extracted {total} indicators from {source_label}",
            entity=target,
        )
        ctx.set_data("counts", {k: len(v) for k, v in iocs.items()})
