"""Port scanning & service detection (nmap-style) — ACTIVE / opt-in.

A fast, concurrent TCP-connect scanner with banner grabbing and lightweight
service/version + OS guessing. Pure standard library, cross-platform, needs no
root. (An optional SYN/"stealth" scan via scapy is exposed through the ``osint
scan --syn`` CLI; it needs root and the ``scan`` extra.)

This is an **active** module: it connects directly to the target, so it only runs
with ``--active`` and prints an authorization reminder. Scan only what you own or
are authorized to test.

The reusable :func:`scan_host` coroutine powers both this plugin (graph
integration) and the dedicated ``osint scan`` command (nmap-like table UX).
"""
from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass, field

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

# A pragmatic "top services" list (well-known + common app ports).
COMMON_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 1025: "msrpc",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker",
    3000: "http-dev", 3306: "mysql", 3389: "rdp", 5060: "sip", 5432: "postgresql",
    5601: "kibana", 5900: "vnc", 5984: "couchdb", 6379: "redis", 7001: "weblogic",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9200: "elasticsearch", 11211: "memcached", 15672: "rabbitmq",
    27017: "mongodb", 5985: "winrm", 6443: "kubernetes",
}

DEFAULT_PORTS: list[int] = sorted(COMMON_PORTS)


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like ``22,80,443`` or ``1-1024`` or ``top``."""
    if not spec or spec == "top":
        return DEFAULT_PORTS
    if spec == "all":
        return list(range(1, 65536))
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.update(range(int(lo), int(hi) + 1))
        elif part:
            out.add(int(part))
    return sorted(p for p in out if 0 < p < 65536)


@dataclass
class PortResult:
    port: int
    state: str = "open"
    service: str = ""
    banner: str = ""
    product: str = ""


@dataclass
class ScanResult:
    host: str
    ip: str
    open_ports: list[PortResult] = field(default_factory=list)
    scanned: int = 0
    duration_ms: int = 0
    os_guess: str = ""


_BANNER_PRODUCTS = [
    (re.compile(r"SSH-[\d.]+-([\w.\-]+)", re.I), "{0}"),
    (re.compile(r"Server:\s*([^\r\n]+)", re.I), "{0}"),
    (re.compile(r"220[ -]([\w.\-]+ ?(?:FTP|SMTP)[^\r\n]*)", re.I), "{0}"),
    (re.compile(r"^([\w.\-]+ ?\d[\w.\-]*)", re.I), "{0}"),
]


def _product_from_banner(banner: str) -> str:
    for pattern, fmt in _BANNER_PRODUCTS:
        m = pattern.search(banner)
        if m:
            return fmt.format(m.group(1).strip())[:80]
    return ""


def guess_os(open_ports: list[PortResult]) -> str:
    """Very rough OS hint from open ports / banners ('basics', as requested)."""
    ports = {p.port for p in open_ports}
    banners = " ".join(p.banner for p in open_ports).lower()
    if {3389, 445} & ports or "microsoft" in banners or "windows" in banners:
        return "Windows (likely)"
    if "ubuntu" in banners or "debian" in banners:
        return "Linux/Debian (likely)"
    if "openssh" in banners and "windows" not in banners:
        return "Linux/Unix (likely)"
    if 22 in ports and 3389 not in ports:
        return "Linux/Unix (likely)"
    return "unknown"


async def _probe(ip: str, port: int, timeout: float, banner: bool) -> PortResult | None:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return None
    text = ""
    if banner:
        try:
            if port in (80, 8080, 8000, 8888, 3000, 9000):
                writer.write(b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n")
                await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=timeout)
            text = data.decode("latin-1", "replace").strip()
        except (TimeoutError, OSError, asyncio.TimeoutError):
            text = ""
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    except (OSError, TimeoutError, asyncio.TimeoutError):
        pass
    return PortResult(
        port=port, service=COMMON_PORTS.get(port, "unknown"),
        banner=text, product=_product_from_banner(text),
    )


async def scan_host(
    host: str,
    ports: list[int] | None = None,
    *,
    concurrency: int = 200,
    timeout: float = 1.0,
    banner: bool = True,
) -> ScanResult:
    """Concurrent TCP-connect scan of ``host``. Returns open ports + metadata."""
    ports = ports or DEFAULT_PORTS
    import time
    t0 = time.perf_counter()
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        ip = host

    sem = asyncio.Semaphore(concurrency)

    async def bound(port: int) -> PortResult | None:
        async with sem:
            return await _probe(ip, port, timeout, banner)

    results = await asyncio.gather(*(bound(p) for p in ports))
    open_ports = sorted((r for r in results if r), key=lambda r: r.port)
    return ScanResult(
        host=host, ip=ip, open_ports=open_ports, scanned=len(ports),
        duration_ms=int((time.perf_counter() - t0) * 1000),
        os_guess=guess_os(open_ports),
    )


class PortScanPlugin(BasePlugin):
    meta = PluginMeta(
        name="port_scan",
        version="1.0.0",
        author="osint-platform",
        description="Active TCP-connect port scan with banner grabbing & service "
                    "detection (opt-in; scan only authorized targets).",
        category="recon",
        inputs=[IOType(EntityType.IP), IOType(EntityType.DOMAIN),
                IOType(EntityType.HOST), IOType(EntityType.SUBDOMAIN)],
        outputs=[IOType(EntityType.PORT), IOType(EntityType.SERVICE)],
        permissions=[Permission.NETWORK],
        rate_limit=RateLimit(concurrency=1),
        passive=False,
        active=True,                       # connects to the target → opt-in
        config_schema={"ports": {"type": "str", "default": "top"},
                       "timeout": {"type": "float", "default": 1.0}},
        tags=["active", "scan", "intrusive", "recon"],
    )

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        spec = str(ctx.config.get("ports", "top"))
        timeout = float(ctx.config.get("timeout", 1.0))
        result = await scan_host(target.value, parse_ports(spec), timeout=timeout)

        for pr in result.open_ports:
            port_ent = ctx.emit_entity(
                EntityType.PORT, f"{result.ip}:{pr.port}", confidence=0.9,
                number=pr.port, service=pr.service, product=pr.product,
                banner=pr.banner[:200],
            )
            ctx.link(target, port_ent, "has_open_port")
            if pr.product:
                svc = ctx.emit_entity(EntityType.SERVICE, pr.product,
                                      confidence=0.7, port=pr.port)
                ctx.link(port_ent, svc, "runs")
            ctx.add_evidence(
                "port_scan",
                f"{pr.port}/tcp open {pr.service}"
                + (f" — {pr.product}" if pr.product else ""),
                entity=port_ent,
            )
        ctx.set_data("scan", {
            "ip": result.ip, "scanned": result.scanned,
            "open": len(result.open_ports), "os_guess": result.os_guess,
            "duration_ms": result.duration_ms,
        })
        ctx.add_evidence(
            "port_scan",
            f"{len(result.open_ports)}/{result.scanned} ports open on "
            f"{result.ip} · OS: {result.os_guess}",
            entity=target,
        )
