"""Tests for the security toolkit: port scan, TLS scrape, capture, threat-intel."""
from __future__ import annotations

import asyncio
import socket
import struct

from osint.core import Cache, Settings, all_plugins, discover
from osint.core.plugin import PluginContext, Response
from osint.core.ratelimit import PluginLimiter
from osint.core.types import Entity

discover()


def _ctx(plugin: str, target: Entity, tmp_path, **skw) -> PluginContext:
    cls = all_plugins()[plugin]
    settings = Settings(offline=False, home=tmp_path, cache_ttl=0, **skw)
    return PluginContext(target, settings, Cache(tmp_path, 0),
                         PluginLimiter(cls.meta.rate_limit), cls.meta)


# --------------------------------------------------------------------------- #
# port scanner
# --------------------------------------------------------------------------- #
def test_parse_ports():
    from osint.plugins.port_scan import DEFAULT_PORTS, parse_ports
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("80-82") == [80, 81, 82]
    assert parse_ports("top") == DEFAULT_PORTS
    assert parse_ports("all")[:1] == [1]


def test_scan_host_finds_open_port():
    from osint.plugins.port_scan import scan_host
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    try:
        result = asyncio.run(scan_host("127.0.0.1", [port], timeout=0.5,
                                       banner=False))
        assert any(p.port == port for p in result.open_ports)
        assert result.scanned == 1
    finally:
        srv.close()


def test_guess_os_and_banner():
    from osint.plugins.port_scan import PortResult, _product_from_banner, guess_os
    assert "Windows" in guess_os([PortResult(3389), PortResult(445)])
    assert "Linux" in guess_os([PortResult(22, banner="SSH-2.0-OpenSSH_8.9")])
    assert "OpenSSH" in _product_from_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu")


def test_port_scan_plugin_emits(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    try:
        target = Entity("ip", "127.0.0.1")
        ctx = _ctx("port_scan", target, tmp_path)
        ctx.settings.plugins["port_scan"] = {"ports": str(port), "timeout": 0.5}
        asyncio.run(all_plugins()["port_scan"]().run(target, ctx))
        ports = [e for e in ctx.result.entities if e.type == "port"]
        assert any(str(port) in p.value for p in ports)
    finally:
        srv.close()


# --------------------------------------------------------------------------- #
# TLS scraper
# --------------------------------------------------------------------------- #
def test_parse_certificate(monkeypatch):
    import osint.plugins.tls_scan as t

    fake = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "DigiCert Inc"),),),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
        "notBefore": "Jan  1 00:00:00 2024 GMT",
        "notAfter": "Jan  1 00:00:00 2099 GMT",
        "serialNumber": "0ABCDEF",
    }
    monkeypatch.setattr(t, "_decode_pem", lambda pem: fake)
    info = t.parse_certificate(b"\x01\x02\x03", "PEM", "TLSv1.3",
                               ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256))
    assert info["subject_cn"] == "example.com"
    assert info["issuer"] == "DigiCert Inc"
    assert "www.example.com" in info["sans"]
    assert info["tls_version"] == "TLSv1.3"
    assert info["days_left"] and info["days_left"] > 0
    assert len(info["sha256"]) == 64


def test_tls_plugin_emits(tmp_path, monkeypatch):
    import osint.plugins.tls_scan as t

    monkeypatch.setattr(t, "fetch_certificate", lambda host, port, timeout: {
        "subject_cn": "example.com", "issuer": "CA", "sans": ["api.example.com"],
        "not_before": "", "not_after": "Jan  1 00:00:00 2099 GMT", "days_left": 999,
        "serial": "1", "sha256": "a" * 64, "tls_version": "TLSv1.3", "cipher": "x"})
    target = Entity("domain", "example.com")
    ctx = _ctx("tls_scan", target, tmp_path)
    asyncio.run(all_plugins()["tls_scan"]().run(target, ctx))
    assert any(e.type == "certificate" for e in ctx.result.entities)
    assert any(e.value == "api.example.com" for e in ctx.result.entities)


# --------------------------------------------------------------------------- #
# packet capture
# --------------------------------------------------------------------------- #
def test_parse_tshark_line():
    from osint.capture.sniffer import parse_tshark_line
    line = ("1700000000.1\t1.2.3.4\t5.6.7.8\tTCP\t74\t"
            "aa:bb:cc:dd:ee:ff\t11:22:33:44:55:66\t1234\t80\t\t")
    pkt = parse_tshark_line(line)
    assert pkt and pkt.src == "1.2.3.4" and pkt.dst == "5.6.7.8"
    assert pkt.proto == "TCP" and pkt.dport == 80 and pkt.length == 74
    assert parse_tshark_line("\t\t\t\t") is None


def test_parse_ethernet_ip():
    from osint.capture.sniffer import parse_ethernet_ip
    eth = b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00"
    ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + bytes([1, 2, 3, 4]) \
        + bytes([5, 6, 7, 8])
    tcp = struct.pack("!HH", 1234, 80)
    pkt = parse_ethernet_ip(eth + ip + tcp + b"\x00" * 6)
    assert pkt and pkt.src == "1.2.3.4" and pkt.dst == "5.6.7.8"
    assert pkt.proto == "TCP" and pkt.sport == 1234 and pkt.dport == 80


def test_capture_stats():
    from osint.capture.sniffer import CaptureStats, Packet
    stats = CaptureStats()
    stats.update(Packet(proto="TCP", src="1.1.1.1", dst="2.2.2.2", length=100, dport=443))
    stats.update(Packet(proto="UDP", src="1.1.1.1", dst="3.3.3.3", length=50, dport=53))
    s = stats.summary()
    assert s["packets"] == 2 and s["bytes"] == 150
    assert s["by_protocol"]["TCP"] == 1
    assert s["top_sources"][0] == ("1.1.1.1", 2)


def test_backends():
    from osint.capture.sniffer import available_backends, choose_backend
    b = available_backends()
    assert set(b) == {"tshark", "scapy", "raw"}
    assert choose_backend("nonexistent") is None


# --------------------------------------------------------------------------- #
# threat intel + harvester (mocked HTTP)
# --------------------------------------------------------------------------- #
def test_shodan_plugin(tmp_path):
    target = Entity("ip", "8.8.8.8")
    ctx = _ctx("shodan", target, tmp_path, secrets={"SHODAN_API_KEY": "k"})

    async def fake_json(url, **kw):
        return {"org": "Google LLC", "ports": [53, 443], "hostnames": ["dns.google"],
                "vulns": ["CVE-2021-1234"], "country_name": "US"}

    ctx.http_json = fake_json
    asyncio.run(all_plugins()["shodan"]().run(target, ctx))
    values = {e.value for e in ctx.result.entities}
    assert "Google LLC" in values and "dns.google" in values
    assert any(e.type == "cve" for e in ctx.result.entities)


def test_shodan_skips_without_key(tmp_path):
    target = Entity("ip", "8.8.8.8")
    ctx = _ctx("shodan", target, tmp_path)  # no key
    asyncio.run(all_plugins()["shodan"]().run(target, ctx))
    assert not ctx.result.entities


def test_virustotal_plugin(tmp_path):
    target = Entity("hash", "44d88612fea8a8f36de82e1278abb02f")
    ctx = _ctx("virustotal", target, tmp_path, secrets={"VT_API_KEY": "k"})

    async def fake_json(url, **kw):
        assert kw["headers"]["x-apikey"] == "k"
        return {"data": {"attributes": {"last_analysis_stats":
                {"malicious": 40, "suspicious": 2, "harmless": 20},
                "reputation": -50}}}

    ctx.http_json = fake_json
    asyncio.run(all_plugins()["virustotal"]().run(target, ctx))
    assert target.attrs["vt_verdict"] == "malicious"
    assert any(e.type == "vulnerability" for e in ctx.result.entities)


def test_email_harvest(tmp_path):
    target = Entity("domain", "example.com")
    ctx = _ctx("email_harvest", target, tmp_path)

    async def fake_get(url, **kw):
        if url.startswith("https://example.com"):
            return Response(url, 200, {},
                            "Contact info@example.com or sales@example.com today")
        return Response(url, 404, {}, "")

    ctx.http_get = fake_get
    asyncio.run(all_plugins()["email_harvest"]().run(target, ctx))
    emails = {e.value for e in ctx.result.entities if e.type == "email"}
    assert "info@example.com" in emails and "sales@example.com" in emails
    assert ctx.result.data["emails"]["total"] >= 2


def test_capability_gate_raw():
    from osint.core import Permission
    assert Settings().grants(Permission.RAW_SOCKET) is False
    assert Settings(allow_raw=True).grants(Permission.RAW_SOCKET) is True
