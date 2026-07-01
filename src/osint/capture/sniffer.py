"""Packet sniffing backends + traffic statistics.

Exposes one unified async generator, :func:`stream`, that yields :class:`Packet`
objects regardless of the backend underneath (tshark / scapy / raw sockets). The
CLI consumes it to print live packets and a summary; the parsing and stats are
pure-Python and unit-tested without needing to actually capture.
"""
from __future__ import annotations

import asyncio
import shutil
import struct
import sys
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import dataclass, field


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Packet:
    ts: float = 0.0
    src: str = ""
    dst: str = ""
    proto: str = ""
    length: int = 0
    sport: int | None = None
    dport: int | None = None
    src_mac: str = ""
    dst_mac: str = ""

    def summary(self) -> str:
        ports = ""
        if self.sport or self.dport:
            ports = f" {self.sport or '?'}→{self.dport or '?'}"
        return f"{self.proto:5} {self.src:>15} → {self.dst:<15}{ports}  {self.length}B"


@dataclass
class CaptureStats:
    packets: int = 0
    bytes: int = 0
    by_proto: Counter = field(default_factory=Counter)
    talkers_src: Counter = field(default_factory=Counter)
    talkers_dst: Counter = field(default_factory=Counter)
    ports: Counter = field(default_factory=Counter)
    macs: Counter = field(default_factory=Counter)

    def update(self, pkt: Packet) -> None:
        self.packets += 1
        self.bytes += pkt.length
        self.by_proto[pkt.proto or "OTHER"] += 1
        if pkt.src:
            self.talkers_src[pkt.src] += 1
        if pkt.dst:
            self.talkers_dst[pkt.dst] += 1
        if pkt.dport:
            self.ports[pkt.dport] += 1
        for mac in (pkt.src_mac, pkt.dst_mac):
            if mac:
                self.macs[mac] += 1

    def summary(self) -> dict:
        return {
            "packets": self.packets,
            "bytes": self.bytes,
            "by_protocol": dict(self.by_proto.most_common()),
            "top_sources": self.talkers_src.most_common(10),
            "top_destinations": self.talkers_dst.most_common(10),
            "top_ports": self.ports.most_common(10),
            "active_macs": self.macs.most_common(20),
        }


# --------------------------------------------------------------------------- #
# Backend discovery
# --------------------------------------------------------------------------- #
def _scapy_available() -> bool:
    import importlib.util
    return importlib.util.find_spec("scapy") is not None


def available_backends() -> dict[str, bool]:
    return {
        "tshark": shutil.which("tshark") is not None,
        "scapy": _scapy_available(),
        "raw": sys.platform.startswith("linux"),
    }


def choose_backend(preferred: str = "auto") -> str | None:
    avail = available_backends()
    if preferred != "auto":
        return preferred if avail.get(preferred) else None
    for name in ("tshark", "scapy", "raw"):   # priority order
        if avail[name]:
            return name
    return None


_PROTO_FILTER = {"tcp": "tcp", "udp": "udp", "icmp": "icmp"}


# --------------------------------------------------------------------------- #
# tshark backend
# --------------------------------------------------------------------------- #
_TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst", "_ws.col.Protocol", "frame.len",
    "eth.src", "eth.dst", "tcp.srcport", "tcp.dstport", "udp.srcport",
    "udp.dstport",
]


def parse_tshark_line(line: str) -> Packet | None:
    """Parse one tab-separated tshark fields line into a Packet."""
    parts = line.rstrip("\n").split("\t")
    if len(parts) < len(_TSHARK_FIELDS) or not parts[1]:
        return None
    (ts, src, dst, proto, length, emac, dmac,
     tsp, tdp, usp, udp) = parts[:11]

    def _int(x: str) -> int | None:
        return int(x) if x.isdigit() else None

    return Packet(
        ts=float(ts) if ts else 0.0,
        src=src, dst=dst, proto=proto or "?",
        length=int(length) if length.isdigit() else 0,
        sport=_int(tsp) or _int(usp),
        dport=_int(tdp) or _int(udp),
        src_mac=emac, dst_mac=dmac,
    )


async def _stream_tshark(interface: str | None, proto: str | None,
                         count: int) -> AsyncIterator[Packet]:
    cmd = ["tshark", "-l", "-n", "-T", "fields", "-E", "separator=/t"]
    if interface:
        cmd += ["-i", interface]
    for f in _TSHARK_FIELDS:
        cmd += ["-e", f]
    if proto and proto in _PROTO_FILTER:
        cmd += ["-f", _PROTO_FILTER[proto]]
    if count:
        cmd += ["-c", str(count)]

    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        assert proc.stdout is not None
        async for raw in proc.stdout:
            pkt = parse_tshark_line(raw.decode("utf-8", "replace").replace("/t", "\t"))
            if pkt:
                yield pkt
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2)
            except (TimeoutError, asyncio.TimeoutError):
                proc.kill()


# --------------------------------------------------------------------------- #
# scapy backend
# --------------------------------------------------------------------------- #
def _scapy_to_packet(pkt) -> Packet:
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore

    p = Packet(ts=float(getattr(pkt, "time", 0.0)), length=len(pkt))
    if pkt.haslayer(Ether):
        p.src_mac = pkt[Ether].src
        p.dst_mac = pkt[Ether].dst
    if pkt.haslayer(IP):
        p.src, p.dst = pkt[IP].src, pkt[IP].dst
        p.proto = "IP"
    if pkt.haslayer(TCP):
        p.proto = "TCP"
        p.sport, p.dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        p.proto = "UDP"
        p.sport, p.dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
    elif pkt.haslayer(ICMP):
        p.proto = "ICMP"
    return p


async def _stream_scapy(interface: str | None, proto: str | None,
                        count: int) -> AsyncIterator[Packet]:
    from scapy.all import AsyncSniffer  # type: ignore

    loop = asyncio.get_event_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def cb(pkt) -> None:
        loop.call_soon_threadsafe(queue.put_nowait, _scapy_to_packet(pkt))

    sniffer = AsyncSniffer(iface=interface, filter=_PROTO_FILTER.get(proto or ""),
                           prn=cb, store=False)
    sniffer.start()
    seen = 0
    try:
        while not count or seen < count:
            pkt = await queue.get()
            seen += 1
            yield pkt
    finally:
        try:
            sniffer.stop()
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------- #
# raw socket backend (Linux)
# --------------------------------------------------------------------------- #
_IP_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP"}


def parse_ethernet_ip(frame: bytes) -> Packet | None:
    """Parse an Ethernet+IPv4 frame (raw AF_PACKET) into a Packet."""
    if len(frame) < 34:
        return None
    dst_mac = ":".join(f"{b:02x}" for b in frame[0:6])
    src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != 0x0800:          # only IPv4 here
        return Packet(length=len(frame), src_mac=src_mac, dst_mac=dst_mac,
                      proto="non-IP")
    ihl = (frame[14] & 0x0F) * 4
    proto_num = frame[23]
    src = ".".join(str(b) for b in frame[26:30])
    dst = ".".join(str(b) for b in frame[30:34])
    pkt = Packet(length=len(frame), src=src, dst=dst,
                 proto=_IP_PROTOS.get(proto_num, str(proto_num)),
                 src_mac=src_mac, dst_mac=dst_mac)
    l4 = 14 + ihl
    if proto_num in (6, 17) and len(frame) >= l4 + 4:
        pkt.sport, pkt.dport = struct.unpack("!HH", frame[l4:l4 + 4])
    return pkt


async def _stream_raw(interface: str | None, proto: str | None,
                      count: int) -> AsyncIterator[Packet]:
    import socket
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,  # type: ignore[attr-defined]
                      socket.ntohs(0x0003))
    if interface:
        s.bind((interface, 0))
    s.setblocking(False)
    loop = asyncio.get_event_loop()
    seen = 0
    try:
        while not count or seen < count:
            frame = await loop.sock_recv(s, 65535)
            pkt = parse_ethernet_ip(frame)
            if not pkt:
                continue
            if proto and pkt.proto.lower() != proto.lower():
                continue
            seen += 1
            yield pkt
    finally:
        s.close()


# --------------------------------------------------------------------------- #
# Unified entry point
# --------------------------------------------------------------------------- #
async def stream(
    interface: str | None = None,
    *,
    proto: str | None = None,
    count: int = 0,
    backend: str = "auto",
) -> AsyncIterator[Packet]:
    """Yield captured packets. ``count=0`` means until cancelled.

    Raises ``RuntimeError`` if no capture backend is available.
    """
    chosen = choose_backend(backend)
    if chosen is None:
        raise RuntimeError(
            "No capture backend available. Install Wireshark's 'tshark' "
            "(brew install wireshark / apt install tshark) or the scapy extra "
            "(pip install 'osint-platform[scan]'). Raw sockets need Linux + root."
        )
    impl = {"tshark": _stream_tshark, "scapy": _stream_scapy,
            "raw": _stream_raw}[chosen]
    async for pkt in impl(interface, proto, count):
        yield pkt
