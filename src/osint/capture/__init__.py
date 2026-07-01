"""Packet capture & traffic analysis subsystem.

Unlike the per-target plugins, capture is a streaming operation, so it lives in
its own module and is driven by the ``osint sniff`` command. It captures from a
network interface using whichever backend is available:

* **tshark** (Wireshark's CLI) — preferred, cross-platform   [external binary]
* **scapy** — if the ``scan`` extra is installed              [pip, needs root]
* **raw sockets** — Linux only                                [stdlib, needs root]

Capturing traffic requires elevated privileges and is gated behind ``--allow-raw``
plus an authorization reminder — only capture on networks you are authorized to
monitor.
"""
from __future__ import annotations

from .sniffer import (
    CaptureStats,
    Packet,
    available_backends,
    choose_backend,
    stream,
)

__all__ = ["Packet", "CaptureStats", "stream", "available_backends",
           "choose_backend"]
