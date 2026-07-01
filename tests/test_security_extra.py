"""Extra coverage for the security toolkit's harder-to-reach branches."""
from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest


def test_stream_no_backend(monkeypatch):
    from osint.capture import sniffer
    monkeypatch.setattr(sniffer, "choose_backend", lambda b: None)

    async def go():
        agen = sniffer.stream(backend="auto")
        with pytest.raises(RuntimeError):
            await agen.__anext__()

    asyncio.run(go())


def test_scan_host_banner_and_product():
    from osint.plugins.port_scan import scan_host
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.0p1\r\n")
            time.sleep(0.05)
            conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        result = asyncio.run(scan_host("127.0.0.1", [port], timeout=1.0,
                                       banner=True))
        match = next(p for p in result.open_ports if p.port == port)
        assert "OpenSSH" in match.product or "SSH" in match.banner
    finally:
        srv.close()


def test_parse_certificate_empty(monkeypatch):
    import osint.plugins.tls_scan as t
    monkeypatch.setattr(t, "_decode_pem", lambda pem: {})
    info = t.parse_certificate(b"", "", "", None)
    assert info["days_left"] is None and info["subject_cn"] == ""


def test_guess_os_linux_banner():
    from osint.plugins.port_scan import PortResult, guess_os
    assert "Linux" in guess_os([PortResult(22, banner="OpenSSH 9 Ubuntu-3")])


def test_choose_backend_auto():
    from osint.capture.sniffer import available_backends, choose_backend
    chosen = choose_backend("auto")
    assert chosen is None or chosen in available_backends()


def test_is_private_or_local():
    from osint.core.authz import is_private_or_local
    assert is_private_or_local("127.0.0.1") is True
    assert is_private_or_local("10.0.0.5") is True
    assert is_private_or_local("8.8.8.8") is False
