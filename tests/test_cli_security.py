"""CLI tests for the security toolkit commands (offline / localhost only)."""
from __future__ import annotations

import json
import socket

from osint.cli.main import main


def test_scan_localhost(capsys):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    try:
        code = main(["scan", "127.0.0.1", "-p", str(port), "--yes"])
        out = capsys.readouterr().out
        assert code == 0
        assert str(port) in out
    finally:
        srv.close()


def test_scan_public_refused_without_yes(capsys):
    # a public hostname without --yes must be refused (exit 2)
    code = main(["scan", "example.com", "-p", "80", "--timeout", "0.1"])
    assert code == 2
    assert "authorized" in capsys.readouterr().out.lower()


def test_scan_writes_json(capsys, tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    out = tmp_path / "scan.json"
    try:
        main(["scan", "127.0.0.1", "-p", str(port), "--yes", "-o", str(out)])
        data = json.loads(out.read_text())
        assert data["ip"] == "127.0.0.1"
        assert any(p["port"] == port for p in data["open_ports"])
    finally:
        srv.close()


def test_intel_offline_skips(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_HOME", str(tmp_path))
    # no API keys -> plugins skip, command still exits 0
    assert main(["intel", "8.8.8.8", "--offline"]) == 0


def test_sniff_no_backend(capsys, monkeypatch):
    monkeypatch.setattr("osint.capture.choose_backend", lambda backend: None)
    code = main(["sniff", "-c", "1"])
    assert code == 1
    assert "backend" in capsys.readouterr().out.lower()


def test_sniff_gated_without_allow_raw(capsys, monkeypatch):
    monkeypatch.setattr("osint.capture.choose_backend", lambda backend: "tshark")
    code = main(["sniff", "-c", "1"])
    assert code == 2
    assert "allow-raw" in capsys.readouterr().out.lower()


def test_capture_summary_printer():
    from osint.capture.sniffer import CaptureStats, Packet
    from osint.cli.main import _print_capture_summary

    stats = CaptureStats()
    stats.update(Packet(proto="TCP", src="1.1.1.1", dst="2.2.2.2", length=99,
                        dport=443, src_mac="aa:bb:cc:dd:ee:ff"))
    _print_capture_summary(stats)  # should not raise


def test_help_lists_security(capsys):
    assert main(["help"]) == 0
    out = capsys.readouterr().out
    assert "scan" in out and "sniff" in out and "intel" in out


def test_menu_quits_cleanly(capsys, monkeypatch):
    # feed the "quit" option (item 7) then EOF
    monkeypatch.setattr("builtins.input", lambda *a: "7")
    assert main(["menu"]) == 0
