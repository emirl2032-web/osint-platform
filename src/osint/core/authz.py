"""Authorization & responsible-use helpers for active/offensive features.

Port scanning, packet capture and service probing are legitimate security tools —
and illegal to run against systems you do not own or have written permission to
test. The platform keeps these behind explicit opt-in flags (``--active`` /
``--allow-raw``) and surfaces a short reminder before they run. This is enforced
in code, not just docs (see SECURITY.md and core/config.py).
"""
from __future__ import annotations

NOTICE = (
    "AUTHORIZATION REQUIRED: only scan, probe, or capture traffic on systems you "
    "own or are explicitly authorized to test. Unauthorized access or scanning is "
    "illegal in most jurisdictions. You are responsible for your use of this tool."
)


def authorization_notice() -> str:
    return NOTICE


def is_private_or_local(host: str) -> bool:
    """True if ``host`` is a private/loopback IP — the safe default test target.

    Used to soften warnings for lab/localhost use and to flag when a scan is
    pointed at the public internet.
    """
    import ipaddress
    import socket

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except (OSError, ValueError):
            return False
    return ip.is_private or ip.is_loopback or ip.is_link_local
