"""Best-effort detection of what an input string *is*.

Used by the engine, CLI and SDK so ``osint investigate example.com`` and
``osint investigate 8.8.8.8`` just work without the user specifying a type.
"""
from __future__ import annotations

import ipaddress
import re

from .types import EntityType

_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9\-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,}$"
)
_URL = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
_HASH = re.compile(r"^[A-Fa-f0-9]{32}$|^[A-Fa-f0-9]{40}$|^[A-Fa-f0-9]{64}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
_USERNAME = re.compile(r"^@?[A-Za-z0-9_.\-]{2,40}$")


def infer_entity_type(value: str) -> str:
    v = value.strip()
    if _URL.match(v):
        return EntityType.URL
    if _EMAIL.match(v):
        return EntityType.EMAIL
    if _CVE.match(v):
        return EntityType.CVE
    try:
        ipaddress.ip_address(v)
        return EntityType.IP
    except ValueError:
        pass
    if _HASH.match(v):
        return EntityType.HASH
    if _DOMAIN.match(v):
        return EntityType.DOMAIN
    if _USERNAME.match(v):
        return EntityType.USERNAME
    return EntityType.TEXT
