"""Core data types for the OSINT platform.

These are intentionally dependency-free (pure standard library) so the engine
runs anywhere with zero installs. Entities are content-addressed: the same
(type, value) pair always produces the same id, which gives us free
deduplication and merging across plugins and investigations.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def utcnow() -> str:
    """ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return uuid.uuid4().hex


def entity_id(etype: str, value: str) -> str:
    """Deterministic, content-addressed id for an entity.

    Normalising here means two plugins that discover ``EXAMPLE.com`` and
    ``example.com`` converge on the same node.
    """
    norm = f"{etype.strip().lower()}:{str(value).strip().lower()}"
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #
class Permission(str, Enum):
    """Capabilities a plugin must declare up-front.

    The engine refuses to grant a capability the operator has not enabled, which
    is how "active interactions are opt-in" is enforced in code rather than
    documentation.
    """

    NETWORK = "network"          # outbound network requests
    FILESYSTEM_READ = "fs_read"  # read user-provided files / forensic images
    FILESYSTEM_WRITE = "fs_write"
    SUBPROCESS = "subprocess"    # spawn an external (polyglot) plugin binary
    CREDENTIALS = "credentials"  # read an API key from config
    RAW_SOCKET = "raw_socket"    # raw sockets / packet capture / SYN scan (needs root)


class EntityType:
    """Well-known entity types (open set — plugins may introduce more)."""

    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    URL = "url"
    EMAIL = "email"
    USERNAME = "username"
    PERSON = "person"
    ORG = "org"
    HASH = "hash"
    CVE = "cve"
    CERTIFICATE = "certificate"
    ASN = "asn"
    PHONE = "phone"
    CRYPTO_WALLET = "crypto_wallet"
    FILE = "file"
    PORT = "port"
    SERVICE = "service"
    MAC = "mac"
    VULNERABILITY = "vulnerability"
    TECHNOLOGY = "technology"
    SOCIAL_PROFILE = "social_profile"
    REPOSITORY = "repository"
    SNAPSHOT = "snapshot"
    HOST = "host"
    TEXT = "text"


def confidence_label(score: float) -> str:
    if score >= 0.85:
        return "confirmed"
    if score >= 0.6:
        return "high"
    if score >= 0.35:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


# --------------------------------------------------------------------------- #
# Plugin I/O descriptors
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class IOType:
    """Describes one input or output an entity-producing plugin understands."""

    type: str
    description: str = ""

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.type


@dataclass(frozen=True)
class RateLimit:
    """Per-plugin throttle. ``concurrency`` caps simultaneous in-flight calls."""

    per_second: float = 0.0   # 0 == unlimited
    per_minute: float = 0.0
    concurrency: int = 4
    burst: int = 1

    @property
    def min_interval(self) -> float:
        if self.per_second and self.per_second > 0:
            return 1.0 / self.per_second
        if self.per_minute and self.per_minute > 0:
            return 60.0 / self.per_minute
        return 0.0


# --------------------------------------------------------------------------- #
# Graph primitives
# --------------------------------------------------------------------------- #
@dataclass
class Entity:
    """A node in the investigation graph."""

    type: str
    value: str
    id: str = ""
    label: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    tags: list[str] = field(default_factory=list)
    source: str = ""           # plugin that produced it
    first_seen: str = field(default_factory=utcnow)
    last_seen: str = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        self.value = str(self.value)
        if not self.id:
            self.id = entity_id(self.type, self.value)
        if not self.label:
            self.label = self.value

    @property
    def confidence_label(self) -> str:
        return confidence_label(self.confidence)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Edge:
    """A directed, typed relationship between two entities."""

    source_id: str
    target_id: str
    type: str = "related_to"
    id: str = ""
    label: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    source: str = ""
    created_at: str = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        if not self.id:
            raw = f"{self.source_id}-{self.type}->{self.target_id}"
            self.id = hashlib.sha1(raw.encode()).hexdigest()[:16]
        if not self.label:
            self.label = self.type.replace("_", " ")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Evidence:
    """A traceable artefact supporting an entity or edge.

    Source tracking is first-class: every claim the platform makes should point
    back to where it came from. This is what makes output defensible for
    journalism, DFIR and legal contexts.
    """

    kind: str                          # "dns_record", "http_header", ...
    summary: str
    id: str = field(default_factory=new_id)
    entity_id: str | None = None
    edge_id: str | None = None
    source_plugin: str = ""
    url: str | None = None
    raw: Any = None
    collected_at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
