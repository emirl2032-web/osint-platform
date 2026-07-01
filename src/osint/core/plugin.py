"""The Universal Plugin SDK.

A plugin is a small async class that declares what it consumes, what it
produces, and what capabilities it needs — then emits entities, edges and
evidence into a context. Plugins **register themselves** simply by subclassing
:class:`BasePlugin`.

    from osint.core import BasePlugin, PluginMeta, IOType, EntityType, Permission

    class ReverseDns(BasePlugin):
        meta = PluginMeta(
            name="reverse_dns",
            version="1.0.0",
            author="you <you@example.com>",
            description="Resolve PTR records for an IP.",
            inputs=[IOType(EntityType.IP)],
            outputs=[IOType(EntityType.DOMAIN)],
            permissions=[Permission.NETWORK],
            passive=True,
        )

        async def run(self, target, ctx):
            host = await ctx.resolve_ptr(target.value)
            if host:
                d = ctx.emit_entity(EntityType.DOMAIN, host, confidence=0.8)
                ctx.link(target, d, "resolves_to")
"""
from __future__ import annotations

import asyncio
import json as _json
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from .errors import PermissionDenied, PluginError
from .ratelimit import PluginLimiter
from .types import (
    Edge,
    Entity,
    Evidence,
    IOType,
    Permission,
    RateLimit,
    utcnow,
)

# Plugins register themselves here on subclassing. registry.py reads this map;
# keeping it in this module avoids an import cycle.
PLUGIN_REGISTRY: dict[str, type[BasePlugin]] = {}


# --------------------------------------------------------------------------- #
# Metadata
# --------------------------------------------------------------------------- #
@dataclass
class PluginMeta:
    name: str
    version: str
    author: str
    description: str = ""
    category: str = "misc"
    inputs: list[IOType] = field(default_factory=list)
    outputs: list[IOType] = field(default_factory=list)
    permissions: list[Permission] = field(default_factory=list)
    rate_limit: RateLimit = field(default_factory=RateLimit)
    config_schema: dict[str, Any] = field(default_factory=dict)
    # Posture flags. ``passive`` collection of public data is the default;
    # anything that probes, scans or authenticates must set ``active=True`` so
    # the engine can require explicit opt-in.
    passive: bool = True
    active: bool = False
    tags: list[str] = field(default_factory=list)
    license: str = "MIT"
    homepage: str = ""

    def __post_init__(self) -> None:
        self.inputs = [IOType(i) if isinstance(i, str) else i for i in self.inputs]
        self.outputs = [IOType(o) if isinstance(o, str) else o for o in self.outputs]

    def accepts(self, entity_type: str) -> bool:
        return any(i.type in (entity_type, "*") for i in self.inputs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "category": self.category,
            "inputs": [i.type for i in self.inputs],
            "outputs": [o.type for o in self.outputs],
            "permissions": [p.value for p in self.permissions],
            "rate_limit": {
                "per_second": self.rate_limit.per_second,
                "per_minute": self.rate_limit.per_minute,
                "concurrency": self.rate_limit.concurrency,
            },
            "passive": self.passive,
            "active": self.active,
            "tags": self.tags,
            "license": self.license,
            "homepage": self.homepage,
            "config_schema": self.config_schema,
        }


# --------------------------------------------------------------------------- #
# Results & HTTP
# --------------------------------------------------------------------------- #
@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    from_cache: bool = False

    def json(self) -> Any:
        return _json.loads(self.text)


@dataclass
class PluginResult:
    plugin: str
    ok: bool = True
    entities: list[Entity] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    skipped: str | None = None
    started_at: str = ""
    finished_at: str = ""
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin": self.plugin,
            "ok": self.ok,
            "skipped": self.skipped,
            "counts": {
                "entities": len(self.entities),
                "edges": len(self.edges),
                "evidence": len(self.evidence),
            },
            "entities": [e.to_dict() for e in self.entities],
            "edges": [e.to_dict() for e in self.edges],
            "evidence": [e.to_dict() for e in self.evidence],
            "data": self.data,
            "errors": self.errors,
            "duration_ms": self.duration_ms,
        }


# --------------------------------------------------------------------------- #
# Execution context
# --------------------------------------------------------------------------- #
class PluginContext:
    """Everything a plugin needs to do its job, handed in by the engine.

    The context is the *only* sanctioned way for a plugin to touch the network,
    so capability gating and rate limiting can be enforced centrally.
    """

    def __init__(
        self,
        target: Entity,
        settings: Any,
        cache: Any,
        limiter: PluginLimiter,
        meta: PluginMeta,
        logger: Callable[[str, str], None] | None = None,
    ) -> None:
        self.target = target
        self.settings = settings
        self.cache = cache
        self.limiter = limiter
        self.meta = meta
        self.result = PluginResult(plugin=meta.name)
        self._logger = logger or (lambda msg, lvl: None)
        self._seen_entities: set[str] = set()
        self._seen_edges: set[str] = set()

    # -- config & secrets -------------------------------------------------- #
    @property
    def config(self) -> dict[str, Any]:
        return self.settings.plugin_config(self.meta.name)

    def secret(self, key: str, default: str | None = None) -> str | None:
        return self.settings.secret(key, default)

    def log(self, message: str, level: str = "info") -> None:
        self._logger(message, level)

    # -- emit -------------------------------------------------------------- #
    def emit_entity(
        self,
        etype: str,
        value: str,
        *,
        confidence: float = 0.6,
        label: str = "",
        tags: Iterable[str] | None = None,
        **attrs: Any,
    ) -> Entity:
        ent = Entity(
            type=etype,
            value=value,
            label=label,
            confidence=confidence,
            tags=list(tags or []),
            source=self.meta.name,
            attrs=attrs,
        )
        if ent.id not in self._seen_entities:
            self._seen_entities.add(ent.id)
            self.result.entities.append(ent)
        return ent

    def link(
        self,
        source: Entity | str,
        target: Entity | str,
        etype: str = "related_to",
        *,
        confidence: float = 0.6,
        **attrs: Any,
    ) -> Edge:
        sid = source.id if isinstance(source, Entity) else source
        tid = target.id if isinstance(target, Entity) else target
        edge = Edge(
            source_id=sid,
            target_id=tid,
            type=etype,
            confidence=confidence,
            source=self.meta.name,
            attrs=attrs,
        )
        if edge.id not in self._seen_edges:
            self._seen_edges.add(edge.id)
            self.result.edges.append(edge)
        return edge

    def add_evidence(
        self,
        kind: str,
        summary: str,
        *,
        entity: Entity | None = None,
        url: str | None = None,
        raw: Any = None,
    ) -> Evidence:
        ev = Evidence(
            kind=kind,
            summary=summary,
            entity_id=entity.id if entity else None,
            source_plugin=self.meta.name,
            url=url,
            raw=raw,
        )
        self.result.evidence.append(ev)
        return ev

    def set_data(self, key: str, value: Any) -> None:
        self.result.data[key] = value

    # -- network (gated) --------------------------------------------------- #
    def _require_network(self) -> None:
        if not self.settings.grants(Permission.NETWORK):
            raise PermissionDenied(
                f"{self.meta.name}: network access is disabled (offline mode)"
            )

    async def http_get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cache_ttl: int | None = None,
        record_evidence: bool = False,
    ) -> Response:
        self._require_network()
        ckey = self.cache.key("GET", url, _json.dumps(headers or {}, sort_keys=True))
        cached = self.cache.get(ckey)
        if cached is not None:
            return Response(**cached, from_cache=True)

        async with self.limiter.slot():
            resp = await asyncio.to_thread(self._blocking_get, url, headers)

        self.cache.set(
            ckey,
            {
                "url": resp.url,
                "status": resp.status,
                "headers": resp.headers,
                "text": resp.text,
            },
            ttl=cache_ttl,
        )
        if record_evidence:
            self.add_evidence("http_response", f"GET {url} -> {resp.status}", url=url)
        return resp

    async def http_json(self, url: str, **kw: Any) -> Any:
        resp = await self.http_get(url, **kw)
        return resp.json()

    def _blocking_get(
        self, url: str, headers: dict[str, str] | None
    ) -> Response:
        req = urllib.request.Request(url, method="GET")
        req.add_header("User-Agent", self.settings.user_agent)
        req.add_header("Accept", "*/*")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=self.settings.http_timeout) as r:
                body = r.read()
                charset = r.headers.get_content_charset() or "utf-8"
                return Response(
                    url=r.geturl(),
                    status=r.status,
                    headers={k.lower(): v for k, v in r.headers.items()},
                    text=body.decode(charset, errors="replace"),
                )
        except urllib.error.HTTPError as e:  # 4xx/5xx still carry a useful body
            body = e.read().decode("utf-8", errors="replace") if e.fp else ""
            return Response(
                url=url,
                status=e.code,
                headers={k.lower(): v for k, v in (e.headers or {}).items()},
                text=body,
            )
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise PluginError(f"GET {url} failed: {e}") from e

    # -- dns helpers (stdlib, no third-party resolver needed) -------------- #
    async def resolve_a(self, host: str) -> list[str]:
        self._require_network()
        return await asyncio.to_thread(self._blocking_resolve_a, host)

    def _blocking_resolve_a(self, host: str) -> list[str]:
        import socket

        ips: set[str] = set()
        try:
            for *_info, sockaddr in socket.getaddrinfo(host, None):
                ips.add(sockaddr[0])
        except socket.gaierror:
            return []
        return sorted(ips)

    async def resolve_ptr(self, ip: str) -> str | None:
        self._require_network()
        return await asyncio.to_thread(self._blocking_resolve_ptr, ip)

    def _blocking_resolve_ptr(self, ip: str) -> str | None:
        import socket

        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return None


# --------------------------------------------------------------------------- #
# Base plugin
# --------------------------------------------------------------------------- #
class BasePlugin:
    """Subclass this and define ``meta`` to create a plugin.

    Subclasses are auto-registered unless they set ``abstract = True``.
    """

    meta: PluginMeta
    abstract: bool = False

    def __init_subclass__(cls, **kw: Any) -> None:
        super().__init_subclass__(**kw)
        if getattr(cls, "abstract", False):
            return
        meta = getattr(cls, "meta", None)
        if meta is None:
            return
        if not isinstance(meta, PluginMeta):
            raise PluginError(f"{cls.__name__}.meta must be a PluginMeta instance")
        PLUGIN_REGISTRY[meta.name] = cls

    async def run(self, target: Entity, ctx: PluginContext) -> None:  # pragma: no cover
        raise NotImplementedError

    # The engine calls this; it wraps run() with timing & error capture.
    async def _execute(self, ctx: PluginContext) -> PluginResult:
        ctx.result.started_at = utcnow()
        t0 = time.perf_counter()
        try:
            await self.run(ctx.target, ctx)
        except PermissionDenied as e:
            ctx.result.ok = False
            ctx.result.skipped = str(e)
        except Exception as e:  # noqa: BLE001 - one bad plugin must not crash a run
            ctx.result.ok = False
            ctx.result.errors.append(f"{type(e).__name__}: {e}")
        finally:
            ctx.result.finished_at = utcnow()
            ctx.result.duration_ms = int((time.perf_counter() - t0) * 1000)
        return ctx.result
