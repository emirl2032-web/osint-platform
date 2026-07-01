"""The passive recon engine.

``Engine.investigate`` is the single entry point behind ``osint investigate``.
It selects the plugins that accept the target, runs them **concurrently** with
per-plugin rate limiting and retries, isolates failures, and assembles
everything into a :class:`Graph`. Optional depth-limited expansion re-runs
plugins on newly-discovered entities (a real recon pipeline), bounded for
safety.

Design choices that matter:
* **Passive by default.** Active plugins are skipped unless ``active=True``.
* **Capability gating.** A plugin whose declared permission isn't granted is
  skipped with a clear reason, never silently.
* **Fault isolation.** One throwing plugin can't take down the run.
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from . import registry
from .cache import Cache
from .config import Settings
from .detect import infer_entity_type
from .graph import Graph
from .plugin import BasePlugin, PluginContext, PluginResult
from .ratelimit import PluginLimiter
from .types import Entity, Permission

EventHook = Callable[[str, dict[str, Any]], None]


@dataclass
class InvestigationResult:
    target: Entity
    graph: Graph = field(default_factory=Graph)
    results: list[PluginResult] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    duration_ms: int = 0

    @property
    def plugins_run(self) -> list[str]:
        return [r.plugin for r in self.results if r.skipped is None]

    @property
    def skipped(self) -> dict[str, str]:
        return {r.plugin: r.skipped for r in self.results if r.skipped}

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target.to_dict(),
            "stats": self.graph.stats(),
            "plugins": [r.to_dict() for r in self.results],
            "skipped": self.skipped,
            "duration_ms": self.duration_ms,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "graph": self.graph.to_dict(),
        }


class Engine:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        ensure_discovered: bool = True,
    ) -> None:
        self.settings = settings or Settings()
        self.cache = Cache(self.settings.cache_dir, ttl=self.settings.cache_ttl)
        self._limiters: dict[str, PluginLimiter] = {}
        if ensure_discovered and not registry.all_plugins():
            registry.discover()

    # -- selection --------------------------------------------------------- #
    def select_plugins(
        self,
        entity_type: str,
        *,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
        active: bool = False,
    ) -> list[type[BasePlugin]]:
        chosen = []
        for cls in registry.find_for(entity_type):
            name = cls.meta.name
            if include and name not in include:
                continue
            if exclude and name in exclude:
                continue
            if cls.meta.active and not active:
                continue
            chosen.append(cls)
        return chosen

    def _limiter(self, cls: type[BasePlugin]) -> PluginLimiter:
        name = cls.meta.name
        if name not in self._limiters:
            self._limiters[name] = PluginLimiter(cls.meta.rate_limit)
        return self._limiters[name]

    def _missing_permission(self, cls: type[BasePlugin]) -> Permission | None:
        for perm in cls.meta.permissions:
            if not self.settings.grants(perm):
                return perm
        return None

    # -- single plugin (with retry) --------------------------------------- #
    async def run_plugin(
        self,
        cls: type[BasePlugin],
        target: Entity,
        *,
        retries: int = 1,
        on_event: EventHook | None = None,
    ) -> PluginResult:
        name = cls.meta.name
        if on_event:
            on_event("plugin_start", {"plugin": name, "target": target.value})

        missing = self._missing_permission(cls)
        if missing is not None:
            result = PluginResult(plugin=name, ok=False)
            result.skipped = f"permission '{missing.value}' not granted"
            if on_event:
                on_event("plugin_skip", {"plugin": name, "reason": result.skipped})
            return result

        attempt = 0
        backoff = 0.5
        while True:
            ctx = PluginContext(
                target=target,
                settings=self.settings,
                cache=self.cache,
                limiter=self._limiter(cls),
                meta=cls.meta,
                logger=lambda m, lvl, n=name: (
                    on_event("log", {"plugin": n, "level": lvl, "message": m})
                    if on_event else None
                ),
            )
            result = await registry.instantiate(name)._execute(ctx)
            transient = result.errors and attempt < retries
            if transient:
                attempt += 1
                await asyncio.sleep(backoff)
                backoff *= 2
                continue
            break

        if on_event:
            on_event("plugin_done", {
                "plugin": name,
                "entities": len(result.entities),
                "edges": len(result.edges),
                "errors": result.errors,
                "duration_ms": result.duration_ms,
            })
        return result

    # -- full investigation ----------------------------------------------- #
    async def investigate(
        self,
        target: str | Entity,
        *,
        entity_type: str | None = None,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
        active: bool = False,
        depth: int = 1,
        retries: int = 1,
        on_event: EventHook | None = None,
    ) -> InvestigationResult:
        import time

        from .types import utcnow

        if isinstance(target, str):
            etype = entity_type or infer_entity_type(target)
            seed = Entity(type=etype, value=target, confidence=1.0, source="seed")
        else:
            seed = target

        result = InvestigationResult(target=seed, started_at=utcnow())
        result.graph.add_entity(seed)
        t0 = time.perf_counter()

        # BFS expansion across depth levels; each level runs concurrently.
        frontier = [seed]
        visited: set[str] = set()
        for _level in range(max(1, depth)):
            tasks: list[Awaitable[PluginResult]] = []
            level_targets: list[Entity] = []
            for ent in frontier:
                if ent.id in visited:
                    continue
                visited.add(ent.id)
                for cls in self.select_plugins(
                    ent.type, include=include, exclude=exclude, active=active
                ):
                    level_targets.append(ent)
                    tasks.append(
                        self.run_plugin(cls, ent, retries=retries, on_event=on_event)
                    )
            if not tasks:
                break
            plugin_results = await asyncio.gather(*tasks, return_exceptions=True)

            new_entities: dict[str, Entity] = {}
            for pr in plugin_results:
                if isinstance(pr, BaseException):
                    continue
                result.results.append(pr)
                before = set(result.graph.entities)
                result.graph.merge_result(pr)
                for eid in set(result.graph.entities) - before:
                    new_entities[eid] = result.graph.entities[eid]
            frontier = [e for e in new_entities.values() if e.id not in visited]

        result.finished_at = utcnow()
        result.duration_ms = int((time.perf_counter() - t0) * 1000)
        return result

    # -- convenience sync wrapper ----------------------------------------- #
    def investigate_sync(self, target: str | Entity, **kw: Any) -> InvestigationResult:
        return asyncio.run(self.investigate(target, **kw))
