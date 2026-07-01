"""Plugin discovery & the polyglot (exec) bridge.

Two kinds of plugins live in the registry:

1. **Native Python plugins** — subclasses of :class:`BasePlugin`, auto-registered
   on import.
2. **Polyglot plugins** — any executable (Rust, Go, JS, a WASM runner, a shell
   script…) that speaks the line protocol below. This is how the platform stays
   language-agnostic without embedding five toolchains.

Polyglot wire protocol (stdin -> stdout, both single JSON objects)::

    ->  {"target": {"type": "...", "value": "..."}, "config": {...}}
    <-  {"entities": [...], "edges": [...], "evidence": [...], "data": {...}}

A polyglot plugin is described by a ``plugin.json`` manifest next to its binary.
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import pkgutil
from pathlib import Path
from typing import Any

from .errors import PermissionDenied
from .plugin import (
    PLUGIN_REGISTRY,
    BasePlugin,
    PluginContext,
    PluginMeta,
)
from .types import Entity, Permission, RateLimit


def all_plugins() -> dict[str, type[BasePlugin]]:
    return dict(PLUGIN_REGISTRY)


def get(name: str) -> type[BasePlugin]:
    return PLUGIN_REGISTRY[name]


def find_for(entity_type: str) -> list[type[BasePlugin]]:
    """Native plugins whose declared inputs accept ``entity_type``."""
    return [p for p in PLUGIN_REGISTRY.values() if p.meta.accepts(entity_type)]


def discover(package: str = "osint.plugins") -> int:
    """Import every module in ``package`` so its plugins self-register."""
    before = len(PLUGIN_REGISTRY)
    pkg = importlib.import_module(package)
    for _finder, name, _ispkg in pkgutil.iter_modules(pkg.__path__):
        if name.startswith("_"):
            continue
        importlib.import_module(f"{package}.{name}")
    return len(PLUGIN_REGISTRY) - before


# --------------------------------------------------------------------------- #
# Polyglot / exec plugins
# --------------------------------------------------------------------------- #
class ExecPlugin(BasePlugin):
    """A plugin backed by an external process. Built dynamically from a manifest.

    Requires the ``subprocess`` permission, which is off by default — running
    third-party binaries is a real trust decision, so the operator must opt in.
    """

    abstract = True  # not registered directly; instances are made per-manifest

    def __init__(self, command: list[str], cwd: str | None = None) -> None:
        self.command = command
        self.cwd = cwd

    async def run(self, target: Entity, ctx: PluginContext) -> None:
        import asyncio

        if not ctx.settings.grants(Permission.SUBPROCESS):
            raise PermissionDenied(
                f"{self.meta.name}: running external plugins requires "
                f"--allow-subprocess"
            )
        payload = json.dumps(
            {
                "target": {"type": target.type, "value": target.value,
                           "attrs": target.attrs},
                "config": ctx.config,
            }
        ).encode()

        proc = await asyncio.create_subprocess_exec(
            *self.command,
            cwd=self.cwd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate(payload)
        if proc.returncode != 0:
            raise RuntimeError(
                f"exec plugin exited {proc.returncode}: "
                f"{err.decode('utf-8', 'replace')[:500]}"
            )
        data = json.loads(out.decode("utf-8", "replace") or "{}")
        self._ingest(data, ctx)

    @staticmethod
    def _ingest(data: dict[str, Any], ctx: PluginContext) -> None:
        for e in data.get("entities", []):
            ctx.emit_entity(
                e["type"],
                e["value"],
                confidence=e.get("confidence", 0.6),
                label=e.get("label", ""),
                tags=e.get("tags", []),
                **e.get("attrs", {}),
            )
        for ed in data.get("edges", []):
            ctx.link(
                ed["source_id"],
                ed["target_id"],
                ed.get("type", "related_to"),
                confidence=ed.get("confidence", 0.6),
            )
        for ev in data.get("evidence", []):
            ctx.add_evidence(
                ev.get("kind", "external"),
                ev.get("summary", ""),
                url=ev.get("url"),
                raw=ev.get("raw"),
            )
        if data.get("data"):
            for k, v in data["data"].items():
                ctx.set_data(k, v)


def load_manifest(manifest_path: str | Path) -> type[BasePlugin]:
    """Build a registered ExecPlugin subclass from a ``plugin.json`` manifest."""
    manifest_path = Path(manifest_path)
    spec = json.loads(manifest_path.read_text())
    meta = PluginMeta(
        name=spec["name"],
        version=spec.get("version", "0.0.0"),
        author=spec.get("author", "unknown"),
        description=spec.get("description", ""),
        category=spec.get("category", "external"),
        inputs=spec.get("inputs", []),
        outputs=spec.get("outputs", []),
        permissions=[Permission(p) for p in spec.get("permissions", ["subprocess"])],
        rate_limit=RateLimit(**spec.get("rate_limit", {})),
        passive=spec.get("passive", True),
        active=spec.get("active", False),
        tags=spec.get("tags", []) + ["polyglot", spec.get("runtime", "exec")],
        homepage=spec.get("homepage", ""),
    )
    if Permission.SUBPROCESS not in meta.permissions:
        meta.permissions.append(Permission.SUBPROCESS)

    command = spec["command"]
    if isinstance(command, str):
        command = command.split()
    cwd = str(manifest_path.parent)

    cls = type(
        f"Exec_{spec['name']}",
        (ExecPlugin,),
        {
            "meta": meta,
            "abstract": False,
            "__init__": lambda self, c=command, w=cwd: ExecPlugin.__init__(self, c, w),
        },
    )
    PLUGIN_REGISTRY[meta.name] = cls
    return cls


def load_exec_plugins(directory: str | Path) -> list[str]:
    """Register every ``plugin.json`` found under ``directory``."""
    directory = Path(directory)
    loaded: list[str] = []
    if not directory.exists():
        return loaded
    for manifest in directory.rglob("plugin.json"):
        try:
            cls = load_manifest(manifest)
            loaded.append(cls.meta.name)
        except (KeyError, json.JSONDecodeError, ValueError):
            continue
    return loaded


def instantiate(name: str) -> BasePlugin:
    """Create a plugin instance (handles ExecPlugin's required ctor args)."""
    cls = PLUGIN_REGISTRY[name]
    return cls()
