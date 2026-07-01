"""osint-platform — a local-first, plugin-based OSINT framework.

The "Linux of OSINT": passive by default, privacy-first, async, and modular.
See https://github.com/osint-platform/osint-platform and the docs/ directory.
"""
from __future__ import annotations

__version__ = "0.2.0"
__license__ = "MIT"

from .core import (  # noqa: F401  (convenience re-exports)
    BasePlugin,
    Engine,
    Entity,
    EntityType,
    Graph,
    IOType,
    Permission,
    PluginMeta,
    Settings,
    Store,
    Workflow,
    WorkflowRunner,
    discover,
)

__all__ = [
    "__version__",
    "__license__",
    "BasePlugin",
    "PluginMeta",
    "IOType",
    "Permission",
    "Entity",
    "EntityType",
    "Graph",
    "Engine",
    "Store",
    "Settings",
    "Workflow",
    "WorkflowRunner",
    "discover",
]
