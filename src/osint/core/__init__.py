"""Core engine: types, plugin SDK, registry, graph, database, workflow.

Public API is re-exported here so plugin authors write a single tidy import:

    from osint.core import BasePlugin, PluginMeta, IOType, EntityType, Permission
"""
from __future__ import annotations

from .cache import Cache
from .config import Settings
from .database import Store
from .detect import infer_entity_type
from .engine import Engine, InvestigationResult
from .errors import (
    ConfigError,
    OsintError,
    PermissionDenied,
    PluginError,
    RateLimited,
    WorkflowError,
)
from .graph import Graph
from .plugin import (
    BasePlugin,
    PluginContext,
    PluginMeta,
    PluginResult,
    Response,
)
from .ratelimit import PluginLimiter, TokenBucket
from .registry import (
    all_plugins,
    discover,
    find_for,
    get,
    instantiate,
    load_exec_plugins,
    load_manifest,
)
from .types import (
    Edge,
    Entity,
    EntityType,
    Evidence,
    IOType,
    Permission,
    RateLimit,
    confidence_label,
)
from .workflow import (
    TEMPLATES,
    Workflow,
    WorkflowRun,
    WorkflowRunner,
    WorkflowStep,
    template,
)

__all__ = [
    "BasePlugin", "PluginMeta", "PluginContext", "PluginResult", "Response",
    "IOType", "Permission", "RateLimit", "Entity", "Edge", "Evidence",
    "EntityType", "confidence_label",
    "Engine", "InvestigationResult", "Graph", "Store", "Settings", "Cache",
    "PluginLimiter", "TokenBucket", "infer_entity_type",
    "all_plugins", "discover", "find_for", "get", "instantiate",
    "load_exec_plugins", "load_manifest",
    "Workflow", "WorkflowStep", "WorkflowRun", "WorkflowRunner", "template",
    "TEMPLATES",
    "OsintError", "PluginError", "PermissionDenied", "RateLimited",
    "ConfigError", "WorkflowError",
]
