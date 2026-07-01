"""Exception hierarchy."""
from __future__ import annotations


class OsintError(Exception):
    """Base class for all platform errors."""


class PluginError(OsintError):
    """A plugin failed while executing."""


class PermissionDenied(OsintError):
    """A plugin requested a capability the operator has not enabled."""


class RateLimited(OsintError):
    """A remote source asked us to back off."""


class ConfigError(OsintError):
    """Invalid configuration."""


class WorkflowError(OsintError):
    """A workflow definition is invalid or a step failed fatally."""
