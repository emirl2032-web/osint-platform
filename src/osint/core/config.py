"""Runtime configuration & the capability gate.

The :class:`Settings` object is the single place that decides what the engine is
allowed to do. It is deliberately conservative:

* ``offline``      -> no network access at all (great for CI and air-gapped DFIR)
* ``allow_active`` -> off by default; active (intrusive) plugins are skipped
* ``allow_subprocess`` -> off by default; gates polyglot/exec plugins

Operators raise capabilities explicitly, in config or via CLI flags, so the
default posture is "passive collection of public data only".
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .types import Permission

DEFAULT_UA = "osint-platform/0.1 (+https://github.com/osint-platform/osint-platform)"


def default_home() -> Path:
    return Path(os.environ.get("OSINT_HOME", Path.home() / ".osint"))


@dataclass
class Settings:
    # --- capability gate -------------------------------------------------- #
    offline: bool = False
    allow_active: bool = False        # intrusive plugins (scans, etc.) — opt-in
    allow_subprocess: bool = False
    allow_fs_write: bool = True
    allow_raw: bool = False           # raw sockets: packet capture / SYN scan

    # --- networking ------------------------------------------------------- #
    user_agent: str = DEFAULT_UA
    http_timeout: float = 15.0
    max_concurrency: int = 16

    # --- storage ---------------------------------------------------------- #
    home: Path = field(default_factory=default_home)
    cache_ttl: int = 86_400          # seconds; 0 disables caching
    respect_robots: bool = True

    # --- per-plugin config & secrets ------------------------------------- #
    plugins: dict[str, dict[str, Any]] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.home = Path(self.home)

    # -- capability checks ------------------------------------------------- #
    def grants(self, permission: Permission) -> bool:
        """Whether a declared permission is currently allowed."""
        if permission == Permission.NETWORK:
            return not self.offline
        if permission == Permission.SUBPROCESS:
            return self.allow_subprocess
        if permission == Permission.RAW_SOCKET:
            return self.allow_raw
        if permission == Permission.FILESYSTEM_WRITE:
            return self.allow_fs_write
        if permission == Permission.CREDENTIALS:
            return True  # reading from local config is always permitted
        if permission == Permission.FILESYSTEM_READ:
            return True
        return False

    def secret(self, key: str, default: str | None = None) -> str | None:
        return self.secrets.get(key) or os.environ.get(key) or default

    def plugin_config(self, name: str) -> dict[str, Any]:
        return dict(self.plugins.get(name, {}))

    # -- persistence ------------------------------------------------------- #
    @property
    def cache_dir(self) -> Path:
        return self.home / "cache"

    @property
    def db_path(self) -> Path:
        return self.home / "osint.db"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["home"] = str(self.home)
        d.pop("secrets", None)  # never serialise secrets
        return d

    @classmethod
    def load(cls, path: str | Path | None = None) -> Settings:
        """Load settings from a JSON file, falling back to defaults.

        Environment variables ``OSINT_OFFLINE`` and ``OSINT_ALLOW_ACTIVE`` act as
        overrides so behaviour is reproducible in CI without editing files.
        """
        data: dict[str, Any] = {}
        path = Path(path) if path else (default_home() / "config.json")
        if path.exists():
            data = json.loads(path.read_text())
            data.pop("home", None)
        s = cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
        if os.environ.get("OSINT_OFFLINE"):
            s.offline = os.environ["OSINT_OFFLINE"] not in ("0", "false", "")
        if os.environ.get("OSINT_ALLOW_ACTIVE"):
            s.allow_active = os.environ["OSINT_ALLOW_ACTIVE"] not in ("0", "false", "")
        return s

    def save(self, path: str | Path | None = None) -> Path:
        path = Path(path) if path else (self.home / "config.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2))
        return path
