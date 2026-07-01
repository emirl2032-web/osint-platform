"""A tiny content cache (memory + disk) with TTLs.

Caching makes investigations cheap to re-run and keeps us from re-querying
public services unnecessarily. Keys are hashes of the request, values are JSON.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any


class Cache:
    def __init__(self, directory: Path | str, ttl: int = 86_400) -> None:
        self.dir = Path(directory)
        self.ttl = ttl
        self._mem: dict[str, tuple[float, Any]] = {}
        if ttl:
            self.dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def key(*parts: Any) -> str:
        raw = "\x1f".join(str(p) for p in parts)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _path(self, key: str) -> Path:
        return self.dir / f"{key}.json"

    def get(self, key: str) -> Any | None:
        if not self.ttl:
            return None
        hit = self._mem.get(key)
        now = time.time()
        if hit and hit[0] > now:
            return hit[1]
        path = self._path(key)
        if path.exists():
            try:
                payload = json.loads(path.read_text())
            except (json.JSONDecodeError, OSError):
                return None
            if payload.get("expires", 0) > now:
                self._mem[key] = (payload["expires"], payload["value"])
                return payload["value"]
            path.unlink(missing_ok=True)
        return None

    def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        if not self.ttl:
            return
        ttl = self.ttl if ttl is None else ttl
        expires = time.time() + ttl
        self._mem[key] = (expires, value)
        try:
            self._path(key).write_text(json.dumps({"expires": expires, "value": value}))
        except (OSError, TypeError):
            pass  # non-serialisable or read-only fs: memory cache still works

    def clear(self) -> int:
        n = 0
        self._mem.clear()
        if self.dir.exists():
            for f in self.dir.glob("*.json"):
                f.unlink(missing_ok=True)
                n += 1
        return n
