"""Async rate limiting: a token-bucket plus a concurrency semaphore per plugin.

Being a good network citizen is a first-class concern for a passive recon tool —
we throttle ourselves so investigators don't hammer free community services
(crt.sh, RDAP, the Wayback Machine) and get blocked.
"""
from __future__ import annotations

import asyncio
import time

from .types import RateLimit


class TokenBucket:
    """Classic token bucket. Thread-safe enough for a single event loop."""

    def __init__(self, rate_per_sec: float, capacity: int = 1) -> None:
        self.rate = rate_per_sec
        self.capacity = max(1, capacity)
        self._tokens = float(self.capacity)
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        if self.rate <= 0:
            return
        async with self._lock:
            while True:
                now = time.monotonic()
                self._tokens = min(
                    self.capacity, self._tokens + (now - self._updated) * self.rate
                )
                self._updated = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                wait = (1 - self._tokens) / self.rate
                await asyncio.sleep(wait)


class PluginLimiter:
    """Couples a token bucket with a concurrency semaphore for one plugin."""

    def __init__(self, limit: RateLimit) -> None:
        rate = 0.0
        if limit.per_second:
            rate = limit.per_second
        elif limit.per_minute:
            rate = limit.per_minute / 60.0
        self.bucket = TokenBucket(rate, capacity=max(limit.burst, 1))
        self.sema = asyncio.Semaphore(max(1, limit.concurrency))

    class _Guard:
        def __init__(self, parent: PluginLimiter) -> None:
            self.parent = parent

        async def __aenter__(self) -> None:
            await self.parent.sema.acquire()
            try:
                await self.parent.bucket.acquire()
            except BaseException:
                self.parent.sema.release()
                raise

        async def __aexit__(self, *exc: object) -> None:
            self.parent.sema.release()

    def slot(self) -> PluginLimiter._Guard:
        """``async with limiter.slot():`` to take one rate-limited slot."""
        return PluginLimiter._Guard(self)
