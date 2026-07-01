"""REST API.

``osint.api.server`` is a zero-dependency stdlib server (the default).
``osint.api.fastapi_app`` is an optional, drop-in FastAPI app exposing the same
routes plus auto-generated Swagger UI — used when ``fastapi``/``uvicorn`` are
installed.
"""
from __future__ import annotations

from .server import App, serve

__all__ = ["serve", "App"]
