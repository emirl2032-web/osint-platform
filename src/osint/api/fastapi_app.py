"""Optional FastAPI application — same routes as the stdlib server, plus Swagger
UI at /docs and (if ``strawberry-graphql`` is installed) GraphQL at /graphql.

Requires the ``api`` extra: ``pip install 'osint-platform[api]'``. The platform
works fully without it via :mod:`osint.api.server`.
"""
from __future__ import annotations

from typing import Any

from osint.core import Settings

from .server import App, _HttpError


def build_app(settings: Settings | None = None):
    try:
        from fastapi import FastAPI, Header, HTTPException, Query
        from fastapi.middleware.cors import CORSMiddleware
    except ImportError as e:  # pragma: no cover
        raise RuntimeError(
            "FastAPI is not installed — run `pip install 'osint-platform[api]'` "
            "or use osint.api.server.serve() (zero-dependency)."
        ) from e

    core = App(settings)
    api = FastAPI(title="osint-platform", version="0.1.0",
                  description="Local-first, passive-by-default OSINT API.")
    api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                       allow_headers=["*"])

    def auth(x_api_key: str | None) -> None:
        if core.api_key and x_api_key != core.api_key:
            raise HTTPException(401, "invalid or missing X-API-Key")

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/plugins")
    def plugins() -> Any:
        return core.list_plugins(None, {}, {})

    @api.get("/plugins/{name}")
    def plugin(name: str) -> Any:
        try:
            return core.get_plugin(None, {"name": name}, {})
        except _HttpError as e:
            raise HTTPException(e.code, e.message) from e

    @api.post("/investigate")
    def investigate(body: dict[str, Any],
                    x_api_key: str | None = Header(default=None)) -> Any:
        auth(x_api_key)
        try:
            return core.investigate(None, {}, body)
        except _HttpError as e:
            raise HTTPException(e.code, e.message) from e

    @api.get("/investigations")
    def investigations(limit: int = Query(50), offset: int = Query(0)) -> Any:
        return core.list_investigations(None, {"limit": limit, "offset": offset}, {})

    @api.get("/investigations/{inv_id}")
    def investigation(inv_id: str) -> Any:
        try:
            return core.get_investigation(None, {"id": inv_id}, {})
        except _HttpError as e:
            raise HTTPException(e.code, e.message) from e

    @api.post("/search")
    def search(body: dict[str, Any]) -> Any:
        return core.search(None, {}, body)

    @api.get("/workflows/templates")
    def wf_templates() -> Any:
        return core.workflow_templates(None, {}, {})

    @api.post("/workflows/run")
    def wf_run(body: dict[str, Any],
               x_api_key: str | None = Header(default=None)) -> Any:
        auth(x_api_key)
        try:
            return core.workflow_run(None, {}, body)
        except _HttpError as e:
            raise HTTPException(e.code, e.message) from e

    _maybe_mount_graphql(api, core)
    return api


def _maybe_mount_graphql(api, core: App) -> None:
    try:
        import strawberry
        from strawberry.fastapi import GraphQLRouter
    except ImportError:
        return  # GraphQL is opt-in via the `graphql` extra

    @strawberry.type
    class PluginType:
        name: str
        version: str
        category: str
        passive: bool

    @strawberry.type
    class Stat:
        entities: int
        edges: int
        evidence: int

    @strawberry.type
    class Query:
        @strawberry.field
        def plugins(self) -> list[PluginType]:
            from osint.core import all_plugins
            return [PluginType(name=c.meta.name, version=c.meta.version,
                               category=c.meta.category, passive=c.meta.passive)
                    for c in all_plugins().values()]

        @strawberry.field
        def investigate(self, target: str, active: bool = False) -> Stat:
            res = core.engine.investigate_sync(target, active=active)
            s = res.graph.stats()
            return Stat(entities=s["entities"], edges=s["edges"],
                        evidence=s["evidence"])

    schema = strawberry.Schema(Query)
    api.include_router(GraphQLRouter(schema), prefix="/graphql")
