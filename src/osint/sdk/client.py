"""Python SDK.

Two entry points:

* :class:`OsintClient` — in-process. Fast, no server, full access to the engine,
  graph and database. This is what most scripts and notebooks want::

      from osint.sdk import OsintClient
      osint = OsintClient()
      result = osint.investigate("example.com")
      print(result.graph.stats())
      for sub in result.graph.filter(types=["subdomain"]).entities.values():
          print(sub.value)

* :class:`RemoteClient` — talks to a running REST API over HTTP (stdlib only)::

      from osint.sdk import RemoteClient
      api = RemoteClient("http://127.0.0.1:8787", api_key="…")
      api.investigate("example.com")
"""
from __future__ import annotations

import json
import urllib.request
from typing import Any

from osint.core import (
    Engine,
    InvestigationResult,
    Settings,
    Store,
    Workflow,
    WorkflowRunner,
    all_plugins,
    discover,
    template,
)
from osint.reporting import render


class OsintClient:
    """In-process SDK facade over the engine, store and workflow runner."""

    def __init__(self, settings: Settings | None = None,
                 *, offline: bool = False) -> None:
        discover()
        self.settings = settings or Settings.load()
        if offline:
            self.settings.offline = True
        self.engine = Engine(self.settings)
        self._store: Store | None = None

    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store(self.settings.db_path)
        return self._store

    # -- discovery --------------------------------------------------------- #
    def plugins(self) -> list[dict[str, Any]]:
        return [c.meta.to_dict() for c in all_plugins().values()]

    # -- investigations ---------------------------------------------------- #
    def investigate(self, target: str, **kw: Any) -> InvestigationResult:
        """Run a passive investigation. Accepts the same kwargs as Engine."""
        return self.engine.investigate_sync(target, **kw)

    async def investigate_async(self, target: str, **kw: Any) -> InvestigationResult:
        return await self.engine.investigate(target, **kw)

    def save(self, result: InvestigationResult, name: str = "") -> str:
        inv = self.store.create_investigation(name or result.target.value,
                                              result.target.value)
        self.store.save_graph(inv, result.graph)
        return inv

    def investigations(self) -> list[dict[str, Any]]:
        return self.store.list_investigations()

    def load(self, inv_id: str):
        return self.store.load_graph(inv_id)

    def search(self, query: str) -> list[dict[str, Any]]:
        return self.store.search(query)

    # -- workflows --------------------------------------------------------- #
    def run_workflow(self, workflow: str | Workflow, target: str, **kw: Any):
        wf = workflow if isinstance(workflow, Workflow) else (
            template(workflow) if isinstance(workflow, str) and "/" not in workflow
            and "." not in workflow else Workflow.from_file(workflow))
        return WorkflowRunner(self.engine).run_sync(wf, target, **kw)

    # -- reporting --------------------------------------------------------- #
    @staticmethod
    def report(result: Any, fmt: str = "json") -> str:
        return render(result, fmt)


class RemoteClient:
    """Minimal HTTP client for a running osint-platform REST API."""

    def __init__(self, base_url: str = "http://127.0.0.1:8787",
                 api_key: str | None = None, timeout: float = 60.0) -> None:
        self.base = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _request(self, method: str, path: str,
                 body: dict | None = None) -> Any:
        url = f"{self.base}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.api_key:
            req.add_header("X-API-Key", self.api_key)
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode())

    def health(self) -> Any:
        return self._request("GET", "/health")

    def plugins(self) -> Any:
        return self._request("GET", "/plugins")["plugins"]

    def investigate(self, target: str, **kw: Any) -> Any:
        return self._request("POST", "/investigate", {"target": target, **kw})

    def investigations(self, limit: int = 50, offset: int = 0) -> Any:
        return self._request("GET", f"/investigations?limit={limit}&offset={offset}")

    def investigation(self, inv_id: str) -> Any:
        return self._request("GET", f"/investigations/{inv_id}")

    def search(self, query: str) -> Any:
        return self._request("POST", "/search", {"query": query})

    def run_workflow(self, workflow: str, target: str) -> Any:
        return self._request("POST", "/workflows/run",
                             {"workflow": workflow, "target": target})
