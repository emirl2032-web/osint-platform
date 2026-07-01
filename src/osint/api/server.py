"""Zero-dependency REST API on the standard-library HTTP server.

Runs with a clean Python install (no FastAPI required). Features:
* API-key auth (``X-API-Key``) when a key is configured; open on localhost otherwise
* Per-client token-bucket rate limiting
* Pagination on list endpoints (``?limit&offset``)
* CORS, so the static web dashboard can talk to it from ``file://``
* OpenAPI document at ``/openapi.json``

For production / async-native deployments an equivalent FastAPI app is provided
in :mod:`osint.api.fastapi_app` (used automatically by ``serve`` if installed).
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from osint.core import (
    Engine,
    Settings,
    Store,
    Workflow,
    WorkflowRunner,
    all_plugins,
    discover,
    template,
)
from osint.core.workflow import TEMPLATES

from .openapi import spec

Route = Callable[["Handler", dict[str, str], dict[str, Any]], Any]


class _RateLimiter:
    def __init__(self, rate: float = 5.0, burst: int = 20) -> None:
        self.rate, self.burst = rate, burst
        self._state: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        tokens, last = self._state.get(key, [float(self.burst), now])
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        if tokens < 1:
            self._state[key] = [tokens, now]
            return False
        self._state[key] = [tokens - 1, now]
        return True


class App:
    """Holds engine/store/settings and the route table."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings.load()
        discover()
        self.engine = Engine(self.settings)
        self.store = Store(self.settings.db_path)
        self.api_key = self.settings.secret("OSINT_API_KEY")
        self.limiter = _RateLimiter()
        self.routes: dict[tuple[str, str], Route] = {}
        self._register()

    def _register(self) -> None:
        r = self.routes
        r[("GET", "/")] = lambda h, p, b: {"name": "osint-platform", "ok": True}
        r[("GET", "/health")] = lambda h, p, b: {"status": "ok"}
        r[("GET", "/openapi.json")] = lambda h, p, b: spec()
        r[("GET", "/plugins")] = self.list_plugins
        r[("GET", "/plugins/{name}")] = self.get_plugin
        r[("POST", "/investigate")] = self.investigate
        r[("GET", "/investigations")] = self.list_investigations
        r[("GET", "/investigations/{id}")] = self.get_investigation
        r[("POST", "/search")] = self.search
        r[("GET", "/workflows/templates")] = self.workflow_templates
        r[("POST", "/workflows/run")] = self.workflow_run

    # -- handlers ---------------------------------------------------------- #
    def list_plugins(self, h, params, body):
        return {"plugins": [c.meta.to_dict() for c in all_plugins().values()]}

    def get_plugin(self, h, params, body):
        cls = all_plugins().get(params["name"])
        if not cls:
            raise _HttpError(404, "plugin not found")
        return cls.meta.to_dict()

    def investigate(self, h, params, body):
        target = body.get("target")
        if not target:
            raise _HttpError(400, "missing 'target'")
        result = self.engine.investigate_sync(
            target, entity_type=body.get("type"), depth=int(body.get("depth", 1)),
            include=body.get("include"), exclude=body.get("exclude"),
            active=bool(body.get("active", False)),
        )
        if body.get("save"):
            inv = self.store.create_investigation(body.get("name", target), target)
            self.store.save_graph(inv, result.graph)
            return {"investigation_id": inv, **result.to_dict()}
        return result.to_dict()

    def list_investigations(self, h, params, body):
        items = self.store.list_investigations()
        limit = int(params.get("limit", 50))
        offset = int(params.get("offset", 0))
        return {"total": len(items), "limit": limit, "offset": offset,
                "items": items[offset:offset + limit]}

    def get_investigation(self, h, params, body):
        inv = self.store.get_investigation(params["id"])
        if not inv:
            raise _HttpError(404, "investigation not found")
        return {"investigation": inv,
                "graph": self.store.load_graph(params["id"]).to_dict()}

    def search(self, h, params, body):
        q = body.get("query", "")
        return {"query": q, "hits": self.store.search(q)}

    def workflow_templates(self, h, params, body):
        return {"templates": [{"name": k, **{kk: v[kk] for kk in
                ("version", "description")}, "steps": len(v["steps"])}
                for k, v in TEMPLATES.items()]}

    def workflow_run(self, h, params, body):
        name = body.get("workflow")
        target = body.get("target")
        if not name or not target:
            raise _HttpError(400, "missing 'workflow' or 'target'")
        if isinstance(name, dict):
            wf = Workflow.from_dict(name)        # inline workflow definition
        elif name in TEMPLATES:
            wf = template(name)                  # built-in template by name
        else:
            raise _HttpError(404, f"unknown workflow '{name}'")
        runner = WorkflowRunner(self.engine)
        return runner.run_sync(wf, target).to_dict()


class _HttpError(Exception):
    def __init__(self, code: int, message: str) -> None:
        self.code, self.message = code, message
        super().__init__(message)


def _match(path: str, routes: dict[tuple[str, str], Route], method: str):
    """Match a path against route templates with ``{param}`` segments."""
    for (m, tmpl), handler in routes.items():
        if m != method:
            continue
        t_parts, p_parts = tmpl.strip("/").split("/"), path.strip("/").split("/")
        if len(t_parts) != len(p_parts):
            continue
        params, ok = {}, True
        for tp, pp in zip(t_parts, p_parts, strict=False):
            if tp.startswith("{") and tp.endswith("}"):
                params[tp[1:-1]] = pp
            elif tp != pp:
                ok = False
                break
        if ok:
            return handler, params
    return None, {}


class Handler(BaseHTTPRequestHandler):
    app: App = None  # set by serve()
    server_version = "osint-platform/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # quieter logs
        pass

    def _send(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # CORS preflight
        self._send(204, {})

    def _authed(self, path: str) -> bool:
        if path in ("/", "/health", "/openapi.json"):
            return True
        if not self.app.api_key:
            return True  # no key configured -> open (intended for localhost)
        return self.headers.get("X-API-Key") == self.app.api_key

    def _handle(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        client = self.client_address[0]
        if not self.app.limiter.allow(client):
            return self._send(429, {"error": "rate limited"})
        if not self._authed(path):
            return self._send(401, {"error": "invalid or missing X-API-Key"})

        handler, params = _match(path, self.app.routes, method)
        if handler is None:
            return self._send(404, {"error": f"no route for {method} {path}"})
        params.update({k: v[0] for k, v in parse_qs(parsed.query).items()})

        body: dict[str, Any] = {}
        if method == "POST":
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length:
                try:
                    body = json.loads(self.rfile.read(length) or b"{}")
                except json.JSONDecodeError:
                    return self._send(400, {"error": "invalid JSON body"})
        try:
            result = handler(self, params, body)
            self._send(200, result)
        except _HttpError as e:
            self._send(e.code, {"error": e.message})
        except Exception as e:  # noqa: BLE001
            self._send(500, {"error": f"{type(e).__name__}: {e}"})

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


def make_server(host: str = "127.0.0.1", port: int = 8787,
                settings: Settings | None = None) -> ThreadingHTTPServer:
    """Build (but don't start) the HTTP server. Useful for tests and embedding."""
    Handler.app = App(settings)
    return ThreadingHTTPServer((host, port), Handler)


def serve(host: str = "127.0.0.1", port: int = 8787,
          settings: Settings | None = None) -> None:
    httpd = make_server(host, port, settings)
    key_state = "API key required" if Handler.app.api_key else "open (no API key set)"
    print(f"  osint-platform API  →  http://{host}:{port}")
    print(f"  auth: {key_state}   ·   docs: http://{host}:{port}/openapi.json")
    print("  Ctrl-C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  stopped")
        httpd.server_close()
