"""OpenAPI 3.0 description of the REST API (served at /openapi.json)."""
from __future__ import annotations

from typing import Any

from osint import __version__


def spec() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "osint-platform API",
            "version": __version__,
            "description": "Local-first, passive-by-default OSINT REST API.",
            "license": {"name": "MIT"},
        },
        "servers": [{"url": "http://127.0.0.1:8787"}],
        "components": {
            "securitySchemes": {
                "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
            }
        },
        "security": [{"ApiKeyAuth": []}],
        "paths": {
            "/health": {"get": {"summary": "Liveness probe",
                                "responses": {"200": {"description": "ok"}}}},
            "/plugins": {"get": {"summary": "List installed plugins",
                                 "responses": {"200": {"description": "plugin list"}}}},
            "/plugins/{name}": {"get": {
                "summary": "Inspect a plugin",
                "parameters": [{"name": "name", "in": "path", "required": True,
                                "schema": {"type": "string"}}],
                "responses": {"200": {"description": "plugin metadata"},
                              "404": {"description": "not found"}}}},
            "/investigate": {"post": {
                "summary": "Run a passive investigation",
                "requestBody": {"required": True, "content": {"application/json": {
                    "schema": {"type": "object", "required": ["target"], "properties": {
                        "target": {"type": "string"},
                        "type": {"type": "string"},
                        "depth": {"type": "integer", "default": 1},
                        "include": {"type": "array", "items": {"type": "string"}},
                        "exclude": {"type": "array", "items": {"type": "string"}},
                        "active": {"type": "boolean", "default": False},
                        "save": {"type": "boolean", "default": False}}}}}},
                "responses": {"200": {"description": "investigation result"}}}},
            "/investigations": {"get": {
                "summary": "List saved investigations",
                "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                    {"name": "offset", "in": "query", "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "paginated list"}}}},
            "/investigations/{id}": {"get": {
                "summary": "Fetch a saved investigation graph",
                "parameters": [{"name": "id", "in": "path", "required": True,
                                "schema": {"type": "string"}}],
                "responses": {"200": {"description": "graph"},
                              "404": {"description": "not found"}}}},
            "/search": {"post": {
                "summary": "Full-text search across saved investigations",
                "requestBody": {"required": True, "content": {"application/json": {
                    "schema": {"type": "object", "required": ["query"],
                               "properties": {"query": {"type": "string"}}}}}},
                "responses": {"200": {"description": "hits"}}}},
            "/workflows/templates": {"get": {
                "summary": "List built-in workflow templates",
                "responses": {"200": {"description": "templates"}}}},
            "/workflows/run": {"post": {
                "summary": "Run a workflow template or definition",
                "requestBody": {"required": True, "content": {"application/json": {
                    "schema": {"type": "object",
                               "required": ["workflow", "target"],
                               "properties": {"workflow": {"type": "string"},
                                              "target": {"type": "string"}}}}}},
                "responses": {"200": {"description": "workflow run"}}}},
        },
    }
