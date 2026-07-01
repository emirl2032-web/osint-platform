"""Local-first investigation store (SQLite, with optional FTS5 search).

Everything lives in a single file under ``~/.osint/osint.db`` by default — no
server, no daemon, trivially portable and easy to back up. The schema models
investigations, entities, edges, evidence, notes and tags. A PostgreSQL backend
is a drop-in implementing the same ``Store`` protocol (see docs/architecture).
"""
from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .graph import Graph
from .types import Edge, Entity, Evidence, new_id, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    meta TEXT
);
CREATE TABLE IF NOT EXISTS entities (
    id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    label TEXT,
    confidence REAL,
    tags TEXT,
    source TEXT,
    attrs TEXT,
    first_seen TEXT,
    last_seen TEXT,
    PRIMARY KEY (id, investigation_id)
);
CREATE TABLE IF NOT EXISTS edges (
    id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    type TEXT,
    label TEXT,
    confidence REAL,
    source TEXT,
    attrs TEXT,
    PRIMARY KEY (id, investigation_id)
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    entity_id TEXT,
    edge_id TEXT,
    kind TEXT,
    summary TEXT,
    source_plugin TEXT,
    url TEXT,
    raw TEXT,
    collected_at TEXT
);
CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    entity_id TEXT,
    body TEXT NOT NULL,
    author TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_entities_inv ON entities(investigation_id);
CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type);
CREATE INDEX IF NOT EXISTS idx_edges_inv ON edges(investigation_id);
CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence(investigation_id);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(
    investigation_id UNINDEXED,
    entity_id UNINDEXED,
    kind UNINDEXED,
    content
);
"""


class Store:
    """SQLite-backed store. Safe to use from sync code; the engine persists at
    the end of a run rather than per-emit, so there is no hot-path contention."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False so the connection can be shared across the
        # API's worker threads; all writes are serialised by ``self._lock``.
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.fts = self._try_enable_fts()
        self.conn.commit()

    def _try_enable_fts(self) -> bool:
        try:
            self.conn.executescript(FTS_SCHEMA)
            return True
        except sqlite3.OperationalError:
            return False  # FTS5 not compiled in; search() falls back to LIKE

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def close(self) -> None:
        self.conn.close()

    def __del__(self) -> None:  # best-effort cleanup on GC
        try:
            self.conn.close()
        except Exception:
            pass

    # -- investigations ---------------------------------------------------- #
    def create_investigation(
        self, name: str, target: str = "", meta: dict | None = None
    ) -> str:
        inv_id = new_id()
        now = utcnow()
        with self.tx() as c:
            c.execute(
                "INSERT INTO investigations VALUES (?,?,?,?,?,?)",
                (inv_id, name, target, now, now, json.dumps(meta or {})),
            )
        return inv_id

    def list_investigations(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT i.*, "
            "(SELECT COUNT(*) FROM entities e WHERE e.investigation_id=i.id) AS entities "
            "FROM investigations i ORDER BY updated_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_investigation(self, inv_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM investigations WHERE id=?", (inv_id,)
        ).fetchone()
        return dict(row) if row else None

    def delete_investigation(self, inv_id: str) -> None:
        with self.tx() as c:
            for t in ("entities", "edges", "evidence", "notes", "investigations"):
                col = "id" if t == "investigations" else "investigation_id"
                c.execute(f"DELETE FROM {t} WHERE {col}=?", (inv_id,))
            if self.fts:
                c.execute("DELETE FROM search WHERE investigation_id=?", (inv_id,))

    # -- persistence of a graph -------------------------------------------- #
    def save_graph(self, inv_id: str, graph: Graph) -> None:
        now = utcnow()
        with self.tx() as c:
            for e in graph.entities.values():
                c.execute(
                    "INSERT OR REPLACE INTO entities VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (e.id, inv_id, e.type, e.value, e.label, e.confidence,
                     json.dumps(e.tags), e.source, json.dumps(e.attrs),
                     e.first_seen, e.last_seen),
                )
                if self.fts:
                    content = " ".join(str(x) for x in
                                       [e.value, e.label, e.type, " ".join(e.tags),
                                        json.dumps(e.attrs)])
                    c.execute(
                        "INSERT INTO search(investigation_id, entity_id, kind, content) "
                        "VALUES (?,?,?,?)", (inv_id, e.id, "entity", content)
                    )
            for ed in graph.edges.values():
                c.execute(
                    "INSERT OR REPLACE INTO edges VALUES (?,?,?,?,?,?,?,?,?)",
                    (ed.id, inv_id, ed.source_id, ed.target_id, ed.type,
                     ed.label, ed.confidence, ed.source, json.dumps(ed.attrs)),
                )
            for ev in graph.evidence.values():
                c.execute(
                    "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (ev.id, inv_id, ev.entity_id, ev.edge_id, ev.kind, ev.summary,
                     ev.source_plugin, ev.url, json.dumps(ev.raw), ev.collected_at),
                )
            c.execute(
                "UPDATE investigations SET updated_at=? WHERE id=?", (now, inv_id)
            )

    def load_graph(self, inv_id: str) -> Graph:
        g = Graph()
        for r in self.conn.execute(
            "SELECT * FROM entities WHERE investigation_id=?", (inv_id,)
        ):
            g.entities[r["id"]] = Entity(
                id=r["id"], type=r["type"], value=r["value"], label=r["label"],
                confidence=r["confidence"], tags=json.loads(r["tags"] or "[]"),
                source=r["source"] or "", attrs=json.loads(r["attrs"] or "{}"),
                first_seen=r["first_seen"], last_seen=r["last_seen"],
            )
        for r in self.conn.execute(
            "SELECT * FROM edges WHERE investigation_id=?", (inv_id,)
        ):
            g.edges[r["id"]] = Edge(
                id=r["id"], source_id=r["source_id"], target_id=r["target_id"],
                type=r["type"], label=r["label"], confidence=r["confidence"],
                source=r["source"] or "", attrs=json.loads(r["attrs"] or "{}"),
            )
        for r in self.conn.execute(
            "SELECT * FROM evidence WHERE investigation_id=?", (inv_id,)
        ):
            g.evidence[r["id"]] = Evidence(
                id=r["id"], entity_id=r["entity_id"], edge_id=r["edge_id"],
                kind=r["kind"], summary=r["summary"],
                source_plugin=r["source_plugin"] or "", url=r["url"],
                raw=json.loads(r["raw"]) if r["raw"] else None,
                collected_at=r["collected_at"],
            )
        return g

    # -- notes ------------------------------------------------------------- #
    def add_note(self, inv_id: str, body: str, entity_id: str | None = None,
                 author: str = "") -> str:
        nid = new_id()
        with self.tx() as c:
            c.execute(
                "INSERT INTO notes VALUES (?,?,?,?,?,?)",
                (nid, inv_id, entity_id, body, author, utcnow()),
            )
        return nid

    # -- search ------------------------------------------------------------ #
    def search(self, query: str, inv_id: str | None = None,
               limit: int = 50) -> list[dict[str, Any]]:
        if self.fts:
            sql = ("SELECT investigation_id, entity_id, kind, "
                   "snippet(search, 3, '[', ']', '...', 12) AS snippet "
                   "FROM search WHERE search MATCH ?")
            params: list[Any] = [query]
            if inv_id:
                sql += " AND investigation_id=?"
                params.append(inv_id)
            sql += " LIMIT ?"
            params.append(limit)
            try:
                return [dict(r) for r in self.conn.execute(sql, params)]
            except sqlite3.OperationalError:
                pass
        # fallback: LIKE on entity values/labels
        sql = ("SELECT investigation_id, id AS entity_id, 'entity' AS kind, "
               "value AS snippet FROM entities WHERE (value LIKE ? OR label LIKE ?)")
        params = [f"%{query}%", f"%{query}%"]
        if inv_id:
            sql += " AND investigation_id=?"
            params.append(inv_id)
        sql += " LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self.conn.execute(sql, params)]
