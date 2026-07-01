"""The investigation graph: nodes, typed edges, evidence, and graph algorithms.

Content-addressed ids mean :meth:`Graph.add_entity` naturally *merges* duplicate
discoveries (keeping the highest confidence and union of attributes) instead of
creating parallel nodes. Everything serialises to Cytoscape.js / D3 shapes for
the web UI.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .types import Edge, Entity, Evidence


@dataclass
class Graph:
    entities: dict[str, Entity] = field(default_factory=dict)
    edges: dict[str, Edge] = field(default_factory=dict)
    evidence: dict[str, Evidence] = field(default_factory=dict)

    # -- mutation ---------------------------------------------------------- #
    def add_entity(self, entity: Entity) -> Entity:
        existing = self.entities.get(entity.id)
        if existing is None:
            self.entities[entity.id] = entity
            return entity
        # merge: union attrs/tags, keep best confidence, refresh last_seen
        existing.attrs.update({k: v for k, v in entity.attrs.items()
                               if k not in existing.attrs})
        existing.tags = sorted(set(existing.tags) | set(entity.tags))
        existing.confidence = max(existing.confidence, entity.confidence)
        existing.last_seen = entity.last_seen
        if entity.source and entity.source not in existing.source:
            existing.source = ",".join(filter(None, [existing.source, entity.source]))
        return existing

    def add_edge(self, edge: Edge) -> Edge:
        existing = self.edges.get(edge.id)
        if existing is None:
            self.edges[edge.id] = edge
            return edge
        existing.confidence = max(existing.confidence, edge.confidence)
        existing.attrs.update(edge.attrs)
        return existing

    def add_evidence(self, ev: Evidence) -> Evidence:
        self.evidence[ev.id] = ev
        return ev

    def merge_result(self, result: Any) -> None:
        """Absorb a :class:`PluginResult`."""
        for e in result.entities:
            self.add_entity(e)
        for ed in result.edges:
            self.add_edge(ed)
        for ev in result.evidence:
            self.add_evidence(ev)

    # -- queries ----------------------------------------------------------- #
    def neighbors(self, entity_id: str) -> list[Entity]:
        out: list[Entity] = []
        for e in self.edges.values():
            if e.source_id == entity_id and e.target_id in self.entities:
                out.append(self.entities[e.target_id])
            elif e.target_id == entity_id and e.source_id in self.entities:
                out.append(self.entities[e.source_id])
        return out

    def degree(self, entity_id: str) -> int:
        return sum(
            1 for e in self.edges.values()
            if entity_id in (e.source_id, e.target_id)
        )

    def filter(
        self,
        *,
        types: Iterable[str] | None = None,
        min_confidence: float = 0.0,
        tags: Iterable[str] | None = None,
    ) -> Graph:
        types = set(types) if types else None
        tags = set(tags) if tags else None
        g = Graph()
        for e in self.entities.values():
            if types and e.type not in types:
                continue
            if e.confidence < min_confidence:
                continue
            if tags and not (tags & set(e.tags)):
                continue
            g.entities[e.id] = e
        keep = set(g.entities)
        for ed in self.edges.values():
            if ed.source_id in keep and ed.target_id in keep:
                g.edges[ed.id] = ed
        return g

    # -- algorithms -------------------------------------------------------- #
    def _adjacency(self) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = defaultdict(set)
        for e in self.edges.values():
            if e.source_id in self.entities and e.target_id in self.entities:
                adj[e.source_id].add(e.target_id)
                adj[e.target_id].add(e.source_id)
        for nid in self.entities:
            adj.setdefault(nid, set())
        return adj

    def connected_components(self) -> list[list[str]]:
        adj = self._adjacency()
        seen: set[str] = set()
        comps: list[list[str]] = []
        for start in self.entities:
            if start in seen:
                continue
            q = deque([start])
            comp: list[str] = []
            seen.add(start)
            while q:
                n = q.popleft()
                comp.append(n)
                for m in adj[n]:
                    if m not in seen:
                        seen.add(m)
                        q.append(m)
            comps.append(comp)
        return comps

    def clusters(self, iterations: int = 20) -> dict[str, int]:
        """Label-propagation community detection. Returns node_id -> cluster id.

        Lightweight and deterministic enough for visual clustering of an
        investigation graph without pulling in networkx.
        """
        adj = self._adjacency()
        labels = {n: i for i, n in enumerate(sorted(self.entities))}
        for _ in range(iterations):
            changed = False
            for n in sorted(self.entities):
                if not adj[n]:
                    continue
                counts: dict[int, int] = defaultdict(int)
                for m in adj[n]:
                    counts[labels[m]] += 1
                best = min(
                    counts.items(), key=lambda kv: (-kv[1], kv[0])
                )[0]
                if labels[n] != best:
                    labels[n] = best
                    changed = True
            if not changed:
                break
        # normalise cluster ids to 0..k
        remap: dict[int, int] = {}
        for n in sorted(labels):
            remap.setdefault(labels[n], len(remap))
            labels[n] = remap[labels[n]]
        return labels

    # -- export ------------------------------------------------------------ #
    def stats(self) -> dict[str, Any]:
        by_type: dict[str, int] = defaultdict(int)
        for e in self.entities.values():
            by_type[e.type] += 1
        return {
            "entities": len(self.entities),
            "edges": len(self.edges),
            "evidence": len(self.evidence),
            "by_type": dict(by_type),
            "components": len(self.connected_components()),
        }

    def to_cytoscape(self) -> dict[str, list[dict[str, Any]]]:
        clusters = self.clusters()
        nodes = [
            {
                "data": {
                    "id": e.id,
                    "label": e.label,
                    "type": e.type,
                    "value": e.value,
                    "confidence": round(e.confidence, 3),
                    "cluster": clusters.get(e.id, 0),
                    "degree": self.degree(e.id),
                    "tags": e.tags,
                    "source": e.source,
                }
            }
            for e in self.entities.values()
        ]
        edges = [
            {
                "data": {
                    "id": ed.id,
                    "source": ed.source_id,
                    "target": ed.target_id,
                    "label": ed.label,
                    "type": ed.type,
                    "confidence": round(ed.confidence, 3),
                }
            }
            for ed in self.edges.values()
            if ed.source_id in self.entities and ed.target_id in self.entities
        ]
        return {"nodes": nodes, "edges": edges}

    def to_d3(self) -> dict[str, list[dict[str, Any]]]:
        cy = self.to_cytoscape()
        return {
            "nodes": [n["data"] for n in cy["nodes"]],
            "links": [e["data"] for e in cy["edges"]],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "entities": [e.to_dict() for e in self.entities.values()],
            "edges": [e.to_dict() for e in self.edges.values()],
            "evidence": [e.to_dict() for e in self.evidence.values()],
            "stats": self.stats(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Graph:
        g = cls()
        for e in data.get("entities", []):
            g.entities[e["id"]] = Entity(**e)
        for ed in data.get("edges", []):
            g.edges[ed["id"]] = Edge(**ed)
        for ev in data.get("evidence", []):
            g.evidence[ev["id"]] = Evidence(**ev)
        return g
