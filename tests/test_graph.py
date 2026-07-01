from osint.core import Entity, Graph
from osint.core.types import Edge, Evidence


def _sample() -> Graph:
    g = Graph()
    a = g.add_entity(Entity("domain", "example.com", confidence=0.5))
    b = g.add_entity(Entity("ip", "1.2.3.4", confidence=0.9))
    c = g.add_entity(Entity("subdomain", "api.example.com"))
    g.add_edge(Edge(a.id, b.id, "resolves_to"))
    g.add_edge(Edge(a.id, c.id, "has_subdomain"))
    g.add_evidence(Evidence("dns", "A record", entity_id=a.id))
    return g


def test_content_addressed_merge():
    g = Graph()
    g.add_entity(Entity("domain", "EXAMPLE.com", confidence=0.3, tags=["a"]))
    g.add_entity(Entity("domain", "example.com", confidence=0.8, tags=["b"]))
    assert len(g.entities) == 1
    only = next(iter(g.entities.values()))
    assert only.confidence == 0.8
    assert set(only.tags) == {"a", "b"}


def test_neighbors_and_degree():
    g = _sample()
    dom = next(e for e in g.entities.values() if e.type == "domain")
    assert g.degree(dom.id) == 2
    assert len(g.neighbors(dom.id)) == 2


def test_filter():
    g = _sample()
    sub = g.filter(types=["ip"])
    assert all(e.type == "ip" for e in sub.entities.values())
    assert len(sub.entities) == 1


def test_clusters_and_components():
    g = _sample()
    assert len(g.connected_components()) == 1
    clusters = g.clusters()
    assert len(set(clusters.values())) >= 1


def test_export_shapes():
    g = _sample()
    cy = g.to_cytoscape()
    assert {n["data"]["id"] for n in cy["nodes"]} == set(g.entities)
    d3 = g.to_d3()
    assert len(d3["links"]) == len(g.edges)


def test_roundtrip():
    g = _sample()
    g2 = Graph.from_dict(g.to_dict())
    assert set(g2.entities) == set(g.entities)
    assert set(g2.edges) == set(g.edges)
