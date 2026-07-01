from osint.core import Entity, Graph, Store
from osint.core.types import Edge


def _graph() -> Graph:
    g = Graph()
    a = g.add_entity(Entity("domain", "acme.com", tags=["seed"]))
    b = g.add_entity(Entity("ip", "203.0.113.7"))
    g.add_edge(Edge(a.id, b.id, "resolves_to"))
    return g


def test_create_save_load_roundtrip(tmp_path):
    store = Store(tmp_path / "t.db")
    inv = store.create_investigation("case-1", "acme.com")
    store.save_graph(inv, _graph())
    g2 = store.load_graph(inv)
    assert len(g2.entities) == 2
    assert len(g2.edges) == 1
    assert store.get_investigation(inv)["name"] == "case-1"


def test_list_and_delete(tmp_path):
    store = Store(tmp_path / "t.db")
    inv = store.create_investigation("case-2", "x")
    store.save_graph(inv, _graph())
    assert any(i["id"] == inv for i in store.list_investigations())
    store.delete_investigation(inv)
    assert store.get_investigation(inv) is None


def test_search(tmp_path):
    store = Store(tmp_path / "t.db")
    inv = store.create_investigation("case-3", "acme.com")
    store.save_graph(inv, _graph())
    hits = store.search("acme")
    assert hits and any("acme" in str(h.get("snippet", "")) for h in hits)


def test_notes(tmp_path):
    store = Store(tmp_path / "t.db")
    inv = store.create_investigation("case-4", "x")
    nid = store.add_note(inv, "suspicious registrar", author="analyst")
    assert nid


def test_in_memory():
    store = Store(":memory:")
    inv = store.create_investigation("mem", "x")
    store.save_graph(inv, _graph())
    assert len(store.load_graph(inv).entities) == 2
