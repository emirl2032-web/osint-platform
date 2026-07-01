"""Final coverage pass: DB search fallback, type labels, workflow serialisation."""
from __future__ import annotations

import json

from osint.core import Entity, Graph, Store, Workflow, template
from osint.core.types import Edge, confidence_label
from osint.core.workflow import WorkflowStep


def _graph() -> Graph:
    g = Graph()
    a = g.add_entity(Entity("domain", "acme.com"))
    b = g.add_entity(Entity("ip", "203.0.113.7"))
    g.add_edge(Edge(a.id, b.id, "resolves_to"))
    return g


def test_search_like_fallback(tmp_path):
    store = Store(tmp_path / "t.db")
    inv = store.create_investigation("c", "acme.com")
    store.save_graph(inv, _graph())
    store.fts = False  # force the LIKE fallback path
    hits = store.search("acme")
    assert hits and "acme" in str(hits[0]["snippet"])


def test_search_scoped_to_investigation(tmp_path):
    store = Store(tmp_path / "t.db")
    inv = store.create_investigation("c", "acme.com")
    store.save_graph(inv, _graph())
    assert store.search("acme", inv_id=inv)


def test_confidence_labels():
    assert confidence_label(0.9) == "confirmed"
    assert confidence_label(0.7) == "high"
    assert confidence_label(0.4) == "medium"
    assert confidence_label(0.1) == "low"
    assert confidence_label(0.0) == "unknown"
    assert Entity("ip", "1.1.1.1", confidence=0.95).confidence_label == "confirmed"


def test_entity_and_edge_defaults():
    e = Entity("domain", "X.com")  # label defaults to value, id is content-addressed
    assert e.label == "X.com" and len(e.id) == 16
    edge = Edge(e.id, e.id, "self_ref")
    assert edge.label == "self ref"


def test_workflow_json_roundtrip(tmp_path):
    wf = template("domain-recon")
    p = wf.save(tmp_path / "wf.json")
    assert json.loads(p.read_text())["name"] == "domain-recon"
    again = Workflow.from_file(p)
    assert [s.id for s in again.steps] == [s.id for s in wf.steps]


def test_workflow_yaml_file_roundtrip(tmp_path):
    wf = template("ioc-triage")
    p = wf.save(tmp_path / "wf.yaml")
    again = Workflow.from_file(p)
    assert again.name == "ioc-triage"


def test_workflow_step_to_dict_with_retries():
    step = WorkflowStep("s", "dns", retries=3, input_type="subdomain")
    d = step.to_dict()
    assert d["retries"] == 3 and d["input_type"] == "subdomain"
