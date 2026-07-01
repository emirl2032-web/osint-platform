import pytest

from osint.core import Engine, Settings, Workflow, WorkflowRunner, template
from osint.core.errors import WorkflowError
from osint.core.workflow import WorkflowStep


def test_template_validates_and_orders():
    wf = template("domain-recon")
    wf.validate()
    levels = wf.execution_levels()
    names = [[s.id for s in lvl] for lvl in levels]
    flat = [s for lvl in names for s in lvl]
    assert flat.index("subdomain_fp") > flat.index("certs")


def test_cycle_detected():
    wf = Workflow(name="bad", steps=[
        WorkflowStep("a", "dns", depends_on=["b"]),
        WorkflowStep("b", "dns", depends_on=["a"]),
    ])
    with pytest.raises(WorkflowError):
        wf.validate()


def test_unknown_dependency():
    wf = Workflow(name="bad", steps=[WorkflowStep("a", "dns", depends_on=["ghost"])])
    with pytest.raises(WorkflowError):
        wf.validate()


def test_input_implies_dependency():
    step = WorkflowStep("b", "dns", input="$a")
    assert "a" in step.depends_on


def test_yaml_roundtrip():
    wf = template("domain-recon")
    text = wf.to_yaml()
    again = Workflow.from_dict(__import__("osint.core._miniyaml",
                                          fromlist=["loads"]).loads(text))
    assert [s.id for s in again.steps] == [s.id for s in wf.steps]


def test_run_offline_ioc_triage(tmp_path):
    runner = WorkflowRunner(Engine(Settings(offline=True, home=tmp_path, cache_ttl=0)))
    run = runner.run_sync(template("ioc-triage"), "see 1.2.3.4 and evil[.]com")
    assert "extract" in run.step_results
    assert run.graph.stats()["entities"] >= 2
