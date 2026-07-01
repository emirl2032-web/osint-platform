"""Workflow engine: reusable, dependency-aware investigation pipelines.

A workflow is a DAG of steps. Each step runs a plugin against either the seed
target (``$target``) or the outputs of an upstream step (``$step_id``), optionally
filtered by entity type. Independent steps at the same dependency level run
**concurrently**; results flow into one shared graph. Workflows load from and
save to YAML or JSON, so they're reviewable, diffable and shareable — the basis
for the visual drag-and-drop builder in the web UI (each node == one step).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import _miniyaml
from .engine import Engine, EventHook
from .errors import WorkflowError
from .graph import Graph
from .types import Entity, utcnow


def _yaml_loads(text: str) -> Any:
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text)
    except ImportError:
        return _miniyaml.loads(text)


def _yaml_dumps(data: Any) -> str:
    try:
        import yaml  # type: ignore
        return yaml.safe_dump(data, sort_keys=False)
    except ImportError:
        return _miniyaml.dumps(data)


@dataclass
class WorkflowStep:
    id: str
    plugin: str
    input: str = "$target"        # "$target" or "$<upstream_step_id>"
    input_type: str | None = None  # only feed upstream outputs of this type
    depends_on: list[str] = field(default_factory=list)
    retries: int = 1

    def __post_init__(self) -> None:
        # An upstream input implies a dependency on that step.
        if self.input.startswith("$") and self.input != "$target":
            dep = self.input[1:]
            if dep not in self.depends_on:
                self.depends_on.append(dep)

    def to_dict(self) -> dict[str, Any]:
        d = {"id": self.id, "plugin": self.plugin, "input": self.input}
        if self.input_type:
            d["input_type"] = self.input_type
        if self.retries != 1:
            d["retries"] = self.retries
        return d


@dataclass
class Workflow:
    name: str
    steps: list[WorkflowStep]
    version: str = "1.0.0"
    description: str = ""
    author: str = ""
    active: bool = False  # whether this workflow may run active plugins

    # -- (de)serialisation ------------------------------------------------- #
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Workflow:
        steps = [WorkflowStep(**s) for s in data.get("steps", [])]
        return cls(
            name=data["name"],
            steps=steps,
            version=str(data.get("version", "1.0.0")),
            description=data.get("description", ""),
            author=data.get("author", ""),
            active=bool(data.get("active", False)),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Workflow:
        path = Path(path)
        text = path.read_text()
        data = json.loads(text) if path.suffix == ".json" else _yaml_loads(text)
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "active": self.active,
            "steps": [s.to_dict() for s in self.steps],
        }

    def to_yaml(self) -> str:
        return _yaml_dumps(self.to_dict())

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        text = self.to_json() if path.suffix == ".json" else self.to_yaml()
        path.write_text(text)
        return path

    # -- validation & ordering -------------------------------------------- #
    def validate(self) -> None:
        ids = [s.id for s in self.steps]
        if len(ids) != len(set(ids)):
            raise WorkflowError("duplicate step ids")
        idset = set(ids)
        for s in self.steps:
            for dep in s.depends_on:
                if dep not in idset:
                    raise WorkflowError(f"step '{s.id}' depends on unknown '{dep}'")
        self.execution_levels()  # raises on cycle

    def execution_levels(self) -> list[list[WorkflowStep]]:
        """Topological grouping: each inner list can run concurrently."""
        levels: list[list[WorkflowStep]] = []
        done: set[str] = set()
        while len(done) < len(self.steps):
            ready = [s for s in self.steps
                     if s.id not in done and all(d in done for d in s.depends_on)]
            if not ready:
                raise WorkflowError("workflow has a dependency cycle")
            levels.append(ready)
            done.update(s.id for s in ready)
        return levels


@dataclass
class WorkflowRun:
    workflow: str
    target: str
    graph: Graph
    step_results: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    finished_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow": self.workflow,
            "target": self.target,
            "stats": self.graph.stats(),
            "steps": self.step_results,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "graph": self.graph.to_dict(),
        }


class WorkflowRunner:
    def __init__(self, engine: Engine | None = None) -> None:
        self.engine = engine or Engine()

    async def run(
        self,
        workflow: Workflow,
        target: str | Entity,
        *,
        on_event: EventHook | None = None,
    ) -> WorkflowRun:
        import asyncio

        workflow.validate()
        if isinstance(target, str):
            from .detect import infer_entity_type
            seed = Entity(type=infer_entity_type(target), value=target,
                          confidence=1.0, source="seed")
        else:
            seed = target

        graph = Graph()
        graph.add_entity(seed)
        run = WorkflowRun(workflow=workflow.name, target=seed.value,
                          graph=graph, started_at=utcnow())
        # Outputs produced by each step, for downstream steps to consume.
        step_outputs: dict[str, list[Entity]] = {}

        for level in workflow.execution_levels():
            async def run_step(step: WorkflowStep) -> tuple[str, Any]:
                inputs = self._resolve_inputs(step, seed, step_outputs)
                produced: list[Entity] = []
                counts = {"entities": 0, "edges": 0, "errors": 0}
                for inp in inputs:
                    pr = await self.engine.run_plugin(
                        self.engine_cls(step.plugin), inp,
                        retries=step.retries, on_event=on_event,
                    )
                    before = set(graph.entities)
                    graph.merge_result(pr)
                    produced.extend(
                        graph.entities[i] for i in set(graph.entities) - before
                    )
                    counts["entities"] += len(pr.entities)
                    counts["edges"] += len(pr.edges)
                    counts["errors"] += len(pr.errors)
                step_outputs[step.id] = produced
                return step.id, counts

            results = await asyncio.gather(*(run_step(s) for s in level))
            for sid, counts in results:
                run.step_results[sid] = counts

        run.finished_at = utcnow()
        return run

    def engine_cls(self, plugin_name: str):
        from . import registry
        try:
            return registry.get(plugin_name)
        except KeyError as e:
            raise WorkflowError(f"unknown plugin '{plugin_name}'") from e

    def _resolve_inputs(
        self,
        step: WorkflowStep,
        seed: Entity,
        step_outputs: dict[str, list[Entity]],
    ) -> list[Entity]:
        if step.input == "$target":
            entities = [seed]
        else:
            entities = step_outputs.get(step.input[1:], [])
        if step.input_type:
            entities = [e for e in entities if e.type == step.input_type]
        return entities

    def run_sync(self, workflow: Workflow, target: str | Entity, **kw: Any):
        import asyncio
        return asyncio.run(self.run(workflow, target, **kw))


# A couple of built-in templates so `osint workflow templates` is useful day one.
TEMPLATES: dict[str, dict[str, Any]] = {
    "domain-recon": {
        "name": "domain-recon",
        "version": "1.0.0",
        "description": "Passive footprint of a domain: DNS, WHOIS, certs, archive.",
        "steps": [
            {"id": "dns", "plugin": "dns", "input": "$target"},
            {"id": "whois", "plugin": "whois", "input": "$target"},
            {"id": "certs", "plugin": "crtsh", "input": "$target"},
            {"id": "fingerprint", "plugin": "http_fingerprint", "input": "$target"},
            {"id": "archive", "plugin": "wayback", "input": "$target"},
            # second hop: fingerprint subdomains discovered via certificate transparency
            {"id": "subdomain_fp", "plugin": "http_fingerprint",
             "input": "$certs", "input_type": "subdomain"},
        ],
    },
    "ioc-triage": {
        "name": "ioc-triage",
        "version": "1.0.0",
        "description": "Extract indicators from a blob of text, then enrich domains.",
        "steps": [
            {"id": "extract", "plugin": "ioc_extract", "input": "$target"},
            {"id": "dns", "plugin": "dns", "input": "$extract", "input_type": "domain"},
        ],
    },
}


def template(name: str) -> Workflow:
    if name not in TEMPLATES:
        raise WorkflowError(f"unknown template '{name}'")
    return Workflow.from_dict(TEMPLATES[name])
