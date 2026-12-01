from dataclasses import dataclass
from pathlib import Path

from .actionkey import action_key
from .adapter import InputMissing, registered
from .manifest import relative_path
from .node import NodeResult
from .steps import bootimg, definition, firmware, payload, prepare


STEPS = {"prepare": prepare, "definition": definition, "payload": payload,
         "bootimg": bootimg, "firmware": firmware}
DEFAULT_ORDER = ("prepare", "definition", "payload", "firmware", "bootimg")
DEPENDENCIES = {"payload": ("definition",), "bootimg": ("payload", "firmware")}


@dataclass
class Context:
    workdir: Path
    outdir: Path
    tools: dict
    outputs: dict
    adt: str
    inputs: object


class Pipeline:
    def __init__(self, *, workdir, tools, outputs, adt, toolchain,
                 inputs=None, manifest_inputs=None, macros=None, patches=None, order=None):
        self.workdir = Path(workdir)
        self.tools = tools
        self.outputs = outputs
        self.adt = relative_path(adt)
        self.toolchain = toolchain
        self.inputs = inputs
        self.manifest_inputs = manifest_inputs or []
        self.macros = macros or []
        self.patches = patches or []
        self.order = tuple(DEFAULT_ORDER if order is None else order)

    def validate(self, options):
        if len(self.order) != len(STEPS) or set(self.order) != set(STEPS):
            raise ValueError("pipeline order must contain each registered node exactly once")
        positions = {name: index for index, name in enumerate(self.order)}
        for name, dependencies in DEPENDENCIES.items():
            for dependency in dependencies:
                if positions[dependency] >= positions[name]:
                    raise ValueError(f"{name} requires {dependency} before it")
        for name in self.order:
            registered(self, name)
        if not self.workdir.is_dir():
            raise InputMissing("workdir does not exist")
        return self.inputs

    def key(self, inputs, options):
        return None

    def action_key(self, **fields):
        config = dict(fields.pop("config", {}) or {})
        config["pipeline_order"] = list(self.order)
        return action_key(config=config, **fields)

    def node(self, inputs, options, workdir):
        ctx = Context(self.workdir, workdir, self.tools, self.outputs, self.adt, inputs)
        outputs = []
        for name in self.order:
            result = STEPS[name].run(ctx)
            paths = [relative_path(path) for path in result["outputs"]]
            if name == "payload" and self.adt not in paths:
                raise ValueError("payload did not report the ADT output")
            outputs.extend(paths)
        return NodeResult(outputs, self.manifest_inputs, ["adt.random-seed"])
