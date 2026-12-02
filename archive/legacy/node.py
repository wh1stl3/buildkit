from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class NodeResult:
    outputs: list
    manifest_inputs: list = field(default_factory=list)
    nondeterministic: list = field(default_factory=list)


class Node(Protocol):
    def __call__(self, inputs: Any, options: Any, workdir: Any) -> NodeResult:
        """Produce and verify outputs in workdir; raise on failure."""
        ...
