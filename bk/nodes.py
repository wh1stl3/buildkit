from dataclasses import dataclass
import json
import re
from pathlib import Path


@dataclass(frozen=True)
class Node:
    name: str
    dependencies: tuple
    capability: str


NODES = (
    Node("prepare", (), "prepare"),
    Node("definition", (), "definition"),
    Node("payload", ("prepare", "definition"), "payload"),
    Node("firmware", (), "firmware"),
    Node("bootimg", ("payload", "firmware"), "bootimg"),
)

INPUT_KINDS = frozenset({"source", "patched-source", "generated", "external", "legacy"})


def load_profile(path):
    path = Path(path).resolve()
    if path.is_dir():
        path = path / "profile.json"
    config = json.loads(path.read_text(encoding="utf-8"))
    if "nodes" not in config:
        return path, config
    nodes = config["nodes"]
    if not isinstance(nodes, dict) or not nodes:
        raise ValueError("profile nodes must be a nonempty object")
    for name, node in nodes.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError(f"invalid node name: {name!r}")
        if not isinstance(node, dict):
            raise ValueError(f"invalid node: {name}")
        command, inputs, outputs = (node.get("command"), node.get("inputs"),
                                    node.get("outputs"))
        if (not isinstance(command, list) or not command
                or any(not isinstance(x, str) or not x for x in command)):
            raise ValueError(f"invalid command for {name}")
        if not isinstance(inputs, list):
            raise ValueError(f"invalid inputs for {name}")
        if (not isinstance(outputs, list) or not outputs
                or any(not isinstance(x, str) or not x.startswith("{out}/")
                       or any(p in ("", ".", "..") for p in x[6:].split("/"))
                       or "\\" in x for x in outputs)
                or len(outputs) != len(set(outputs))):
            raise ValueError(f"invalid outputs for {name}")
        if not isinstance(node.get("cwd", "."), str):
            raise ValueError(f"invalid cwd for {name}")
        for item in inputs:
            if not isinstance(item, dict):
                raise ValueError(f"invalid input for {name}")
            if set(item) in ({"node"}, {"node", "kind"}):
                if (not isinstance(item["node"], str) or item["node"] not in nodes
                        or ("kind" in item and item["kind"] != "generated")):
                    raise ValueError(f"unknown dependency for {name}")
            elif (set(item) in ({"path", "sha256"}, {"path", "sha256", "kind"},
                                {"path", "kind"})
                  and isinstance(item["path"], str) and item["path"]
                  and ("kind" not in item or item["kind"] in INPUT_KINDS)
                  and (("sha256" in item and isinstance(item["sha256"], str)
                        and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]))
                       or ("sha256" not in item
                           and item["kind"] in {"source", "patched-source"}))):
                pass
            else:
                raise ValueError(f"invalid input for {name}: {item!r}")
    visiting, done = set(), set()

    def visit(name):
        if name in visiting:
            raise ValueError("cycle in node graph")
        if name in done:
            return
        visiting.add(name)
        for item in nodes[name]["inputs"]:
            if "node" in item:
                visit(item["node"])
        visiting.remove(name)
        done.add(name)

    for name in nodes:
        visit(name)
    return path, config
