from dataclasses import dataclass
import json
import re
from pathlib import Path

from .key import digest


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


def external_input(item):
    if "origin" not in item and "provenance" not in item:
        return False
    provenance = item.get("provenance")
    if (item.get("origin") != "external-input"
            or ("kind" in item and item["kind"] != "external")
            or not isinstance(item.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
            or not isinstance(provenance, dict)
            or set(provenance) != {"source", "generation", "irreproducible"}
            or any(not isinstance(value, str) or not value.strip()
                   for value in provenance.values())):
        raise ValueError(f"invalid external input: {item!r}")
    return True


def external_file_digest(path):
    if not path.is_file():
        raise ValueError(f"external input is not a file: {path}")
    return digest(path)


def tree_input(root, trees, item):
    tree = trees[item["tree"]]
    base = (root / tree["path"]).resolve()
    path = (base / item.get("path", ".")).resolve()
    if not path.is_relative_to(base):
        raise ValueError(f"tree input escapes {item['tree']}: {item.get('path')}")
    return base, path, tree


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
    trees = config.get("source_trees", {})
    if not isinstance(trees, dict):
        raise ValueError("source_trees must be an object")
    for name, tree in trees.items():
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", name)
                or not isinstance(tree, dict)
                or set(tree) not in ({"path"}, {"path", "sha256"})
                or not isinstance(tree["path"], str) or not tree["path"]
                or ("sha256" in tree and (not isinstance(tree["sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", tree["sha256"])))):
            raise ValueError(f"invalid source tree: {name!r}")
    variables = [name.upper().replace("-", "_") for name in trees]
    if len(variables) != len(set(variables)):
        raise ValueError("source tree names collide in the environment")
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
        if type(node.get("relocatable", False)) is not bool:
            raise ValueError(f"invalid relocatable setting for {name}")
        if type(node.get("object_cache", False)) is not bool:
            raise ValueError(f"invalid object_cache setting for {name}")
        if node.get("object_cache") and not node.get("relocatable"):
            raise ValueError(f"object_cache requires relocatable for {name}")
        expected_outputs = node.get("expected_outputs")
        if expected_outputs is not None:
            if (not isinstance(expected_outputs, dict)
                    or any(not isinstance(k, str) or k not in outputs
                           or not isinstance(v, str)
                           or not re.fullmatch(r"[0-9a-f]{64}", v)
                           for k, v in expected_outputs.items())):
                raise ValueError(f"invalid expected_outputs for {name}")
        incremental = node.get("incremental_tree")
        if incremental is not None and (
                not isinstance(incremental, str) or incremental not in trees
                or not node.get("relocatable")
                or {"tree": incremental} not in inputs):
            raise ValueError(f"invalid incremental_tree for {name}")
        for item in inputs:
            if not isinstance(item, dict):
                raise ValueError(f"invalid input for {name}")
            external_input(item)
            if set(item) in ({"node"}, {"node", "kind"}):
                if (not isinstance(item["node"], str) or item["node"] not in nodes
                        or ("kind" in item and item["kind"] != "generated")):
                    raise ValueError(f"unknown dependency for {name}")
            elif set(item) in ({"tree"}, {"tree", "path"}):
                if (not isinstance(item["tree"], str) or item["tree"] not in trees
                        or ("path" in item and (not isinstance(item["path"], str)
                            or not item["path"] or Path(item["path"]).is_absolute()))):
                    raise ValueError(f"invalid tree input for {name}: {item!r}")
            elif (set(item) <= {"path", "kind", "sha256", "origin", "provenance"}
                  and "path" in item
                  and isinstance(item["path"], str) and item["path"]
                  and ("kind" not in item or item["kind"] in INPUT_KINDS)
                  and ("sha256" not in item or (isinstance(item["sha256"], str)
                       and re.fullmatch(r"[0-9a-f]{64}", item["sha256"])))):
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
