from dataclasses import dataclass
import errno
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from .key import digest, input_digest, key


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


def pin_fields(item, tree=False):
    if "pin" not in item:
        return
    pin = item["pin"]
    if pin not in ("content", "version", "tree") or tree and pin != "content":
        raise ValueError(f"invalid pin: {item!r}")
    if pin == "tree":
        if (not isinstance(item.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
                or any(field in item for field in
                       ("version", "marker", "bytes", "origin", "provenance"))):
            raise ValueError(f"invalid tree pin: {item!r}")
        if "resolved_path" in item and (
                not isinstance(item["resolved_path"], str) or not item["resolved_path"].strip()):
            raise ValueError(f"invalid resolved_path: {item!r}")
        return
    if pin == "content":
        if (not isinstance(item.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
                or any(field in item for field in ("version", "resolved_path", "marker"))):
            raise ValueError(f"invalid content pin: {item!r}")
        return
    if "sha256" in item or "origin" in item or "provenance" in item:
        raise ValueError(f"invalid version pin: {item!r}")
    if "bytes" in item and (type(item["bytes"]) is not int or item["bytes"] < 0):
        raise ValueError(f"invalid version pin size: {item!r}")
    for field in ("version", "resolved_path"):
        if field in item and (not isinstance(item[field], str) or not item[field].strip()):
            raise ValueError(f"invalid {field}: {item!r}")
    if "marker" in item:
        marker = item["marker"]
        if (not isinstance(marker, dict) or set(marker) != {"path", "sha256"}
                or not isinstance(marker["path"], str) or not marker["path"]
                or Path(marker["path"]).is_absolute()
                or any(part in ("", ".", "..") for part in marker["path"].split("/"))
                or "\\" in marker["path"]
                or not isinstance(marker["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", marker["sha256"])):
            raise ValueError(f"invalid directory marker: {item!r}")


class PinChecks:
    def __init__(self, tree_cache=None):
        self.notified = False
        self.tree_cache = tree_cache

    def legacy(self):
        if not self.notified:
            print("NOTE inputs without pin retain legacy validation and cache semantics",
                  file=sys.stderr)
            self.notified = True

    def check(self, item, path, root):
        pin_fields(item)
        if item["pin"] == "content":
            if path.is_dir():
                raise ValueError(f"content pin is not supported for directories: {item['path']}")
            actual = external_file_digest(path) if external_input(item) else digest(path)
            if actual != item["sha256"]:
                raise ValueError(f"input mismatch: {item['path']}")
            return actual, True
        if not path.exists():
            raise ValueError(f"missing input: {item['path']}")
        if "resolved_path" in item:
            expected = os.path.normcase(os.path.abspath(root / item["resolved_path"]))
            if os.path.normcase(str(path)) != expected:
                print(f"WARNING resolved path mismatch: {item['path']}: "
                      f"{path} != {expected}", file=sys.stderr)
        if item["pin"] == "tree":
            if not path.is_dir():
                raise ValueError(f"tree input is not a directory: {item['path']}")
            actual = (self.tree_cache.digest(path) if self.tree_cache is not None
                      else input_digest(path))
            if actual != item["sha256"]:
                print(f"WARNING directory tree mismatch: {item['path']}: "
                      f"{actual} != {item['sha256']}", file=sys.stderr)
            elif self.tree_cache is not None and self.tree_cache.changes.get(path):
                print(f"WARNING directory tree changed: {item['path']}: "
                      f"{self.tree_cache.changes[path]} -> {actual}", file=sys.stderr)
            return actual, True
        if path.is_dir():
            if "version" in item or "bytes" in item:
                raise ValueError(f"directory cannot specify a tool version: {item['path']}")
            marker_digest = None
            if "marker" in item:
                marker = item["marker"]
                marker_path = (path / marker["path"]).resolve()
                if not marker_path.is_relative_to(path):
                    raise ValueError(f"directory marker escapes input: {item['path']}")
                try:
                    if marker_path.is_file():
                        marker_digest = digest(marker_path)
                except OSError:
                    pass
                if marker_digest != marker["sha256"]:
                    print(f"WARNING directory marker mismatch: {item['path']}/"
                          f"{marker['path']}", file=sys.stderr)
            return key({"directory": str(path), "marker": marker_digest}), False
        if "marker" in item:
            raise ValueError(f"directory marker on non-directory: {item['path']}")
        if not path.is_file():
            raise ValueError(f"version input is not a regular file: {item['path']}")
        size = path.stat().st_size
        if "bytes" in item and size != item["bytes"]:
            print(f"WARNING file size mismatch: {item['path']}: "
                  f"{size} != {item['bytes']}", file=sys.stderr)
        if not os.access(path, os.X_OK):
            print(f"WARNING file version unavailable: {item['path']} "
                  f"(not executable, bytes={size})", file=sys.stderr)
            return digest(path), True
        if "version" in item:
            try:
                result = subprocess.run([str(root / item["path"]), "--version"], capture_output=True,
                                        text=True, errors="replace", timeout=5)
            except OSError as exc:
                if exc.errno in (errno.ENOEXEC, errno.EACCES) or getattr(exc, "winerror", None) == 193:
                    print(f"WARNING file version unavailable: {item['path']} "
                          f"(not executable, bytes={size})", file=sys.stderr)
                    return digest(path), True
                raise ValueError(f"tool is not executable: {item['path']}: {exc}") from exc
            except subprocess.TimeoutExpired:
                print(f"WARNING tool version timed out: {item['path']}", file=sys.stderr)
            else:
                lines = (result.stdout or result.stderr).splitlines()
                actual_version = lines[0].strip() if lines else ""
                if actual_version != item["version"]:
                    actual_version = next(
                        (line.strip() for line in lines
                         if re.search(r"(?<![\w./\\-])\d+\.\d+(?:\.\d+)*\b", line)),
                        actual_version)
                if result.returncode or actual_version != item["version"]:
                    print(f"WARNING tool version mismatch: {item['path']}: "
                          f"{actual_version!r} != {item['version']!r}", file=sys.stderr)
        return digest(path), True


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
                or set(tree) not in ({"path"}, {"path", "sha256"},
                                     {"path", "sha256", "pin"})
                or not isinstance(tree["path"], str) or not tree["path"]
                or ("sha256" in tree and (not isinstance(tree["sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", tree["sha256"])))):
            raise ValueError(f"invalid source tree: {name!r}")
        pin_fields(tree, tree=True)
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
            pin_fields(item)
            if set(item) in ({"node"}, {"node", "kind"}):
                if (not isinstance(item["node"], str) or item["node"] not in nodes
                        or ("kind" in item and item["kind"] != "generated")):
                    raise ValueError(f"unknown dependency for {name}")
            elif set(item) in ({"tree"}, {"tree", "path"}):
                if (not isinstance(item["tree"], str) or item["tree"] not in trees
                        or ("path" in item and (not isinstance(item["path"], str)
                            or not item["path"] or Path(item["path"]).is_absolute()))):
                    raise ValueError(f"invalid tree input for {name}: {item!r}")
            elif ((set(item) - {"pin"} in (
                       {"path", "sha256"}, {"path", "sha256", "kind"},
                       {"path", "kind"}, {"path", "sha256", "origin", "provenance"},
                       {"path", "sha256", "kind", "origin", "provenance"})
                   or (item.get("pin") == "version"
                       and set(item) <= {"path", "kind", "pin", "version", "bytes",
                                           "resolved_path", "marker"})
                   or (item.get("pin") == "tree"
                       and set(item) <= {"path", "kind", "pin", "sha256",
                                          "resolved_path"}))
                  and "path" in item
                  and isinstance(item["path"], str) and item["path"]
                  and ("kind" not in item or item["kind"] in INPUT_KINDS)
                  and (("sha256" in item and isinstance(item["sha256"], str)
                         and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]))
                        or item.get("pin") == "version"
                        or ("sha256" not in item
                            and item.get("kind") in {"source", "patched-source"}))):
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
