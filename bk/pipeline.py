import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .cache import Cache
from .key import digest, input_digest, key
from .nodes import NODES, load_profile


def build(profile, tool, work, cache, to=None, cache_enabled=True, input_records=None):
    profile, tool, work = Path(profile), Path(tool), Path(work)
    profile_path, config = load_profile(profile)
    if "nodes" in config:
        return build_nodes(profile_path, config, work, cache, to, cache_enabled, input_records)
    profile = profile_path.parent
    work.mkdir(parents=True, exist_ok=True)
    store = Cache(cache) if cache_enabled else None
    nodes = {node.name: node for node in NODES}
    to = to or NODES[-1].name
    if to not in nodes:
        raise ValueError(f"unknown node: {to}")
    done, visiting, executed, keys = {}, set(), [], {}

    def visit(name):
        if name in done:
            return
        if name in visiting:
            raise ValueError("cycle in node graph")
        visiting.add(name)
        node = nodes[name]
        for dep in node.dependencies:
            visit(dep)
        source = (profile / config["inputs"][name]).resolve()
        if not source.is_relative_to(profile.resolve()) or not source.is_file():
            raise ValueError(f"invalid input for {name}")
        declaration = {
            "node": name, "source_pin": config["source_pin"],
            "tool_sha256": digest(tool), "python": list(sys.version_info[:3]),
            "input_sha256": digest(source),
            "dependencies": {dep: keys[dep] for dep in node.dependencies},
        }
        action = key(declaration)
        output = work / (name + ".bin")
        if store is None or not store.get(action, output):
            command = [sys.executable, "-B", str(tool), name, str(output),
                       str(source)] + [str(done[dep]) for dep in node.dependencies]
            subprocess.run(command, cwd=work, check=True, capture_output=True)
            if store is not None:
                store.put(action, output)
            executed.append(name)
        keys[name], done[name] = action, output
        visiting.remove(name)

    visit(to)
    return done, executed, keys


def build_nodes(profile, config, work, cache, to, cache_enabled, input_records=None):
    nodes = config["nodes"]
    to = to or next(reversed(nodes))
    if to not in nodes:
        raise ValueError(f"unknown node: {to}")
    work = work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    root = (profile.parent / config.get("root", ".")).resolve()
    store = Cache(Path(cache) / "profile-nodes") if cache_enabled else None
    done, executed, keys = {}, [], {}

    def visit(name):
        if name in done:
            return
        node = nodes[name]
        dependencies = [item["node"] for item in node["inputs"] if "node" in item]
        for dep in dependencies:
            visit(dep)
        inputs = []
        for index, item in enumerate(node["inputs"]):
            if "path" in item:
                path = (root / item["path"]).resolve()
                actual = input_digest(path)
                if "sha256" in item and actual != item["sha256"]:
                    raise ValueError(f"input mismatch for {name}: {item['path']}")
                inputs.append({"path": str(path), "sha256": actual,
                               **({"kind": item["kind"]} if "kind" in item else {})})
                if input_records is not None:
                    input_records.append({"name": f"{name}-{index}", "sha256": actual})
            else:
                inputs.append({"node": item["node"], "key": keys[item["node"]],
                               "outputs": [digest(p) for p in done[item["node"]]],
                               **({"kind": item["kind"]} if "kind" in item else {})})
        cwd = (root / node.get("cwd", ".")).resolve()
        program = node["command"][0]
        executable = (str(cwd / program) if os.path.dirname(program)
                      else shutil.which(program, path=os.environ.get("PATH")))
        if executable is None or not Path(executable).is_file():
            raise ValueError(f"tool not found for {name}: {program}")
        executable = str(Path(executable).resolve())
        declaration = {"node": name, "command": node["command"], "cwd": str(cwd),
                       "outputs": node["outputs"], "inputs": inputs,
                       "toolchain": {"executable": executable, "sha256": digest(executable),
                                     "identifier": config.get("toolchain")},
                       "parameters": config.get("parameters", {})}
        action = key(declaration)
        out = Path(tempfile.mkdtemp(prefix=name + "-", dir=work))
        outputs = [out / value[6:] for value in node["outputs"]]
        if store is None or not store.get_files(action, outputs):
            command = []
            for arg in node["command"]:
                if arg.startswith("{node:") and arg.endswith("}") and arg.count("{") == 1:
                    dep = arg[6:-1]
                    if dep not in dependencies:
                        raise ValueError(f"undeclared command dependency: {dep}")
                    command.extend(str(p) for p in done[dep])
                else:
                    if "{node:" in arg:
                        raise ValueError(f"node placeholder must be a whole argument: {arg}")
                    command.append(arg.replace("{out}", str(out)))
            command[0] = executable
            try:
                subprocess.run(command, cwd=cwd, check=True, capture_output=True)
            except subprocess.CalledProcessError as exc:
                error = exc.stderr.decode(errors="replace").strip()
                raise RuntimeError(f"node {name} failed (exit {exc.returncode}); "
                                   f"outputs retained at {out}: {error}") from exc
            for output in outputs:
                if not output.is_file():
                    raise ValueError(f"missing output for {name}: {output}")
            if store is not None:
                store.put_files(action, outputs)
            executed.append(name)
        keys[name], done[name] = action, outputs

    visit(to)
    return done, executed, keys
