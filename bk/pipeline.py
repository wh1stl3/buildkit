import json
import subprocess
import sys
from pathlib import Path

from .cache import Cache
from .key import digest, key
from .nodes import NODES


def build(profile, tool, work, cache):
    profile, tool, work = Path(profile), Path(tool), Path(work)
    config = json.loads((profile / "profile.json").read_text(encoding="utf-8"))
    work.mkdir(parents=True, exist_ok=True)
    store = Cache(cache)
    nodes = {node.name: node for node in NODES}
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
        if not store.get(action, output):
            command = [sys.executable, "-B", str(tool), name, str(output),
                       str(source)] + [str(done[dep]) for dep in node.dependencies]
            subprocess.run(command, cwd=work, check=True, capture_output=True)
            store.put(action, output)
            executed.append(name)
        keys[name], done[name] = action, output
        visiting.remove(name)

    for node in NODES:
        visit(node.name)
    return done, executed, keys
