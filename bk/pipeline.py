import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .cache import Cache
from .key import digest, input_digest, key
from .nodes import NODES, PinChecks, external_file_digest, external_input, load_profile, tree_input


def node_environment(work, root, name, inputs, out, options):
    base = work.parent / ".bk-env"
    env = {
        "HOME": str(base / "home"),
        "TMPDIR": str(base / "tmp"),
        "PATH": os.defpath if os.name == "nt" else "/usr/local/bin:/usr/bin:/bin",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": "0",
        "LC_ALL": "C",
        "PYTHONHASHSEED": "0",
    }
    values = options.get("env", {})
    if not isinstance(values, dict):
        raise ValueError("environment env must be an object")
    for variable, value in values.items():
        if (not isinstance(variable, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", variable)
                or variable.startswith(("GIT_CONFIG_", "BK_INCREMENTAL_", "BK_SOURCE_TREE_"))
                or not isinstance(value, str)
                or "\0" in value):
            raise ValueError(f"invalid environment entry: {variable!r}")
    env.update(values)
    for variable, maximum in (("SOURCE_DATE_EPOCH", None),
                              ("PYTHONHASHSEED", 2**32 - 1)):
        value = env[variable]
        if (not re.fullmatch(r"[0-9]+", value)
                or (maximum is not None and int(value) > maximum)):
            raise ValueError(f"invalid {variable}: {value!r}")
    for variable in ("HOME", "TMPDIR"):
        if not Path(env[variable]).is_absolute():
            raise ValueError(f"{variable} must be an absolute path")
        Path(env[variable]).mkdir(parents=True, exist_ok=True)
    env["GIT_CONFIG_NOSYSTEM"] = "1"

    configured = options.get("safe_directories", {})
    if not isinstance(configured, dict) or any(
            not isinstance(k, str) or not isinstance(v, list)
            or any(not isinstance(p, str) or not p for p in v)
            for k, v in configured.items()):
        raise ValueError("safe_directories must map node names to path arrays")
    safe = {str(root)}
    for item in inputs:
        if "path" in item:
            path = Path(item["path"])
            if path.is_dir() and (path / ".git").exists():
                safe.add(str(path))
    for value in configured.get("*", []) + configured.get(name, []):
        value = value.replace("{out}", str(out)).replace("{root}", str(root))
        path = (root / value).resolve()
        safe.add(str(path))
    if any(char in path for path in safe for char in "\r\n\0"):
        raise ValueError("invalid safe.directory path")
    content = "[safe]\n" + "".join(
        "\tdirectory = " + json.dumps(path, ensure_ascii=False) + "\n"
        for path in sorted(safe))
    git_config = Path(env["TMPDIR"]) / ("bk-git-" + key(content) + ".config")
    try:
        with git_config.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    except FileExistsError:
        if git_config.read_text(encoding="utf-8") != content:
            raise ValueError(f"temporary Git config differs: {git_config}")
    env["GIT_CONFIG_GLOBAL"] = str(git_config)
    return env, content


def logical_environment(env, git_config, work, out, options):
    replacements = [(str(out), "{out}"), (str(work), "{work}")]
    configured = options.get("env", {})
    for name in ("HOME", "TMPDIR"):
        if name not in configured:
            replacements.append((env[name], "{" + name.lower() + "}"))
    replacements.sort(key=lambda pair: len(pair[0]), reverse=True)

    def normalize(value):
        for actual, logical in replacements:
            value = re.sub(re.escape(actual) + r'(?=$|[/\\\s"=:;])',
                           lambda match: logical, value)
        return value

    logical = {name: normalize(value) for name, value in env.items()}
    logical["GIT_CONFIG_GLOBAL"] = "{git-config}"
    safe = [json.loads(line.split(" = ", 1)[1]) for line in git_config.splitlines()[1:]]
    content = "[safe]\n" + "".join(
        "\tdirectory = " + json.dumps(path, ensure_ascii=False) + "\n"
        for path in sorted(normalize(path) for path in safe))
    return logical, content


def build(profile, tool, work, cache, to=None, cache_enabled=True, input_records=None,
          environment=None):
    profile, tool, work = Path(profile), Path(tool), Path(work)
    profile_path, config = load_profile(profile)
    if "nodes" in config:
        return build_nodes(profile_path, config, work, cache, to, cache_enabled,
                           input_records, environment)
    PinChecks().legacy()
    if environment is not None:
        raise ValueError("environment requires a node profile")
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


def build_nodes(profile, config, work, cache, to, cache_enabled, input_records=None,
                environment=None):
    nodes = config["nodes"]
    to = to or next(reversed(nodes))
    if to not in nodes:
        raise ValueError(f"unknown node: {to}")
    work = work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    root = (profile.parent / config.get("root", ".")).resolve()
    if environment is None:
        environment = {}
    if not isinstance(environment, dict) or set(environment) - {"env", "safe_directories"}:
        raise ValueError("invalid environment configuration")
    store = Cache(Path(cache) / "profile-nodes") if cache_enabled else None
    done, executed, keys = {}, [], {}
    trees, tree_digests = config.get("source_trees", {}), {}
    pins = PinChecks()

    def visit(name):
        if name in done:
            return
        node = nodes[name]
        dependencies = [item["node"] for item in node["inputs"] if "node" in item]
        for dep in dependencies:
            visit(dep)
        inputs, node_cacheable = [], True
        for index, item in enumerate(node["inputs"]):
            if "tree" in item:
                base, path, tree = tree_input(root, trees, item)
                if "pin" not in tree:
                    pins.legacy()
                if item["tree"] not in tree_digests:
                    if not base.is_dir():
                        raise ValueError(f"source tree is not a directory: {base}")
                    actual_tree = input_digest(base)
                    if "sha256" in tree and actual_tree != tree["sha256"]:
                        raise ValueError(f"source tree mismatch: {item['tree']}")
                    tree_digests[item["tree"]] = actual_tree
                actual = (tree_digests[item["tree"]] if path == base
                          else input_digest(path))
                inputs.append({"path": str(path), "sha256": actual, "kind": "source",
                               "tree": item["tree"], "relative": item.get("path", ".")})
                if input_records is not None:
                    input_records.append({"name": f"{name}-{index}", "sha256": actual})
            elif "path" in item:
                path = (root / item["path"]).resolve()
                if "pin" in item:
                    actual, cacheable = pins.check(item, path, root)
                    node_cacheable &= cacheable
                else:
                    pins.legacy()
                    actual = (external_file_digest(path) if external_input(item)
                              else input_digest(path))
                    if "sha256" in item and actual != item["sha256"]:
                        raise ValueError(f"input mismatch for {name}: {item['path']}")
                inputs.append({"path": str(path), "sha256": actual,
                               **({"kind": item["kind"]} if "kind" in item else {}),
                               **({"pin": item["pin"]} if "pin" in item else {})})
                if input_records is not None:
                    input_records.append({"name": f"{name}-{index}", "sha256": actual})
            else:
                inputs.append({"node": item["node"], "key": keys[item["node"]],
                               "outputs": [digest(p) for p in done[item["node"]]],
                               **({"kind": item["kind"]} if "kind" in item else {})})
        cwd = (root / node.get("cwd", ".")).resolve()
        out = Path(tempfile.mkdtemp(prefix=name + "-", dir=work))
        tree_roots = {item["tree"]: str((root / trees[item["tree"]]["path"]).resolve())
                      for item in node["inputs"] if "tree" in item}
        env, git_config = node_environment(work, root, name,
                                           inputs + [{"path": path} for path in tree_roots.values()],
                                           out, environment)
        env.update({"BK_SOURCE_TREE_" + name.upper().replace("-", "_"): path
                    for name, path in tree_roots.items()})
        key_env, key_git_config = (logical_environment(env, git_config, work, out, environment)
                                   if node.get("relocatable") else (env, git_config))
        program = node["command"][0]
        search_path = os.pathsep.join(
            item if os.path.isabs(item) else str(cwd / item)
            for item in env["PATH"].split(os.pathsep))
        executable = (str(cwd / program) if os.path.dirname(program)
                      else shutil.which(program, path=search_path))
        if executable is None or not Path(executable).is_file():
            raise ValueError(f"tool not found for {name}: {program}")
        executable = str(Path(executable).resolve())
        keyed_inputs = [item for item in inputs if item.get("pin") != "tree"]
        declaration = {"node": name, "command": node["command"], "cwd": str(cwd),
                       "outputs": node["outputs"], "inputs": keyed_inputs,
                       "toolchain": {"executable": executable, "sha256": digest(executable),
                                     "identifier": config.get("toolchain")},
                       "parameters": config.get("parameters", {}),
                       "environment": key_env, "git_config": key_git_config}
        incremental = node.get("incremental_tree")
        if incremental:
            declaration["incremental_tree"] = incremental
            family = dict(declaration)
            family["inputs"] = [
                {**item, "sha256": "{incremental-tree}"}
                if item.get("tree") == incremental and item.get("relative") == "."
                else item for item in keyed_inputs
            ]
            env["BK_INCREMENTAL_SOURCE"] = str((root / trees[incremental]["path"]).resolve())
            env["BK_INCREMENTAL_DIGEST"] = tree_digests[incremental]
            if cache_enabled and node_cacheable:
                env["BK_INCREMENTAL_WORKSPACE"] = str(
                    Path(cache).resolve() / "incremental" / name / key(family))
        action = key(declaration)
        outputs = [out / value[6:] for value in node["outputs"]]
        if store is None or not node_cacheable or not store.get_files(action, outputs):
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
                subprocess.run(command, cwd=cwd, env=env, check=True, capture_output=True)
            except subprocess.CalledProcessError as exc:
                error = exc.stderr.decode(errors="replace").strip()
                raise RuntimeError(f"node {name} failed (exit {exc.returncode}); "
                                   f"outputs retained at {out}: {error}") from exc
            for output in outputs:
                if not output.is_file():
                    raise ValueError(f"missing output for {name}: {output}")
            if store is not None and node_cacheable:
                store.put_files(action, outputs)
            executed.append(name)
        keys[name], done[name] = action, outputs

    visit(to)
    return done, executed, keys
