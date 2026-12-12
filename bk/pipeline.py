from contextlib import contextmanager
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

from .cache import Cache
from .key import TreeDigestCache, digest, encode, input_digest, key
from .nodes import NODES, external_file_digest, external_input, load_profile, tree_input


def node_environment(work, options):
    base = work.parent / ".bk-env"
    env = {
        "HOME": str(base / "home"),
        "TMPDIR": str(base / "tmp"),
        "PATH": os.defpath if os.name == "nt" else "/usr/local/bin:/usr/bin:/bin",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": "0",
        "LC_ALL": "C",
        "PYTHONHASHSEED": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": "*",
    }
    values = options.get("env", {})
    if not isinstance(values, dict):
        raise ValueError("environment env must be an object")
    for variable, value in values.items():
        if (not isinstance(variable, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", variable)
                or variable.startswith(("BK_INCREMENTAL_", "BK_SOURCE_TREE_",
                                        "BK_OBJECT_CACHE_", "CCACHE_"))
                or variable == "BK_EXPECTED_OUTPUTS"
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
    return env


def logical_environment(env, work, out, options):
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

    return {name: normalize(value) for name, value in env.items()}


def build(profile, tool, work, cache, to=None, cache_enabled=True, input_records=None,
          environment=None, explain=False):
    profile, tool, work = Path(profile), Path(tool), Path(work)
    profile_path, config = load_profile(profile)
    if "nodes" in config:
        return build_nodes(profile_path, config, work, cache, to, cache_enabled,
                           input_records, environment, explain=explain)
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


def explain_miss(previous, current):
    reasons = []
    for field in ("command", "cwd", "outputs", "toolchain", "parameters",
                  "environment", "expected_outputs", "incremental_tree",
                  "object_cache"):
        old_val, new_val = previous.get(field), current.get(field)
        if old_val == new_val:
            continue
        if isinstance(old_val, dict) and isinstance(new_val, dict) and field in (
                "environment", "parameters", "expected_outputs"):
            keys = sorted(set(old_val) | set(new_val))
            changed = [k for k in keys if old_val.get(k) != new_val.get(k)]
            reasons.append(f"{field} changed: {', '.join(changed)}")
        else:
            reasons.append(f"{field} changed")

    def input_id(item):
        if "node" in item:
            return ("node", item["node"])
        if "tree" in item:
            return ("tree", item["tree"], item.get("relative", "."))
        return ("path", item["path"])

    def input_label(item):
        if "node" in item:
            return item["node"]
        if "tree" in item:
            rel = item.get("relative", ".")
            return item["tree"] if rel == "." else f"{item['tree']}:{rel}"
        return item["path"]

    prev_inputs = {input_id(item): item for item in previous.get("inputs", [])}
    curr_inputs = {input_id(item): item for item in current.get("inputs", [])}
    for key_id, item in curr_inputs.items():
        if key_id not in prev_inputs:
            reasons.append(f"input added: {input_label(item)}")
            continue
        old_item = prev_inputs[key_id]
        if "node" in item:
            if old_item.get("outputs") != item.get("outputs"):
                reasons.append(f"upstream output changed: {item['node']}")
            elif old_item.get("key") != item.get("key"):
                reasons.append(f"upstream key changed: {item['node']}")
        elif old_item.get("sha256") != item.get("sha256"):
            reasons.append(
                f"input changed: {input_label(item)} "
                f"({old_item['sha256'][:12]} -> {item['sha256'][:12]})")
        elif old_item != item:
            reasons.append(f"input metadata changed: {input_label(item)}")
    for key_id, item in prev_inputs.items():
        if key_id not in curr_inputs:
            reasons.append(f"input removed: {input_label(item)}")
    return reasons or ["cache entry missing or corrupt"]


@contextmanager
def node_output_dir(work, cache, name, deterministic):
    if not deterministic:
        yield Path(tempfile.mkdtemp(prefix=name + "-", dir=work)), False
        return
    object_work = Path(cache).resolve() / "object-work"
    object_work.mkdir(parents=True, exist_ok=True)
    lock_file = (object_work / f"{name}.lock").open("a+", encoding="utf-8")
    locked = False
    try:
        if fcntl is not None:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError:
                locked = False
        else:
            locked = True
        if not locked:
            yield Path(tempfile.mkdtemp(prefix=name + "-", dir=work)), False
            return
        out = object_work / name
        out.mkdir(parents=True, exist_ok=True)
        yield out, True
    finally:
        if locked and fcntl is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()


def build_nodes(profile, config, work, cache, to, cache_enabled, input_records=None,
                environment=None, explain=False):
    nodes = config["nodes"]
    to = to or next(reversed(nodes))
    if to not in nodes:
        raise ValueError(f"unknown node: {to}")
    work = work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    root = (profile.parent / config.get("root", ".")).resolve()
    if environment is None:
        environment = {}
    if not isinstance(environment, dict) or set(environment) - {"env"}:
        raise ValueError("invalid environment configuration")
    store = Cache(Path(cache) / "profile-nodes") if cache_enabled else None
    done, executed, keys = {}, [], {}
    trees, tree_digests = config.get("source_trees", {}), {}
    tree_cache = TreeDigestCache(Path(cache) / "tree-digests") if cache_enabled else None

    def hash_path(path):
        if tree_cache is not None and path.is_dir():
            return tree_cache.digest(path)
        return input_digest(path)

    def visit(name):
        if name in done:
            return
        node = nodes[name]
        dependencies = [item["node"] for item in node["inputs"] if "node" in item]
        for dep in dependencies:
            visit(dep)
        inputs = []
        for index, item in enumerate(node["inputs"]):
            if "tree" in item:
                base, path, tree = tree_input(root, trees, item)
                if item["tree"] not in tree_digests:
                    if not base.is_dir():
                        raise ValueError(f"source tree is not a directory: {base}")
                    actual_tree = hash_path(base)
                    if "sha256" in tree and actual_tree != tree["sha256"]:
                        raise ValueError(f"source tree mismatch: {item['tree']}")
                    tree_digests[item["tree"]] = actual_tree
                actual = (tree_digests[item["tree"]] if path == base
                          else hash_path(path))
                inputs.append({"path": str(path), "sha256": actual, "kind": "source",
                               "tree": item["tree"], "relative": item.get("path", ".")})
                if input_records is not None:
                    input_records.append({"name": f"{name}-{index}", "sha256": actual})
            elif "path" in item:
                path = (root / item["path"]).resolve()
                if external_input(item):
                    actual = external_file_digest(path)
                else:
                    if not path.exists():
                        raise ValueError(f"missing input for {name}: {item['path']}")
                    actual = hash_path(path)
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
        deterministic_out = bool(node.get("object_cache") and cache_enabled)
        with node_output_dir(work, cache, name, deterministic_out) as (out, locked):
            tree_roots = {item["tree"]: str((root / trees[item["tree"]]["path"]).resolve())
                          for item in node["inputs"] if "tree" in item}
            env = node_environment(work, environment)
            env.update({"BK_SOURCE_TREE_" + name.upper().replace("-", "_"): path
                        for name, path in tree_roots.items()})
            key_env = (logical_environment(env, work, out, environment)
                       if node.get("relocatable") else env)
            program = node["command"][0]
            search_path = os.pathsep.join(
                item if os.path.isabs(item) else str(cwd / item)
                for item in env["PATH"].split(os.pathsep))
            executable = (str(cwd / program) if os.path.dirname(program)
                          else shutil.which(program, path=search_path))
            if executable is None or not Path(executable).is_file():
                raise ValueError(f"tool not found for {name}: {program}")
            executable = str(Path(executable).resolve())
            declaration = {"node": name, "command": node["command"], "cwd": str(cwd),
                           "outputs": node["outputs"], "inputs": inputs,
                           "toolchain": {"executable": executable, "sha256": digest(executable),
                                         "identifier": config.get("toolchain")},
                           "parameters": config.get("parameters", {}),
                           "environment": key_env}
            expected_outputs = node.get("expected_outputs")
            if expected_outputs is not None:
                declaration["expected_outputs"] = expected_outputs
                env["BK_EXPECTED_OUTPUTS"] = encode(expected_outputs).decode("utf-8")
            if node.get("object_cache"):
                declaration["object_cache"] = True
                if cache_enabled:
                    resolved_cache = Path(cache).resolve()
                    object_cache_dir = resolved_cache / "object-cache"
                    object_cache_dir.mkdir(parents=True, exist_ok=True)
                    env["CCACHE_DIR"] = str(object_cache_dir)
                    env["CCACHE_BASEDIR"] = str(resolved_cache)
                    env["CCACHE_NOHASHDIR"] = "1"
                    env["CCACHE_COMPILERCHECK"] = "content"
                    env["CCACHE_SLOPPINESS"] = "locale,time_macros"
                    ccache = shutil.which("ccache", path=search_path) or shutil.which("ccache")
                    if ccache:
                        ccache_path = str(Path(ccache).resolve())
                        env["BK_OBJECT_CACHE_WRAPPER"] = ccache_path
                        if os.name == "posix":
                            shim_dir = work / ".bk-ccache" / name
                            shim_dir.mkdir(parents=True, exist_ok=True)
                            for compiler in ("cc", "c++", "clang", "clang++", "gcc", "g++"):
                                shim = shim_dir / compiler
                                if not shim.exists():
                                    shim.symlink_to(ccache_path)
                            env["PATH"] = f"{shim_dir}{os.pathsep}{env['PATH']}"
            incremental = node.get("incremental_tree")
            if incremental:
                declaration["incremental_tree"] = incremental
                family = dict(declaration)
                family["inputs"] = [
                    {**item, "sha256": "{incremental-tree}"}
                    if item.get("tree") == incremental and item.get("relative") == "."
                    else item for item in inputs
                ]
                env["BK_INCREMENTAL_SOURCE"] = str((root / trees[incremental]["path"]).resolve())
                env["BK_INCREMENTAL_DIGEST"] = tree_digests[incremental]
                if cache_enabled:
                    if node.get("object_cache"):
                        env["BK_INCREMENTAL_WORKSPACE"] = str(
                            Path(cache).resolve() / "incremental" / name
                            if locked else out / "incremental")
                    else:
                        env["BK_INCREMENTAL_WORKSPACE"] = str(
                            Path(cache).resolve() / "incremental" / name / key(family))
            action = key(declaration)
            outputs = [out / value[6:] for value in node["outputs"]]
            snapshot_dir = Path(cache) / "last-declaration"
            snapshot_path = snapshot_dir / f"{name}.json"
            if store is None or not store.get_files(action, outputs):
                if deterministic_out and out.exists():
                    for child in out.iterdir():
                        if child.is_dir() and not child.is_symlink():
                            shutil.rmtree(child)
                        else:
                            child.unlink()
                if explain:
                    if store is None:
                        reasons = ["cache disabled"]
                    else:
                        try:
                            previous = json.loads(snapshot_path.read_text(encoding="utf-8"))
                            reasons = explain_miss(previous, declaration)
                        except (OSError, ValueError, TypeError):
                            reasons = ["cold cache (no previous build)"]
                    print(f"rebuild {name}: {'; '.join(reasons)}", file=sys.stderr)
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
                if expected_outputs:
                    by_template = dict(zip(node["outputs"], outputs))
                    for template, expected_sha in expected_outputs.items():
                        actual_sha = digest(by_template[template])
                        if actual_sha != expected_sha:
                            raise RuntimeError(
                                f"node {name} output mismatch for {template}: "
                                f"expected {expected_sha}, got {actual_sha}; "
                                f"outputs retained at {out}")
                if store is not None:
                    store.put_files(action, outputs)
                    snapshot_dir.mkdir(parents=True, exist_ok=True)
                    with tempfile.NamedTemporaryFile(dir=snapshot_dir, delete=False) as stream:
                        stream.write(encode(declaration))
                        temporary = stream.name
                    os.replace(temporary, snapshot_path)
                executed.append(name)
            keys[name], done[name] = action, outputs

    visit(to)
    return done, executed, keys
