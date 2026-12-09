import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .cache import CacheCorrupt
from .delivery import publish, verify
from .key import digest, input_digest, key
from .nodes import (NODES, PinChecks, external_file_digest, external_input,
                    load_profile, pin_fields, tree_input)
from .pipeline import build

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
TOOL = FIXTURES / "fake_tool.py"
PROFILES = FIXTURES / "profiles"


class CheckFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def metadata(profile, nodes=None):
    config = json.loads((profile / "profile.json").read_text(encoding="utf-8"))
    names = (config["inputs"].values() if nodes is None
             else (config["inputs"][name] for name in nodes))
    return {
        "source_pin": config["source_pin"], "patches": [],
        "toolchain": {"name": "fixture", "sha256": digest(TOOL)},
        "inputs": [{"name": name, "sha256": digest(profile / name)}
                   for name in sorted(set(names))],
    }


def clone(root, name="boardA"):
    target = root / "profile"
    shutil.copytree(PROFILES / name, target)
    return target


def tree_digest(root):
    entries = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if "__pycache__" in relative.parts or path.suffix in (".pyc", ".pyo"):
            continue
        if path.is_symlink():
            entries.append((relative.as_posix(), "symlink", os.readlink(path)))
        elif path.is_file():
            entries.append((relative.as_posix(), "file", digest(path)))
    return entries


def check_no_mechanism_copy(profile, mechanism):
    shared = {digest(path) for path in mechanism.rglob("*.py")
              if path.is_file() and path.name not in ("__init__.py", "__main__.py")}
    for path in profile.rglob("*"):
        if path.is_symlink():
            continue
        if path.is_dir() and all((path / name).is_file() for name in
                                 ("__init__.py", "pipeline.py", "nodes.py", "cache.py")):
            raise CheckFailure(f"{profile.name} copies mechanism directory: {path}")
        if path.is_file() and path.suffix == ".py" and digest(path) in shared:
            raise CheckFailure(f"{profile.name} copies mechanism code: {path}")


def historical_path(*paths):
    for path in paths:
        parts = tuple(os.path.normcase(part) for part in path.parts)
        if any(part == "out" and i + 1 < len(parts) and parts[i + 1] != "current"
               for i, part in enumerate(parts)):
            return True
    return False


def check_profile_inputs(profile, deny_history=False):
    profile, config = load_profile(profile)
    pins = PinChecks()
    if "nodes" in config:
        root = (profile.parent / config.get("root", ".")).resolve()
        seen, histories = {}, set()
        trees, checked_trees = config.get("source_trees", {}), {}
        for node in config["nodes"].values():
            for item in node["inputs"]:
                if "tree" in item:
                    base, path, tree = tree_input(root, trees, item)
                    if "pin" not in tree:
                        pins.legacy()
                    declared = root / tree["path"] / item.get("path", ".")
                    if item["tree"] not in checked_trees:
                        if not base.is_dir():
                            raise CheckFailure(f"missing source tree: {item['tree']}")
                        actual = input_digest(base)
                        if "sha256" in tree and actual != tree["sha256"]:
                            raise CheckFailure(f"source tree mismatch: {item['tree']}")
                        checked_trees[item["tree"]] = actual
                    item = {"path": str(path), "kind": "source"}
                elif "path" not in item:
                    continue
                else:
                    declared = root / item["path"]
                    path = declared.resolve()
                    if "pin" not in item:
                        pins.legacy()
                expected = None if item.get("pin") == "tree" else item.get("sha256")
                if (path in seen and seen[path] is not None and expected is not None
                        and seen[path] != expected):
                    raise CheckFailure(f"conflicting declarations: {item['path']}")
                if path not in seen or seen[path] is None:
                    seen[path] = expected
                external = external_input(item)
                present = path.exists()
                invalid_external = False
                if external:
                    try:
                        actual = external_file_digest(path)
                    except ValueError:
                        actual, invalid_external = None, True
                elif "pin" in item:
                    actual = None
                else:
                    actual = input_digest(path) if present else None
                approved = external and not invalid_external and actual == expected
                if (item.get("kind") == "legacy"
                        or historical_path(declared, path) and not approved):
                    if path not in histories:
                        print(f"HISTORY {item['path']}")
                    histories.add(path)
                if invalid_external:
                    raise CheckFailure(f"external input is not a file: {item['path']}")
                if "pin" in item:
                    pins.check(item, path, root)
                elif not present or (expected is not None and actual != expected):
                    raise CheckFailure(f"missing or mismatched input: {item['path']}")
                if external:
                    print(f"EXTERNAL {item['path']}")
                print(f"OK {item['path']}")
        print(f"inputs: {len(seen)} unique files, 0 failures, "
              f"{len(histories)} historical dependencies")
        if deny_history and histories:
            raise CheckFailure("profile inputs incomplete or history denied")
        return
    root = (profile.parent / config["root"]).resolve()
    entries = config["inputs"]
    require(isinstance(entries, list) and entries, "profile inputs must be a nonempty list")
    seen, valid_paths, failures, histories = {}, set(), [], set()

    def check(entry, field):
        pin_fields(entry)
        if "pin" not in entry:
            pins.legacy()
        if entry.get("pin") in ("version", "tree"):
            if field != "path":
                raise CheckFailure("inventory must be content pinned")
            name = entry[field]
            if not isinstance(name, str) or not name:
                raise CheckFailure(f"invalid input declaration: {entry!r}")
            declared = root / name
            path = declared.resolve()
            seen.setdefault(path, None)
            if (entry.get("kind") == "legacy" or historical_path(declared, path)) and path not in histories:
                histories.add(path)
                print(f"HISTORY {name}")
            try:
                pins.check(entry, path, root)
            except (OSError, ValueError) as exc:
                failures.append(str(exc))
                return path, False
            print(f"OK {name}")
            return path, True
        name, sha, size = entry[field], entry["sha256"], entry["bytes"]
        if (not isinstance(name, str) or not name or not isinstance(sha, str)
                or not re.fullmatch(r"[0-9a-f]{64}", sha)
                or type(size) is not int or size < 0):
            raise CheckFailure(f"invalid input declaration: {entry!r}")
        external = external_input(entry)
        declared = root / name
        path = declared.resolve()
        if entry.get("pin") == "content" and path.is_dir():
            raise CheckFailure(f"content pin is not supported for directories: {name}")
        previous = seen.get(path)
        actual_sha, actual_size = None, None
        if external:
            try:
                actual_sha = external_file_digest(path)
                actual_size = path.stat().st_size
            except ValueError:
                pass
        approved = external and actual_size == size and actual_sha == sha
        historical = historical_path(declared, path)
        if (entry.get("kind") == "legacy" or historical and not approved) and path not in histories:
            histories.add(path)
            print(f"HISTORY {name}")
        if previous is not None:
            if previous != (sha, size):
                failures.append(f"conflicting declarations: {name}")
            return path, previous == (sha, size) and path in valid_paths
        seen[path] = (sha, size)
        if external and actual_sha is None:
            failures.append(f"external input is not a file: {name}")
        elif not external and not path.is_file():
            failures.append(f"missing file: {name}")
        else:
            if not external:
                actual_size = path.stat().st_size
                actual_sha = digest(path)
            if actual_size != size or actual_sha != sha:
                failures.append(f"mismatch: {name} (bytes {actual_size}/{size}, "
                                f"sha256 {actual_sha}/{sha})")
            else:
                if external:
                    print(f"EXTERNAL {name}")
                print(f"OK {name}")
                valid_paths.add(path)
                return path, True
        return path, False

    for entry in entries:
        if ("path" in entry) == ("inventory" in entry):
            raise CheckFailure(f"input must have exactly one path or inventory: {entry!r}")
        field = "inventory" if "inventory" in entry else "path"
        path, valid = check(entry, field)
        if field == "inventory" and valid:
            inventory = json.loads(path.read_text(encoding="utf-8"))
            require(isinstance(inventory["inputs"], list), "inventory inputs must be a list")
            for item in inventory["inputs"]:
                check(item, "path")
    for failure in failures:
        print(f"FAIL {failure}")
    print(f"inputs: {len(seen)} unique files, {len(failures)} failures, "
          f"{len(histories)} historical dependencies")
    if failures or (deny_history and histories):
        raise CheckFailure("profile inputs incomplete or history denied")


def inputs(deny_history=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        profile = clone(root)
        results = []
        old_content = b'{"format":"fixture-kernel-v1","payload":"old"}'
        old_digest = hashlib.sha256(old_content).hexdigest()
        require(old_digest != digest(profile / "definition.txt"),
                "poisoned kernel is not distinct")
        for label in (("clean", "poisoned") if deny_history else ("clean",)):
            area = root / label
            area.mkdir()
            if label == "poisoned":
                for history in (area / "out" / "previous",
                                area / "work" / "out" / "previous"):
                    history.mkdir(parents=True)
                    old = history / "kernel.macho"
                    old.write_bytes(old_content)
            outputs, executed, _ = build(profile, TOOL, area / "work", area / "cache")
            require(len(executed) == len(NODES), label + " did not execute all nodes")
            definition = json.loads(outputs["definition"].read_text(encoding="utf-8"))
            require(definition["inputs"][0] == digest(profile / "definition.txt"),
                    label + " did not use declared kernel")
            require(old_digest not in definition["inputs"], label + " used historical kernel")
            results.append({name: digest(path) for name, path in outputs.items()})
        print("inputs: clean build completed; historical kernel absent")
        if deny_history:
            require(results[0] == results[1], "history changed outputs")
            print("inputs: poisoned build identical; historical kernel absent")


def delivery():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        profile = clone(root)
        out = root / "out"
        for label in ("A", "B"):
            (profile / "definition.txt").write_text(
                json.dumps({"format": "fixture-kernel-v1", "payload": label}),
                encoding="utf-8")
            outputs, _, _ = build(profile, TOOL, root / ("work" + label), root / "cache")
            publish(out, outputs, metadata(profile))
        before = verify(out / "current")
        target = (out / "current").readlink()
        (profile / "definition.txt").write_text("FAIL\n", encoding="utf-8")
        try:
            build(profile, TOOL, root / "workC", root / "cache")
        except subprocess.CalledProcessError:
            pass
        else:
            raise CheckFailure("C unexpectedly succeeded")
        try:
            publish(out, {"first": outputs["prepare"], "second": root / "missing"},
                    metadata(profile))
        except FileNotFoundError:
            pass
        else:
            raise CheckFailure("C delivery unexpectedly succeeded")
        require((out / "current").readlink() == target, "C changed current")
        require(verify(out / "current") == before, "B changed after C")
        require({p.name for p in out.iterdir()} == {"current", target.name},
                "unregistered historical delivery")
        print("delivery: A and B published; failed C preserved verified B")


def reuse():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        mechanism = ROOT / "bk"
        baseline = tree_digest(mechanism)
        mechanism_pin = key(baseline)
        pins = []
        for board in ("boardA", "boardB"):
            profile = PROFILES / board
            check_no_mechanism_copy(profile, mechanism)
            profile_file = profile / "reuse.json"
            config = json.loads(profile_file.read_text(encoding="utf-8"))
            pins.append(config["mechanism_pin"])
            require(config["mechanism_pin"] == mechanism_pin, board + " pin mismatch")
            for name in (*config["inputs"].values(), config["glue"]):
                resolved = (profile / name).resolve()
                require(resolved.is_relative_to(profile.resolve()), board + " borrows assets")
            _, executed, _ = build(profile_file, profile / config["glue"],
                                   root / board, root / "cache")
            require(len(executed) == len(NODES), board + " did not execute all nodes")
            require(tree_digest(mechanism) == baseline, "shared code changed")
            check_no_mechanism_copy(profile, mechanism)
        require(pins[0] == pins[1], "mechanism pins differ")
        print("reuse: both profiles used unchanged shared mechanism and own assets")


def cache():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        profile = clone(root)
        store, out = root / "cache", root / "out"
        outputs, executed, keys = build(profile, TOOL, root / "first", store)
        require(len(executed) == len(NODES), "initial build incomplete")
        publish(out, outputs, metadata(profile))
        _, executed, _ = build(profile, TOOL, root / "warm", store)
        require(not executed, "warm build executed nodes")
        print("cache warm-hit: zero executions")
        (profile / "definition.txt").write_text(
            '{"format":"fixture-kernel-v1","payload":"changed"}', encoding="utf-8")
        outputs, executed, keys = build(profile, TOOL, root / "leaf", store)
        require(set(executed) == {"definition", "payload", "bootimg"},
                "incorrect leaf-change execution set")
        publish(out, outputs, metadata(profile))
        print("cache leaf-change: definition, payload, bootimg only")
        previous = verify(out / "current")
        record = store / keys["bootimg"] / "record.json"
        data = json.loads(record.read_text(encoding="utf-8"))
        data["sha256"] = "0" * 64
        record.write_text(json.dumps(data), encoding="utf-8")
        try:
            outputs, _, _ = build(profile, TOOL, root / "corrupt", store)
            publish(out, outputs, metadata(profile))
        except CacheCorrupt:
            pass
        else:
            raise CheckFailure("corrupt entry was accepted")
        require(verify(out / "current") == previous, "corrupt hit changed delivery")
        print("cache corrupt-hit: rejected; delivery unchanged")
        shutil.rmtree(store)
        outputs, executed, _ = build(profile, TOOL, root / "clear", store)
        require(len(executed) == len(NODES), "clear did not rebuild all nodes")
        publish(out, outputs, metadata(profile))
        require(verify(out / "current") == previous, "rebuild differs")
        print("cache clear-rebuild: all nodes rebuilt; delivery matches")
        node_profile = root / "node-profile.json"
        node_profile.write_text(json.dumps({"nodes": {"environment": {
            "command": [os.sys.executable, "-c",
                        "import os,pathlib,sys;pathlib.Path(sys.argv[1]).write_text(os.environ['TZ'])",
                        "{out}/result"],
            "inputs": [], "outputs": ["{out}/result"]}}}), encoding="utf-8")
        first, executed, initial = build(node_profile, TOOL, root / "env-first", store,
                                         environment={"env": {"TZ": "UTC"}})
        require(executed == ["environment"], "environment build did not execute")
        warm, executed, same = build(node_profile, TOOL, root / "env-warm", store,
                                      environment={"env": {"TZ": "UTC"}})
        require(not executed and initial == same, "environment warm hit failed")
        changed, executed, different = build(node_profile, TOOL, root / "env-changed", store,
                                              environment={"env": {"TZ": "GMT"}})
        require(executed == ["environment"] and initial != different,
                "environment change did not invalidate cache")
        require(first["environment"][0].read_text() == "UTC"
                and warm["environment"][0].read_text() == "UTC"
                and changed["environment"][0].read_text() == "GMT",
                "node environment was not applied")
        print("cache environment-change: affected node rebuilt")


def run(name, deny_history=False):
    if name == "inputs":
        inputs(deny_history)
    else:
        {"delivery": delivery, "reuse": reuse, "cache": cache}[name]()
