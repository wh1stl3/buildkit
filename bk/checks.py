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
from .nodes import NODES, load_profile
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
    return [(p.relative_to(root).as_posix(), digest(p))
            for p in sorted(root.rglob("*.py")) if p.is_file()]


def check_profile_inputs(profile, deny_history=False):
    profile, config = load_profile(profile)
    if "nodes" in config:
        root = (profile.parent / config.get("root", ".")).resolve()
        seen, histories = {}, set()
        for node in config["nodes"].values():
            for item in node["inputs"]:
                if "path" not in item:
                    continue
                path = Path(os.path.abspath(root / item["path"]))
                if path in seen and seen[path] != item["sha256"]:
                    raise CheckFailure(f"conflicting declarations: {item['path']}")
                seen[path] = item["sha256"]
                parts = path.parts
                if item.get("kind") == "legacy" or any(
                        part == "out" and i + 1 < len(parts) and parts[i + 1] != "current"
                        for i, part in enumerate(parts)):
                    if path not in histories:
                        print(f"HISTORY {item['path']}")
                    histories.add(path)
                if not path.exists() or input_digest(path) != item["sha256"]:
                    raise CheckFailure(f"missing or mismatched input: {item['path']}")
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
        name, sha, size = entry[field], entry["sha256"], entry["bytes"]
        if (not isinstance(name, str) or not name or not isinstance(sha, str)
                or not re.fullmatch(r"[0-9a-f]{64}", sha)
                or type(size) is not int or size < 0):
            raise CheckFailure(f"invalid input declaration: {entry!r}")
        path = Path(os.path.abspath(root / name))
        previous = seen.get(path)
        if previous is not None:
            if previous != (sha, size):
                failures.append(f"conflicting declarations: {name}")
            return path, previous == (sha, size) and path in valid_paths
        seen[path] = (sha, size)
        parts = path.parts
        if any(part == "out" and i + 1 < len(parts) and parts[i + 1] != "current"
               for i, part in enumerate(parts)):
            histories.add(path)
            print(f"HISTORY {name}")
        if not path.is_file():
            failures.append(f"missing file: {name}")
        else:
            actual_size = path.stat().st_size
            actual_sha = digest(path)
            if actual_size != size or actual_sha != sha:
                failures.append(f"mismatch: {name} (bytes {actual_size}/{size}, "
                                f"sha256 {actual_sha}/{sha})")
            else:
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
        baseline = tree_digest(ROOT / "bk")
        outputs_by_board = []
        pins = []
        mechanism_pin = key(baseline)
        for board in ("boardA", "boardB"):
            profile = PROFILES / board
            require(not list(profile.rglob("*.py")), board + " copies mechanism code")
            config = json.loads((profile / "profile.json").read_text(encoding="utf-8"))
            pins.append(config["mechanism_pin"])
            require(config["mechanism_pin"] == mechanism_pin, board + " pin mismatch")
            for name in config["inputs"].values():
                resolved = (profile / name).resolve()
                require(resolved.is_relative_to(profile.resolve()), board + " borrows assets")
            outputs, executed, _ = build(profile, TOOL, root / board, root / "cache")
            require(len(executed) == len(NODES), board + " did not execute all nodes")
            require(tree_digest(ROOT / "bk") == baseline, "shared code changed")
            outputs_by_board.append({name: digest(path) for name, path in outputs.items()})
        require(pins[0] == pins[1], "mechanism pins differ")
        require(outputs_by_board[0] != outputs_by_board[1], "board outputs identical")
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


def run(name, deny_history=False):
    if name == "inputs":
        inputs(deny_history)
    else:
        {"delivery": delivery, "reuse": reuse, "cache": cache}[name]()
