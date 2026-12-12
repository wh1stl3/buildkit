import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from .checks import CheckFailure, TOOL, check_profile_inputs, metadata, run
from .delivery import publish
from .nodes import NODES, load_profile
from .pipeline import build


def main(argv=None):
    parser = argparse.ArgumentParser(prog="bk")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("name", choices=("inputs", "delivery", "reuse", "cache"))
    check.add_argument("--cache", choices=("empty",))
    check.add_argument("--deny-history", action="store_true")
    check.add_argument("--fixture", choices=("two-rounds", "two-boards-one-pin"))
    check.add_argument("--cases")
    check.add_argument("--profile", type=Path)
    command = sub.add_parser("build")
    command.add_argument("--profile", required=True, type=Path)
    command.add_argument("--to")
    command.add_argument("--cache", choices=("on", "off"), default="on")
    command.add_argument("--json", action="store_true")
    command.add_argument("--environment", type=Path)
    command.add_argument("--work-root", type=Path)
    command.add_argument("--cache-root", type=Path)
    command.add_argument("--why-rebuild", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "build":
        try:
            profile = args.profile.resolve()
            profile_path, config = load_profile(profile)
            out = Path.cwd() / "out"
            if "nodes" in config:
                nodes = config["nodes"]
                target = args.to or next(reversed(nodes))
                work_root = (args.work_root or Path.cwd() / ".bk-work").resolve()
                work_root.mkdir(parents=True, exist_ok=True)
                cache_root = (args.cache_root or Path.cwd() / ".bk-cache").resolve()
                tmp = tempfile.mkdtemp(prefix="build-", dir=work_root)
                environment = (json.loads(args.environment.read_text(encoding="utf-8"))
                               if args.environment else None)
                inputs = []
                outputs, executed, _ = build(
                    profile, TOOL, Path(tmp), cache_root,
                    to=target, cache_enabled=args.cache == "on", input_records=inputs,
                    environment=environment, explain=args.why_rebuild)
                partial = target != next(reversed(nodes))
                files = {f"{name}-{index}": path for name, paths in outputs.items()
                         for index, path in enumerate(paths)}
                info = {"source_pin": str(profile_path), "patches": [],
                        "toolchain": {"identifier": config.get("toolchain", "host")},
                        "inputs": inputs, "partial": partial}
                publish(out, files, info)
            else:
                if args.environment or args.work_root or args.cache_root:
                    raise ValueError("environment, work-root, and cache-root require a node profile")
                target = args.to or NODES[-1].name
                if target not in [node.name for node in NODES]:
                    parser.error("unknown node: " + target)
                with tempfile.TemporaryDirectory(prefix="bk-build-") as tmp:
                    outputs, executed, _ = build(
                        profile, TOOL, Path(tmp), Path.cwd() / ".bk-cache",
                        to=target, cache_enabled=args.cache == "on")
                    partial = target != NODES[-1].name
                    publish(out, outputs, {**metadata(profile_path.parent, outputs),
                                           "partial": partial})
            result = {"executed": executed,
                      "reused": [name for name in outputs if name not in executed],
                      "manifest": str(out / "current" / "manifest.json"),
                      "partial": partial}
        except (OSError, RuntimeError, ValueError, KeyError, TypeError,
                subprocess.CalledProcessError) as exc:
            print(f"FAIL build: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result))
        else:
            for name, value in result.items():
                print(f"{name}={value if name == 'manifest' else json.dumps(value)}")
        return 0
    expected = {
        "inputs": ((args.cache == "empty" or args.profile is not None)
                   and args.fixture is None and args.cases is None),
        "delivery": (args.fixture == "two-rounds" and args.cache is None
                     and not args.deny_history and args.cases is None
                     and args.profile is None),
        "reuse": (args.fixture == "two-boards-one-pin" and args.cache is None
                   and not args.deny_history and args.cases is None
                   and args.profile is None),
        "cache": (args.cases == "warm-hit,leaf-change,corrupt-hit,clear-rebuild"
                   and args.cache is None and not args.deny_history
                   and args.fixture is None and args.profile is None),
    }
    if not expected[args.name]:
        parser.error("invalid options for check " + args.name)
    try:
        if args.profile is not None:
            check_profile_inputs(args.profile, args.deny_history)
        else:
            run(args.name, deny_history=args.deny_history)
    except (CheckFailure, OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        print(f"FAIL {args.name}: {exc}", file=sys.stderr)
        return 1
    print(f"PASS {args.name}")
    return 0
