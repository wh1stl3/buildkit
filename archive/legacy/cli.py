import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

from .cache import Cache, CacheError
from .compare import compare_manifests
from .manifest import MANIFEST_VERSION, read_manifest, relative_path, write_manifest
from .node import NodeResult


class InputError(Exception):
    pass


def main(argv=None, targets=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--out")
    parser.add_argument("--reproduce")
    parser.add_argument("--cache", choices=("off", "shadow", "on"), default="off")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--log")
    started = False
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 3
    try:
        targets = targets or {}
        if args.target not in targets or args.jobs < 1:
            raise InputError("unknown target or invalid jobs")
        target = targets[args.target]
        inputs = target.validate(args)
        reference = read_manifest(args.reproduce) if args.reproduce else None
        root = Path("out").resolve()
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = Path(args.out or root / f"{args.target}-{timestamp}").resolve()
        if output == root or not output.is_relative_to(root):
            raise InputError("output must be inside out/")
        output.mkdir(parents=True, exist_ok=False)
        log_path = Path(args.log) if args.log else output / "build.log"
        with open(log_path, "x", encoding="utf-8") as log:
            started = True
            cache = Cache(root / "build-cache")
            key = target.key(inputs, args)
            cached = cache.lookup(key) if args.cache in ("shadow", "on") and key else None
            if args.cache == "shadow":
                event = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         "node": args.target, "key": key, "hit": cached is not None,
                         "reason": "hit" if cached else ("miss" if key else "ineligible")}
                log.write(json.dumps(event, ensure_ascii=False) + "\n")
                log.flush()
            if args.cache == "on" and cached is not None:
                cache.materialize(cached, output)
                manifest = cached
            else:
                result = target.node(inputs, args, output)
                if not isinstance(result, NodeResult):
                    raise ValueError("node must return NodeResult")
                outputs = []
                for name in result.outputs:
                    path = relative_path(str(name))
                    file = output / path
                    digest = hashlib.sha256()
                    with open(file, "rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    outputs.append({"path": path, "sha256": digest.hexdigest(), "bytes": file.stat().st_size})
                manifest = {"manifest_version": MANIFEST_VERSION, "target": args.target,
                            "inputs": result.manifest_inputs, "toolchain": target.toolchain,
                            "macros": target.macros, "patches": target.patches,
                            "outputs": outputs, "nondeterministic": result.nondeterministic}
                if args.cache == "on" and key and not result.nondeterministic:
                    cache.publish(key, manifest, output)
            if reference and compare_manifests(reference, manifest)[0] != "identical":
                return 2
            write_manifest(output / "manifest.json", manifest)
        return 0
    except InputError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3
    except (FileNotFoundError, FileExistsError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 5 if started else 3
    except CacheError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 4
    except Exception as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 5


if __name__ == "__main__":
    sys.exit(main())
