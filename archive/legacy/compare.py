import argparse
import hashlib
import json
import sys
from pathlib import Path

from .manifest import read_manifest, relative_path, validate_manifest


def compare_manifests(a, b, allow=()):
    validate_manifest(a)
    validate_manifest(b)
    differences = []
    for field in ("target", "inputs", "toolchain", "macros", "patches", "outputs", "nondeterministic"):
        if a[field] != b[field]:
            differences.append({"field": field, "classification": "unexplained"})
    verdict = "different" if differences else "identical"
    return verdict, {"schema_version": 1, "comparison": "manifest",
                     "differences": differences, "unexplained_ranges": [],
                     "verdict": verdict, "allow": list(allow)}


def _verify_files(path, manifest):
    for item in manifest["outputs"]:
        file = path.parent / relative_path(item["path"])
        digest = hashlib.sha256()
        with open(file, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if file.stat().st_size != item["bytes"] or digest.hexdigest() != item["sha256"]:
            raise ValueError(f"output does not match manifest: {item['path']}")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--json", required=True)
    parser.add_argument("--allow", action="append", default=[])
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 5
    report = {"schema_version": 1, "baseline": args.baseline, "candidate": args.candidate,
              "comparison": "manifest", "differences": [], "unexplained_ranges": [], "verdict": "error"}
    status = 5
    try:
        left_path, right_path = Path(args.baseline), Path(args.candidate)
        left, right = read_manifest(left_path), read_manifest(right_path)
        _verify_files(left_path, left)
        _verify_files(right_path, right)
        verdict, result = compare_manifests(left, right, args.allow)
        report.update(result)
        status = 0 if verdict in ("identical", "equivalent") else 2
    except FileNotFoundError as exc:
        report["differences"].append({"error": str(exc)})
        status = 3
    except (OSError, ValueError, TypeError, KeyError) as exc:
        report["differences"].append({"error": str(exc)})
    try:
        with open(args.json, "x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as exc:
        print(f"ERROR report {exc}", file=sys.stderr)
        return 5
    for difference in report["differences"]:
        print(f"{'ERROR' if status in (3, 5) else 'DIFF'} {difference}")
    print("RESULT " + {"identical": "byte_identical", "equivalent": "semantic_equal",
                       "different": "different", "error": "error"}[report["verdict"]])
    return status


if __name__ == "__main__":
    sys.exit(main())
