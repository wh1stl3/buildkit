import argparse
import sys

from .actionkey import action_key, canonical_bytes
from .manifest import read_manifest, validate_manifest


def assert_key_parity(inputs_a, inputs_b):
    if canonical_bytes(inputs_a) != canonical_bytes(inputs_b):
        raise AssertionError("action key inputs differ")
    if action_key(**inputs_a) != action_key(**inputs_b):
        raise AssertionError("action keys differ")


def _same_shape(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same_shape(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return not left or not right or all(
            any(_same_shape(item, other) for other in right) for item in left
        ) and all(any(_same_shape(item, other) for other in left) for item in right)
    return True


def assert_manifest_comparable(m1, m2):
    validate_manifest(m1)
    validate_manifest(m2)
    if m1["manifest_version"] != m2["manifest_version"]:
        raise AssertionError("manifest versions differ")
    if not _same_shape(m1, m2):
        raise AssertionError("manifest schemas differ")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", action="append", required=True)
    args = parser.parse_args(argv)
    if len(args.manifest) != 2:
        print("exactly two --manifest arguments are required", file=sys.stderr)
        return 2
    try:
        assert_manifest_comparable(*(read_manifest(path) for path in args.manifest))
    except (AssertionError, OSError, TypeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
