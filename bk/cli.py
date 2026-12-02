import argparse
import sys

from .checks import CheckFailure, run


def main(argv=None):
    parser = argparse.ArgumentParser(prog="bk")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("name", choices=("inputs", "delivery", "reuse", "cache"))
    check.add_argument("--cache", choices=("empty",))
    check.add_argument("--deny-history", action="store_true")
    check.add_argument("--fixture", choices=("two-rounds", "two-boards-one-pin"))
    check.add_argument("--cases")
    args = parser.parse_args(argv)
    expected = {
        "inputs": (args.cache == "empty"
                   and args.fixture is None and args.cases is None),
        "delivery": (args.fixture == "two-rounds" and args.cache is None
                     and not args.deny_history and args.cases is None),
        "reuse": (args.fixture == "two-boards-one-pin" and args.cache is None
                  and not args.deny_history and args.cases is None),
        "cache": (args.cases == "warm-hit,leaf-change,corrupt-hit,clear-rebuild"
                  and args.cache is None and not args.deny_history
                  and args.fixture is None),
    }
    if not expected[args.name]:
        parser.error("invalid options for check " + args.name)
    try:
        run(args.name, deny_history=args.deny_history)
    except (CheckFailure, OSError, RuntimeError, ValueError) as exc:
        print(f"FAIL {args.name}: {exc}", file=sys.stderr)
        return 1
    print(f"PASS {args.name}")
    return 0
