import argparse
import ast
import re
import sys
from pathlib import Path


FORBIDDEN = re.compile(r"/mnt/d/|/root/|[dD]:\\+|enuma|nuwa", re.IGNORECASE)


def lint_shared(directory=None):
    directory = Path(directory) if directory is not None else Path(__file__).parent / "steps"
    if not directory.is_dir():
        return [f"steps directory not found: {directory}"]
    errors = []
    for path in sorted(directory.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), 1):
            if FORBIDDEN.search(line):
                errors.append(f"{path}:{number}: forbidden board name or absolute path")
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError as exc:
            errors.append(f"{path}:{exc.lineno}: invalid Python")
            continue
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and node.value.id == "os" and node.attr in ("environ", "getenv")):
                errors.append(f"{path}:{node.lineno}: environment access forbidden")
            if (isinstance(node, ast.ImportFrom) and node.module == "os"
                    and any(name.name in ("environ", "getenv") for name in node.names)):
                errors.append(f"{path}:{node.lineno}: environment access forbidden")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", nargs="?")
    args = parser.parse_args(argv)
    try:
        errors = lint_shared(args.directory)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    for error in errors:
        print(error, file=sys.stderr)
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
