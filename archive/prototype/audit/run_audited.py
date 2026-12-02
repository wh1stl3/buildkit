import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


TOOL = Path(__file__).with_name("fake_tool.py").resolve()
OPEN = re.compile(r'\b(?:open|openat)\(.* = \d+<(/[^>]+)>$')
EXEC = re.compile(r'\bexecve\("([^"]+)".*\) = 0$')


def parse(log):
    observed = set()
    for line in log.read_text().splitlines():
        match = OPEN.search(line)
        if match and "O_PATH" not in line and "O_WRONLY" not in line:
            observed.add(match.group(1))
        match = EXEC.search(line)
        if match and match.group(1).startswith("/"):
            observed.add(str(Path(match.group(1)).resolve()))
    return observed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", choices=("normal", "undeclared", "openat2"),
                        default="normal")
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--seccomp", action="store_true")
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="buildkit-audit-") as directory:
        root = Path(directory)
        names = ["normal", "target", "child", "secret"]
        names += [f"file-{index:03}" for index in range(100)]
        for name in names:
            (root / name).write_text(name)
        (root / "link").symlink_to("target")
        declared = {str(root / name) for name in names if name != "secret"}
        tool = [sys.executable, str(TOOL), str(root)]
        if args.case != "normal":
            tool.append("--" + args.case)
        trace = ["strace", "-f", "-yy", "-s", "4096",
                 "-e", "trace=openat,open,execve,stat,newfstatat",
                 "-o", str(args.log.resolve())]
        if args.seccomp:
            trace.insert(2, "--seccomp-bpf")

        plain_times = []
        traced_times = []
        for _ in range(args.repeat):
            for command, times in ((tool, plain_times), (trace + tool, traced_times)):
                start = time.perf_counter()
                subprocess.run(command, check=True)
                times.append(time.perf_counter() - start)
        all_observed = parse(args.log)
        observed = {path for path in all_observed if path.startswith(str(root) + "/")}
        result = {
            "case": args.case,
            "r2_safe": False,
            "scope": "comparison covers fixture files only; system accesses are reported separately",
            "limitations": "partial syscall and textual log parsing; not a complete read audit",
            "declared": sorted(declared),
            "observed": sorted(observed),
            "undeclared": sorted(observed - declared),
            "missing": sorted(declared - observed),
            "system_observed": sorted(all_observed - observed),
            "seconds_plain": plain_times,
            "seconds_traced": traced_times,
            "trace_log": str(args.log.resolve()),
        }
        print(json.dumps(result, indent=2))
        return int(bool(result["undeclared"] or result["missing"]))


if __name__ == "__main__":
    sys.exit(main())
