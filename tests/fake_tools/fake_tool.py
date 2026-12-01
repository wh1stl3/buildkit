import argparse
import os
from pathlib import Path
import sys
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=("prepare", "definition", "payload", "bootimg", "firmware", "version"))
    parser.add_argument("outdir", nargs="?")
    parser.add_argument("--sleep", type=float, default=0)
    parser.add_argument("--fail", action="store_true")
    args = parser.parse_args()
    if args.step == "version":
        print("fake-tool 1")
        return 0
    outdir = Path(args.outdir)
    with (outdir / "fake-tools.log").open("a", encoding="utf-8") as log:
        log.write(args.step + "\n")
    time.sleep(args.sleep)
    if args.fail:
        return 1
    files = {"prepare": ("seed", "trust", "addon"),
             "definition": ("kernel", "prelink"),
             "payload": ("payload", "adt"),
             "bootimg": ("boot.img",),
             "firmware": ("firmware.fd",)}
    for name in files[args.step]:
        (outdir / name).write_bytes(os.urandom(32) if name == "adt" else name.encode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
