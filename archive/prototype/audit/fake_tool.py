import argparse
import ctypes
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--undeclared", action="store_true")
    parser.add_argument("--openat2", action="store_true")
    args = parser.parse_args()

    for name in ("normal", "link"):
        (args.root / name).read_bytes()
    subprocess.run([sys.executable, "-c",
                    "from pathlib import Path; import sys; Path(sys.argv[1]).read_bytes()",
                    str(args.root / "child")], check=True)
    for index in range(100):
        (args.root / f"file-{index:03}").read_bytes()
    if args.undeclared:
        (args.root / "secret").read_bytes()
    if args.openat2:
        class OpenHow(ctypes.Structure):
            _fields_ = [("flags", ctypes.c_uint64),
                        ("mode", ctypes.c_uint64),
                        ("resolve", ctypes.c_uint64)]

        libc = ctypes.CDLL(None, use_errno=True)
        how = OpenHow(os.O_RDONLY, 0, 0)
        fd = libc.syscall(437, -100, os.fsencode(args.root / "secret"),
                          ctypes.byref(how), ctypes.sizeof(how))
        if fd < 0:
            raise OSError(ctypes.get_errno(), "openat2")
        os.read(fd, 1)
        os.close(fd)


if __name__ == "__main__":
    main()
