import hashlib
import json
import os
from pathlib import Path
import stat


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def key(declaration):
    return hashlib.sha256(encode(declaration)).hexdigest()


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def input_digest(path):
    path = Path(path)
    if not path.is_dir():
        return digest(path)
    entries = []

    def visit(directory):
        for entry in sorted(directory.iterdir(), key=lambda value: value.name):
            info = entry.lstat()
            name = entry.relative_to(path).as_posix()
            if stat.S_ISLNK(info.st_mode):
                entries.append([name, "symlink", os.readlink(entry)])
            elif stat.S_ISDIR(info.st_mode):
                entries.append([name, "directory", stat.S_IMODE(info.st_mode)])
                visit(entry)
            elif stat.S_ISREG(info.st_mode):
                entries.append([name, "file", stat.S_IMODE(info.st_mode), digest(entry)])
            else:
                raise ValueError(f"unsupported input in directory: {entry}")

    visit(path)
    return key(entries)
