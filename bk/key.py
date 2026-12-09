import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile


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


def input_digest(path, file_digest=None):
    path = Path(path)
    if not path.is_dir():
        return digest(path)
    entries = []
    file_digest = file_digest or (lambda entry, info: digest(entry))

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
                entries.append([name, "file", stat.S_IMODE(info.st_mode),
                                file_digest(entry, info)])
            else:
                raise ValueError(f"unsupported input in directory: {entry}")

    visit(path)
    return key(entries)


class TreeDigestCache:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.snapshots = {}
        self.changes = {}

    def digest(self, path):
        path = Path(path).resolve()
        if os.name != "posix" or self.root.is_relative_to(path):
            return input_digest(path)
        record_path = self.root / (key({"path": str(path), "version": 2}) + ".json")
        if path not in self.snapshots:
            try:
                record = json.loads(record_path.read_text(encoding="utf-8"))
                if (record["version"] != 2 or record["path"] != str(path)
                        or not isinstance(record["files"], dict)
                        or not isinstance(record["digest"], str)
                        or not re.fullmatch(r"[0-9a-f]{64}", record["digest"])):
                    raise ValueError("invalid tree digest cache")
            except (OSError, ValueError, TypeError, KeyError):
                record = {"files": {}, "digest": None}
            self.snapshots[path] = record
        snapshot = self.snapshots[path]
        previous = snapshot["files"]
        current = {}

        def file_digest(entry, info):
            name = entry.relative_to(path).as_posix()
            metadata = [info.st_dev, info.st_ino, info.st_mode, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns]
            cached = previous.get(name)
            if (isinstance(cached, list) and len(cached) == 2 and cached[0] == metadata
                    and isinstance(cached[1], str)
                    and re.fullmatch(r"[0-9a-f]{64}", cached[1])):
                sha = cached[1]
            else:
                sha = digest(entry)
            current[name] = [metadata, sha]
            return sha

        actual = input_digest(path, file_digest)
        self.changes[path] = snapshot["digest"] if actual != snapshot["digest"] else None
        if current != previous or actual != snapshot["digest"]:
            self.root.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as stream:
                stream.write(encode({"version": 2, "path": str(path),
                                     "files": current, "digest": actual}))
                temporary = stream.name
            os.replace(temporary, record_path)
        self.snapshots[path] = {"files": current, "digest": actual}
        return actual
