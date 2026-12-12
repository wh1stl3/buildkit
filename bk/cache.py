import json
import os
import shutil
import tempfile
from pathlib import Path

from .key import digest, encode


class CacheCorrupt(RuntimeError):
    pass


class Cache:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def get(self, key, output):
        entry = self.root / key
        if not entry.exists():
            return False
        try:
            record = json.loads((entry / "record.json").read_text(encoding="utf-8"))
            if set(record) != {"key", "sha256"} or record["key"] != key:
                raise ValueError("key binding")
            if digest(entry / "output") != record["sha256"]:
                raise ValueError("output digest")
            shutil.copyfile(entry / "output", output)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise CacheCorrupt(f"corrupt cache entry {key}: {exc}") from exc
        return True

    def put(self, key, output):
        entry = self.root / key
        entry.mkdir()
        shutil.copyfile(output, entry / "output")
        record = {"key": key, "sha256": digest(entry / "output")}
        (entry / "record.json").write_bytes(encode(record))

    def get_files(self, action, outputs):
        entry = self.root / action
        if not entry.exists():
            return False
        try:
            record = json.loads((entry / "record.json").read_text(encoding="utf-8"))
            hashes = record["sha256"]
            if (set(record) != {"key", "sha256"} or record["key"] != action
                    or not isinstance(hashes, list) or len(hashes) != len(outputs)):
                raise ValueError("invalid record")
            for index, sha in enumerate(hashes):
                if digest(entry / str(index)) != sha:
                    raise ValueError("output digest")
            for index, output in enumerate(outputs):
                output.parent.mkdir(parents=True, exist_ok=True)
                if output.exists() or output.is_symlink():
                    output.unlink()
                source = entry / str(index)
                try:
                    os.link(source, output)
                except OSError:
                    shutil.copyfile(source, output)
        except (OSError, ValueError, TypeError, KeyError):
            return False
        return True

    def put_files(self, action, outputs):
        stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=self.root))
        hashes = []
        for index, output in enumerate(outputs):
            staged = stage / str(index)
            shutil.copyfile(output, staged)
            hashes.append(digest(staged))
        (stage / "record.json").write_bytes(encode({"key": action, "sha256": hashes}))
        entry = self.root / action
        if entry.exists():
            quarantine = Path(tempfile.mkdtemp(prefix=".corrupt-", dir=self.root))
            os.replace(entry, quarantine / "entry")
        os.replace(stage, entry)
