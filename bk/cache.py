import json
import shutil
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
