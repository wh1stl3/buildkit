import hashlib
import errno
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from .actionkey import canonical_bytes
from .manifest import relative_path, validate_manifest


class CacheError(Exception):
    pass


def _digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Cache:
    def __init__(self, root):
        self.root = Path(root)

    def _key(self, key):
        if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{64}", key):
            raise ValueError("invalid action key")
        return self.root / "actions" / key

    def lookup(self, key, expected_paths=None):
        action = self._key(key)
        if not action.exists():
            return None
        try:
            with open(action / "manifest.json", encoding="utf-8") as stream:
                record = json.load(stream)
            if set(record) != {"key", "manifest"} or record["key"] != key:
                raise ValueError("invalid action index")
            manifest = validate_manifest(record["manifest"])
            paths = {relative_path(item["path"]) for item in manifest["outputs"]}
            if expected_paths is not None and paths != {relative_path(p) for p in expected_paths}:
                raise ValueError("output paths differ")
            for item in manifest["outputs"]:
                blob = self.root / "objects" / "sha256" / item["sha256"]
                if not blob.is_file() or blob.stat().st_size != item["bytes"] or _digest(blob) != item["sha256"]:
                    raise ValueError("invalid cache blob")
            return manifest
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise CacheError(f"corrupt cache action {key}: {exc}") from exc

    def publish(self, key, manifest, output_root):
        action = self._key(key)
        validate_manifest(manifest)
        if manifest["nondeterministic"]:
            raise ValueError("nondeterministic outputs cannot be cached")
        objects = self.root / "objects" / "sha256"
        objects.mkdir(parents=True, exist_ok=True)
        (self.root / "staging").mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=key + "-", dir=self.root / "staging"))
        record = {"key": key, "manifest": manifest}
        candidate = stage / "action"
        candidate.mkdir()
        (candidate / "manifest.json").write_bytes(canonical_bytes(record))
        for index, item in enumerate(manifest["outputs"]):
            source = Path(output_root) / relative_path(item["path"])
            staged = stage / str(index)
            shutil.copyfile(source, staged)
            if staged.stat().st_size != item["bytes"] or _digest(staged) != item["sha256"]:
                raise CacheError("output does not match manifest")
        for index, item in enumerate(manifest["outputs"]):
            blob = objects / item["sha256"]
            try:
                os.link(stage / str(index), blob)
            except FileExistsError:
                if blob.stat().st_size != item["bytes"] or _digest(blob) != item["sha256"]:
                    raise CacheError("existing object is corrupt")
        action.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.rename(candidate, action)
        except OSError as exc:
            if exc.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
            previous = self.lookup(key)
            if canonical_bytes(previous) != canonical_bytes(manifest):
                raise CacheError(f"conflicting action {key}; evidence retained at {stage}")
        return manifest

    def materialize(self, manifest, output_root):
        for item in manifest["outputs"]:
            destination = Path(output_root) / relative_path(item["path"])
            destination.parent.mkdir(parents=True, exist_ok=True)
            with open(self.root / "objects" / "sha256" / item["sha256"], "rb") as source, open(destination, "xb") as target:
                shutil.copyfileobj(source, target)
