import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath

MANIFEST_VERSION = 1
_SHA = re.compile(r"^[0-9a-f]{64}$")


def relative_path(value):
    if not isinstance(value, str) or not value:
        raise ValueError("path must be a nonempty string")
    path = value.replace("\\", "/")
    if (PurePosixPath(path).is_absolute() or PureWindowsPath(value).drive
            or ".." in path.split("/")):
        raise ValueError(f"invalid relative path: {value!r}")
    parts = [part for part in path.split("/") if part and part != "."]
    if not parts:
        raise ValueError("empty path")
    return "/".join(parts)


def _sha(value):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError("invalid sha256")


def _string(value):
    if not isinstance(value, str) or not value:
        raise ValueError("expected nonempty string")


def validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    required = {"manifest_version", "target", "inputs", "toolchain", "macros",
                "patches", "outputs", "nondeterministic"}
    if not required <= manifest.keys():
        raise ValueError("missing manifest fields")
    if type(manifest["manifest_version"]) is not int or manifest["manifest_version"] != MANIFEST_VERSION:
        raise ValueError("unsupported manifest version")
    _string(manifest["target"])
    tool = manifest["toolchain"]
    if not isinstance(tool, dict) or not {"name", "version", "sha256"} <= tool.keys():
        raise ValueError("invalid toolchain")
    _string(tool["name"])
    _string(tool["version"])
    _sha(tool["sha256"])
    for field in ("inputs", "macros", "patches", "outputs", "nondeterministic"):
        if not isinstance(manifest[field], list):
            raise ValueError(f"{field} must be a list")
    if any(not isinstance(item, str) for item in manifest["macros"]):
        raise ValueError("macros must contain strings")
    for field in ("inputs", "patches", "outputs"):
        seen = set()
        for item in manifest[field]:
            fields = {"path", "sha256"} | ({"kind"} if field == "inputs" else set()) | ({"bytes"} if field == "outputs" else set())
            if not isinstance(item, dict) or not fields <= item.keys():
                raise ValueError(f"invalid {field} item")
            path = relative_path(item["path"])
            if path in seen:
                raise ValueError(f"duplicate {field} path")
            seen.add(path)
            _sha(item["sha256"])
            if field == "inputs":
                _string(item["kind"])
            if field == "outputs" and (type(item["bytes"]) is not int or item["bytes"] < 0):
                raise ValueError("invalid output bytes")
    return manifest


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def read_manifest(path):
    with open(path, encoding="utf-8") as stream:
        value = json.load(stream, object_pairs_hook=_unique,
                          parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
    return validate_manifest(value)


def write_manifest(path, manifest):
    validate_manifest(manifest)
    data = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".manifest-", dir=path.parent)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(temporary, path)
    os.unlink(temporary)
