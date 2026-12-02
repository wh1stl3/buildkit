import re
from pathlib import PurePosixPath

_SHA = re.compile(r"[0-9a-f]{64}\Z")


def validate(manifest):
    required = {"source_pin", "patches", "toolchain", "outputs", "inputs"}
    if (not isinstance(manifest, dict)
            or set(manifest) not in (required, required | {"partial"})):
        raise ValueError("manifest must contain the required fields and optional partial")
    if "partial" in manifest and not isinstance(manifest["partial"], bool):
        raise ValueError("partial must be a boolean")
    if not isinstance(manifest["source_pin"], str) or not manifest["source_pin"]:
        raise ValueError("missing source pin")
    if not isinstance(manifest["toolchain"], dict) or not manifest["toolchain"]:
        raise ValueError("missing toolchain")
    for field in ("patches", "outputs", "inputs"):
        items = manifest[field]
        if not isinstance(items, list):
            raise ValueError(f"{field} must be a list")
        names = set()
        for item in items:
            if not isinstance(item, dict) or set(item) != {"name", "sha256"}:
                raise ValueError(f"invalid {field} entry")
            name, sha = item["name"], item["sha256"]
            if not isinstance(name, str) or not name or "\\" in name:
                raise ValueError(f"invalid {field} name")
            path = PurePosixPath(name)
            if path.is_absolute() or any(x in ("", ".", "..") for x in name.split("/")):
                raise ValueError(f"invalid {field} name")
            if name in names:
                raise ValueError(f"duplicate {field} name")
            names.add(name)
            if not isinstance(sha, str) or not _SHA.fullmatch(sha):
                raise ValueError(f"invalid {field} digest")
    return manifest
