import hashlib
import json
from pathlib import PurePath

from .manifest import relative_path

FIELDS = ("key_version", "node", "target", "variant", "recipe_version",
          "recipe_files", "repositories", "inputs", "upstream", "patches",
          "config", "macros", "argv", "tools", "environment", "path_mapping")


def canonical_bytes(obj):
    def encode(value):
        if value is None:
            return "null"
        if value is True:
            return "true"
        if value is False:
            return "false"
        if type(value) is int:
            return str(value)
        if isinstance(value, PurePath):
            value = relative_path(str(value))
        if isinstance(value, str):
            value.encode("utf-8")
            return '"' + "".join(
                '\\"' if c == '"' else "\\\\" if c == "\\" else
                f"\\u{ord(c):04x}" if ord(c) < 32 else c for c in value
            ) + '"'
        if isinstance(value, list):
            return "[" + ",".join(encode(item) for item in value) + "]"
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise ValueError("object keys must be strings")
            return "{" + ",".join(encode(key) + ":" + encode(value[key]) for key in sorted(value)) + "}"
        raise ValueError("unsupported canonical JSON value")
    return encode(obj).encode("utf-8")


def action_key(*, node, target, recipe_version, variant="", recipe_files=None,
               repositories=None, inputs=None, upstream=None, patches=None,
               config=None, macros=None, argv=None, tools=None, environment=None,
               path_mapping=None):
    data = dict(key_version=1, node=node, target=target, variant=variant,
                recipe_version=recipe_version, recipe_files=recipe_files or [],
                repositories=repositories or [], inputs=inputs or [], upstream=upstream or [],
                patches=patches or [], config=config or {}, macros=macros or [],
                argv=argv or [], tools=tools or [], environment=environment or {},
                path_mapping=path_mapping or {})

    def normalize(value):
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, dict):
            return {key: relative_path(item) if key == "path" else normalize(item)
                    for key, item in value.items()}
        return value

    return hashlib.sha256(b"unixnu-action-v1\n" + canonical_bytes(normalize(data))).hexdigest()
