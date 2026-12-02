import json
import os
import shutil
import tempfile
from pathlib import Path

from .key import digest, encode
from .manifest import validate


def publish(out, outputs, metadata):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    current = out / "current"
    previous = os.readlink(current) if current.is_symlink() else None
    if current.exists() and previous is None:
        raise ValueError("current must be a managed symlink")
    if previous and (Path(previous).name != previous or not previous.startswith(".suite-")):
        raise ValueError("invalid previous suite")
    stage = Path(tempfile.mkdtemp(prefix=".suite-", dir=out))
    link = out / (stage.name + ".link")
    switched = False
    try:
        records = []
        for name, source in sorted(outputs.items()):
            filename = name + ".bin"
            if Path(filename).name != filename:
                raise ValueError("invalid output name")
            shutil.copyfile(source, stage / filename)
            records.append({"name": filename, "sha256": digest(stage / filename)})
        manifest = validate({**metadata, "outputs": records})
        (stage / "manifest.json").write_bytes(encode(manifest))
        verify(stage)
        os.symlink(stage.name, link, target_is_directory=True)
        os.replace(link, current)
        switched = True
        if previous:
            old = out / previous
            shutil.rmtree(old)
    finally:
        if link.is_symlink():
            link.unlink()
        if not switched:
            shutil.rmtree(stage)


def verify(suite):
    suite = Path(suite)
    manifest = validate(json.loads((suite / "manifest.json").read_text(encoding="utf-8")))
    expected = {"manifest.json"}
    for item in manifest["outputs"]:
        expected.add(item["name"])
        if digest(suite / item["name"]) != item["sha256"]:
            raise ValueError("delivery digest mismatch: " + item["name"])
    if {p.name for p in suite.iterdir()} != expected:
        raise ValueError("unregistered delivery files")
    return manifest
