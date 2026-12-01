from dataclasses import dataclass
from pathlib import Path
import subprocess
from typing import Callable

from .cli import InputError


class InputMissing(InputError):
    pass


@dataclass
class ToolSpec:
    name: str
    kind: str
    argv: list[str] | None = None
    func: Callable | None = None
    version_probe: list[str] | None = None


def registered(ctx, name):
    try:
        return ctx.tools[name]
    except KeyError as exc:
        raise InputMissing(f"tool not registered: {name}") from exc


def version(spec, workdir):
    if spec.version_probe is None:
        return None
    return subprocess.run(spec.version_probe, cwd=workdir, check=True,
                          capture_output=True, text=True).stdout.strip()


def invoke(ctx, spec, **kwargs):
    if spec.kind == "python" and spec.func is not None and spec.argv is None:
        result = spec.func(ctx, **kwargs)
        if not isinstance(result, dict):
            raise ValueError(f"{spec.name}: Python tool must return a dict")
        return result
    if spec.kind == "cli" and spec.argv and spec.func is None:
        values = {"workdir": str(Path(ctx.workdir)), "outdir": str(Path(ctx.outdir))}
        argv = [arg.format_map(values) for arg in spec.argv]
        subprocess.run(argv, cwd=ctx.workdir, check=True)
        return {"outputs": ctx.outputs[spec.name]}
    raise InputMissing(f"invalid tool registration: {spec.name}")
