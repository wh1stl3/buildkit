# Portable buildkit

This is a stdlib-only mechanism skeleton, not a build recipe. It has no
registered targets and does not run existing project build scripts. It is the
shared mechanism for device-owned build data, not a device repository.
Python 3.11 or newer is required. Check out a fixed commit or tag as a
directory named `buildkit` and put its parent on `PYTHONPATH`; record the exact
commit in the device repository. Upgrades require an explicit pin change.
For the PortingiOS workspace, `buildkit/` is alongside `enuma/`, `nuwa/`, and
`UniXNU/`; from `enuma/UniXNU-enuma/` its path is `../../buildkit`.

The root Python files implement the mechanism, `steps/` contains the five step
adapters, `tests/` contains host tests and fake tools, and `profiles/example/`
contains illustrative data only. See [requirements](docs/requirements.md) and
the [porting guide](docs/porting-guide.md).

## Tool adapter contract

Projects register `ToolSpec` objects in `ctx.tools`; the shared layer does not
know concrete tool names or commands. The fixed step slots are `prepare`,
`definition`, `payload`, `bootimg` and `firmware`. A spec contains `name`,
`kind` (`cli` or `python`), `argv` (CLI command template or `None`), `func`
(Python callable or `None`), and `version_probe` (command or `None`). CLI
arguments may use `{workdir}` and `{outdir}`; they run without a shell in
`workdir`. Python tools receive `func(ctx, **kwargs)` and return a dictionary
containing `outputs`, a list of output paths relative to `outdir`. CLI output
paths are provided by the project in `ctx.outputs[spec.name]`. The project must
identify the generated ADT in `ctx.adt` and include it in payload outputs.
Missing or invalid registrations raise `InputMissing` (exit 3); a tool failure
is exit 5. `version(spec, workdir)` runs a registered probe and returns stdout;
projects that provide cache keys must include the probe result and all other
relevant tool identities in the key.

The five steps correspond to runtime preparation (seed, trust, addon together),
kernel plus prelink, payload (including ADT), boot image, and firmware FD.
The pipeline records the ADT digest as an output and marks `adt.random-seed`
as nondeterministic. Its default target does not enable caching, including for
the payload and downstream artifacts; this is not a determinism proof.

To use this pipeline, construct `Pipeline(workdir=..., tools=..., outputs=...,
adt=..., toolchain=..., inputs=..., manifest_inputs=..., macros=..., patches=...)`
and pass it to `main(targets={"name": pipeline})`. The project supplies the
inputs and the complete output list for each CLI spec. Python specs return their
output list themselves. All five slots are required; this adapter does not
register or invoke any real project tool by itself.

## Project integration

Import `buildkit.cli.main` and pass a `targets` mapping. Each target
provides `validate(options)` (returns explicitly verified inputs or raises
`InputError`), `key(inputs, options)` (returns an action key only when its
complete input closure is proven safe and deterministic; otherwise `None`),
`node(inputs, options, workdir)` (returns `NodeResult` after its checks), and
`toolchain`, `macros`, and `patches` attributes. Project code must explicitly
include upstream actual output identities and all relevant environment and
tool identities in the key. Node output paths are relative to `workdir`.
No node may read a previous build as a new input. `--jobs` is passed to the
target; this skeleton does not implement a dependency graph or scheduler.

For a project entry point call `main(targets={"name": target})`, then pass
`--target name [--out out/new-directory] [--reproduce manifest.json]
[--cache off|shadow|on] [--jobs 1] [--log new-path]`. The output directory
must be new and under `out/`; log paths must be new. Shadow performs a read-only
lookup, writes one JSONL prediction, and always executes the node. It never
publishes or materializes cache data. A reference manifest is only compared,
never used as an input.

`python3 -m buildkit.compare --baseline PATH --candidate PATH --json NEW_PATH`
checks recorded output sizes and hashes before comparison. `--allow` may be
repeated, but this skeleton cannot prove structured binary propagation and
therefore never uses an allow entry to accept an output difference. No semantic
equivalence claim is produced until a project supplies a separately reviewed
format-aware comparison mechanism.

Exit codes: build `0` success, `2` comparison differs, `3` missing input or
invalid parameters, `4` corrupt cache or conflicting action, `5` build or
report failure. Compare: `0` identical, `2` different, `3` missing file,
`5` invalid data, arguments or report failure.

## Manifest v1

Required fields are `manifest_version` (integer 1), `target` (string), `inputs`
(list of `{path,sha256,kind}`), `toolchain` (`{name,version,sha256}`),
`macros` (list of strings), `patches` (ordered list of `{path,sha256}`),
`outputs` (list of `{path,sha256,bytes}`), and `nondeterministic` (list).
Hashes are 64 lowercase hex digits; paths are relative and cannot contain
`..`. A project must supply any additional provenance, checks, and structural
inspection demanded by its complete build specification. This deliberately
smaller schema is not the full portable specification schema.

## Safety and limits

Do not cache private keys, secrets, device identifiers, fresh random values,
their containing artifacts, or their actual downstream consumers. A project
must propagate ineligibility before lookup, and must not place secrets in keys,
manifests, logs, or reports. Cache use requires a trusted local directory and a
complete, pinned input closure; SHA-256 does not authenticate origin. Apple
components and containing images must remain in controlled local `out/` and
must never be uploaded to Git, remote caches, CI artifacts, or releases. OEM
inputs and sensitive paths are also subject to their own permissions.

This skeleton does not inspect boot images, ADT, payloads, permissions or
symlinks, prove determinism, track random propagation, snapshot inputs, run
official verification, or authenticate caches. Targets must provide these
checks before relying on cache use. Its simplified manifest comparator cannot
establish the full format-aware equivalence described by the portable spec.
Staging and conflict evidence are retained; no automatic cleanup is performed.

From the repository root run
`python3 -B -m unittest discover -s tests -t . -p 'test*.py'`.
