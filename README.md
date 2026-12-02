# Portable buildkit

This repository contains a stdlib-only build pipeline and fixture checks for
the four requirements in [requirements](docs/requirements.md). It is not
integrated with real device build recipes and does not build kernels.

Run from this directory with Python 3.11 or newer:

```
python3 -B -m unittest discover -s tests -t . -p 'test*.py'
python3 -B -m bk check inputs --cache=empty --deny-history
python3 -B -m bk check delivery --fixture=two-rounds
python3 -B -m bk check reuse --fixture=two-boards-one-pin
python3 -B -m bk check cache --cases=warm-hit,leaf-change,corrupt-hit,clear-rebuild
python3 -B -m bk build --profile=tests/fixtures/profiles/boardA --to=bootimg
```

The inputs check runs a clean fixture by default. `--deny-history` additionally
runs a poisoned-history fixture and compares its outputs with the clean run;
neither mode is operating-system-level isolation. Checks run subprocesses
through the pipeline.

`bk check inputs --profile=path/to/profile.json [--cache=empty] [--deny-history]`
checks declarations without building or consulting a cache. The profile contains
`root` (relative to the profile file) and a nonempty `inputs` array. Each entry
has `path` or `inventory`, `sha256`, and `bytes`; paths are relative to `root`
unless absolute. A pinned inventory JSON contains an `inputs` array of file
declarations in the same root. Duplicate paths count once; conflicting pins
fail. Paths beneath `out/<name>` other than `out/current` are reported as
historical dependencies and fail only with `--deny-history`. This is a
declaration check, not proof of a complete recipe or isolation from history.

Build accepts either the existing fixture profile or a JSON profile containing
an ordered `nodes` object. Each node declares `command` as an argument array,
`inputs` as `{ "path": "...", "sha256": "..." }` file pins or
`{ "node": "..." }` dependencies, and `outputs` as paths beneath `{out}/`.
Paths and optional `cwd` are relative to the profile's `root` (default `.`),
itself relative to the profile file. The command expands `{out}` to the node's
private directory; a whole argument `{node:name}` expands to all declared
outputs of that dependency. Scripts and other files read by a command must be
declared as inputs. Optional `toolchain` and `parameters` values participate
in each action key, along with the executable digest and declared inputs.
`bk check inputs --profile` checks the same node declarations and file pins.
Node file inputs may additionally declare `kind` as `source`, `patched-source`,
`generated`, `external`, or `legacy`. Inputs can also be directories: their
digest includes each entry's relative name, file content, mode and symlink
target, without following symlinks. A `legacy` input is counted as historical
even when its path does not contain `out/`; repeated paths count once. Existing
untyped node profiles remain supported. Kinds do not establish provenance or
prove that undeclared inputs are absent.
Node dependencies can be marked `kind: generated`; other kinds are invalid for
dependencies.

The last declared node is the default target; `--to` selects a partial target
and its ancestors, `--cache=off` disables cache reads and writes, and `--json`
emits machine-readable results. Node work directories, including failed runs,
remain under `.bk-work/`. The working directory owns `.bk-cache/` and the atomic
`out/current/` delivery, whose files are named `node-index.bin`.
New-style cache hits are digest checked and corrupt entries are rebuilt; legacy
fixture cache hits still report corruption as an error. Delivery
uses a verified suite directory and an atomically replaced `out/current`
symlink. This is a single-writer mechanism; it is not an authentication or
concurrency protocol. Previous skeletons are retained under `archive/`.
