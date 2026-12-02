# Portable buildkit

This repository contains a stdlib-only fixture implementation of the four
requirements in [requirements](docs/requirements.md). It is not integrated
with real device build recipes and does not build kernels.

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

The build command currently accepts fixture `profile.json` profiles and uses the
fixture tool. It builds the final node by default; `--to` selects a partial
target, `--cache=off` disables action-cache reads and writes, and `--json`
emits machine-readable results. The working directory owns `.bk-cache/` and
the atomic `out/current/` delivery.

The pipeline hashes declared fixture inputs, tool script and upstream action
keys. Cache hits are digest checked; corrupt entries stop the build. Delivery
uses a verified suite directory and an atomically replaced `out/current`
symlink. This is a single-writer mechanism; it is not an authentication or
concurrency protocol. Previous skeletons are retained under `archive/`.
