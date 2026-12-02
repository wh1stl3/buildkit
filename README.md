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
```

The inputs check runs a clean fixture by default. `--deny-history` additionally
runs a poisoned-history fixture and compares its outputs with the clean run;
neither mode is operating-system-level isolation. Checks run subprocesses
through the pipeline.

The pipeline hashes declared fixture inputs, tool script and upstream action
keys. Cache hits are digest checked; corrupt entries stop the build. Delivery
uses a verified suite directory and an atomically replaced `out/current`
symlink. This is a single-writer mechanism; it is not an authentication or
concurrency protocol. Previous skeletons are retained under `archive/`.
