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

New boards may use their own profiles, capability declarations, tool
registrations, glue scripts wrapping board commands, board patches, and `.inc`
files. Modifying or copying the shared buildkit, adding board-name branches or
absolute paths to shared code, and borrowing another board's assets are forks,
not board adaptations. `bk check reuse --fixture=two-boards-one-pin` builds two
fixture boards with separate glue using the same pinned shared source-tree
digest, checks that digest before and after each build, and rejects detected
copies of shared code and declared cross-board inputs. It does not audit real
device repositories or prove the absence of undeclared reads by glue scripts.

`bk check inputs --profile=path/to/profile.json [--cache=empty] [--deny-history]`
checks declarations without building or consulting a cache. The profile contains
`root` (relative to the profile file) and a nonempty `inputs` array. Each entry
has `path` or `inventory`, `sha256`, and `bytes`; paths are relative to `root`
unless absolute. A pinned inventory JSON contains an `inputs` array of file
declarations in the same root. Duplicate paths count once; conflicting pins
fail. Paths beneath `out/<name>` other than `out/current` are reported as
historical dependencies and fail with `--deny-history`, except for explicitly
declared external inputs described below. This is a declaration check, not
proof of a complete recipe or isolation from history.
Both declared and resolved paths are considered: `out/current` is historical
when its resolved target lies beneath a different `out/<name>`.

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
For changing board sources, a node can instead declare
`{"path": "...", "kind": "source"}` or `kind: "patched-source"` without a
`sha256`. The current file or directory digest enters the action key and the
delivery manifest on each build. Declared pins are still enforced, and other
input kinds must remain pinned. All files actually consumed must still be
declared; hashing a partial input list does not establish a safe cache key.
Inputs must remain unchanged while a node is running.

Input declarations may explicitly select a pin level:

- `{"path": "compiler", "pin": "content", "sha256": "..."}` enforces the
  SHA-256 of a file. Use it for byte-producing tools such as clang, clang++,
  ld64, mig/migcom and unifdef, and for patches, source files and archives.
  An explicitly content-pinned ordinary directory is rejected. Whole source
  trees instead use `source_trees` as described below.
- `{"path": "/usr/bin/git", "pin": "version", "version": "git version 2.34.1"}`
  accepts a regular file. For an executable, the optional `version` is compared
  to the first output line of `path --version` if it matches, otherwise to the
  first line containing a dotted version number, or to the first line if none.
  A mismatch, nonzero exit or timeout warns and continues. A non-executable file
  or unexecutable format warns that version information is unavailable and is
  not rejected; no generic library version is inferred. Optional `bytes`
  specifies a baseline size; a mismatch also warns. The probe runs executable
  files, including during `bk check inputs`, in the host environment without
  sandboxing.
  `resolved_path` may specify the expected resolved path; a
  difference also warns. The file's current digest enters the cache key and
  manifest but is not compared with a content pin. An unavailable-version
  warning does not identify same-sized content changes, though they select a
  different cache key. Use this level for drivers such as python3, git, make,
  ninja, cmake, patch, llvm-ar and llvm-cxxfilt.
- `{"path": "/usr/include", "pin": "version"}` requires the directory to
  exist without walking or hashing its contents. It may declare
  `"marker": {"path": "relative/file", "sha256": "..."}`; a missing or
  changed marker warns. Unmarked changes are not detected. `resolved_path` is
  also supported. `version` and `bytes` are for files, and `marker` is for
  directories; `sha256` cannot accompany a `version`
  pin. Nodes using a `version` directory bypass node-cache reads and writes,
  and do not receive an incremental workspace, because the directory's
  contents are not in the key. Their manifest digest identifies only the
  directory path and observed marker, not the tree's contents.
- `{"path": "/usr/include", "pin": "tree", "sha256": "..."}` requires a
  directory and a baseline tree digest calculated with `bk.key.input_digest`,
  the same algorithm as `source_trees`. A changed digest warns and continues;
  a missing directory fails. The observed digest enters the action key and the
  delivery manifest. An unchanged digest allows a cache hit; a change selects a
  new action and incremental-workspace family. With a previous cached
  observation, returning to the baseline also warns. Entries include names, file
  contents, modes and symlink targets, but symlinks are not followed, so changes
  within a linked directory are not detected.

With caching enabled, tree pins on POSIX use `.bk-cache/tree-digests` to reuse
individual file digests across builds. Every check still walks the whole tree
and reads directory entries and symlink targets. A file is rehashed if its
device, inode, mode, size, modification time or change time differs; a timestamp
change alone does not change the tree digest when the bytes and modes are the
same. This optimization relies on the filesystem reporting those metadata changes
reliably; metadata-preserving changes or an untrusted sidecar can produce a stale
digest. `--cache=off` and `bk check inputs` hash the complete tree without the
sidecar; non-POSIX builds also hash it fully. The sidecar is not used when its
cache directory lies within the input tree.

The default when `pin` is absent is **legacy behavior**, with one notice per
check or build: existing SHA-256 pins, including ordinary directory tree pins,
remain enforced; existing live source inputs remain live and content-keyed.
Legacy profile inventories retain their file-size requirements for content
pins, and the inventory itself must be content-pinned. An external-input
provenance exemption always requires a content pin. Pin levels also apply to
individual files in legacy profile inventories.

Version pins, directory markers and warning-only tree pins do not establish
byte-for-byte reproducibility across hosts. A previously verified baseline is
tied to its specific environment; a changed host or an undetected directory
change requires new validation. Declared inputs and version strings do not
prove input closure.

An independently supplied file may declare `"origin": "external-input"` and
`"provenance": {"source": "...", "generation": "...", "irreproducible": "..."}`.
All three provenance values must be nonempty strings, the field names must match
exactly, and the file's required SHA-256 pin must match its actual bytes.
The optional node `kind` must be `external`; `legacy` cannot use the exemption.
Only that declaration is exempt from the `out/<name>` history classification;
an unmarked declaration of the same file remains historical. These fields also
apply to files in legacy profile inventories, which still require `bytes`.
Missing or malformed metadata, a missing file or a mismatched pin fails the check.
The provenance is a declaration, not proof of its truth, input isolation or
reproducibility; the file is not copied or moved by this mechanism.
If an old build output is marked external with false provenance, a matching
hash proves only that its contents are unchanged, not that it was produced independently.

A profile may define `source_trees` as a mapping from names to
`{"path": "...", "sha256": "..."}`; the SHA-256 is optional for a live
source tree. A pinned source tree may add `"pin": "content"` to make its
existing whole-tree check explicit. Node inputs `{"tree": "name"}` and
`{"tree": "name", "path": "relative/file"}` refer to the whole tree and one
contained file or directory respectively. A tree pin, when present, is
enforced once even for a relative reference; relative inputs contribute their
own content digest to the action key. Tree references cannot escape their root.
For each referenced tree, the node receives `BK_SOURCE_TREE_NAME` with the
resolved root (`name` uppercased, `-` replaced by `_`); names that would collide
are rejected. Recipes must use this path rather than a separate hardcoded root.

Node profiles now run in a clean environment instead of inheriting the host.
The defaults are `TZ=UTC`, `SOURCE_DATE_EPOCH=0`, `LC_ALL=C`,
`PYTHONHASHSEED=0`, a fixed system `PATH`, and private `HOME` and `TMPDIR`
directories beneath the work root. This changes the behavior and invalidates
the node cache of existing node profiles that relied on host environment
variables. Legacy fixture profiles retain their previous execution behavior.
`bk build --environment FILE` accepts a JSON object with optional `env` string
values and `safe_directories` arrays keyed by node name (or `*` for every
node). Paths may use `{root}` and `{out}`. `HOME` and `TMPDIR` must be absolute.
Git system configuration is disabled and buildkit supplies a generated global
configuration listing the profile root, every declared source tree (with its
`.git` directory when present), declared Git repository inputs, and these
explicit safe directories; repositories that are not declared remain rejected.
The complete resulting environment and Git config
contents are included in the action key by default. Nodes may opt into
`"relocatable": true` only when their outputs are independent of private work,
default `HOME`, `TMPDIR`, and Git config paths. For these nodes the key replaces
those paths with logical names, including `{out}`-dependent safe directories;
execution still receives real paths. This is a recipe contract, not sandboxing:
scripts must normalize any recorded paths and compiler output. Explicit `HOME`
and `TMPDIR` values remain literal inputs to the key. `--work-root DIR` selects
the node work root, and `--cache-root DIR` selects the cache root (defaulting to
`.bk-cache/` in the working directory). The JSON file is a build invocation option, not a profile
field.

An explicitly relocatable node may set `"incremental_tree": "name"` when it
declares that entire source tree as an input. On a cache miss, buildkit supplies
`BK_INCREMENTAL_SOURCE` and its complete `BK_INCREMENTAL_DIGEST`. With caching
enabled, `BK_INCREMENTAL_WORKSPACE` identifies a persistent, node-specific
workspace whose identity includes all other action inputs. The recipe must
validate its own workspace state, synchronize the current tree, and prevent
failed or incomplete state from being reused. With `--cache=off` the workspace
variable is absent and the recipe must build cold. As with the cache and
delivery, this is a single-writer contract, not a concurrency protocol.

The last declared node is the default target; `--to` selects a partial target
and its ancestors, `--cache=off` disables cache reads and writes, and `--json`
emits machine-readable results. Node work directories, including failed runs,
remain under `.bk-work/`. Unless `--cache-root` is given, the working directory
owns `.bk-cache/`; it always owns the atomic `out/current/` delivery, whose files are named `node-index.bin`.
Rule: deleting any per-round output directory (`out/enuma-*`) must not affect builds; builds depend only on `.bk-cache`, `.bk-work`, and declared external inputs.
New-style cache hits are digest checked and corrupt entries are rebuilt; legacy
fixture cache hits still report corruption as an error. Delivery
uses a verified suite directory and an atomically replaced `out/current`
symlink. This is a single-writer mechanism; it is not an authentication or
concurrency protocol. Previous skeletons are retained under `archive/`.

For a kernel node, a profile may cache only the native and prelinked images
when those are the only downstream inputs. Object directories are then not
recoverable from a cache hit: a later relink or changed input requires the
recipe to rebuild its objects. This is an explicit space-versus-rebuild-time
choice, not evidence that the recipe's declared inputs are complete.
