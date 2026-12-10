import hashlib
import io
import json
import ntpath
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from bk import checks
from bk.cli import main
from bk.key import input_digest


class CheckTests(unittest.TestCase):
    def test_checks(self):
        for name in ("inputs", "delivery", "reuse", "cache"):
            with self.subTest(name=name):
                checks.run(name)

    def test_exit_codes(self):
        self.assertEqual(main(["check", "inputs", "--cache=empty", "--deny-history"]), 0)
        with patch("bk.cli.run", side_effect=checks.CheckFailure("failure")):
            self.assertEqual(main(["check", "delivery", "--fixture=two-rounds"]), 1)
        with self.assertRaises(SystemExit) as error:
            main(["check", "cache", "--cases=wrong"])
        self.assertEqual(error.exception.code, 2)

    def test_deny_history_controls_poisoned_round(self):
        for options, expected in (([], 1), (["--deny-history"], 2)):
            with self.subTest(options=options), patch(
                    "bk.checks.build", wraps=checks.build) as build:
                self.assertEqual(main(["check", "inputs", "--cache=empty"] + options), 0)
                self.assertEqual(build.call_count, expected)

    def reuse_fixture(self, tmp):
        root = Path(tmp)
        shutil.copytree(checks.ROOT / "bk", root / "bk",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copytree(checks.FIXTURES, root / "fixtures",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        return root, root / "fixtures" / "profiles"

    def test_reuse_runs_distinct_board_glue_with_board_patches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, profiles = self.reuse_fixture(tmp)
            board_a, board_b = profiles / "boardA", profiles / "boardB"
            (board_a / "board.inc").write_text("board A\n")
            (board_b / "board.patch").write_text("board B\n")
            (board_b / "another_glue.py").write_text("value = 'board B'\n")
            for source in board_a.glob("*.txt"):
                shutil.copyfile(source, board_b / source.name)
            self.assertNotEqual((board_a / "glue.py").read_bytes(),
                                (board_b / "glue.py").read_bytes())
            with patch.object(checks, "ROOT", root), patch.object(checks, "PROFILES", profiles), \
                    patch("bk.checks.build", wraps=checks.build) as build:
                checks.reuse()
            self.assertEqual([call.args[1] for call in build.call_args_list],
                             [board_a / "glue.py", board_b / "glue.py"])

    def test_reuse_rejects_pin_or_mechanism_changes(self):
        for change in ("pin", "modified", "added", "deleted"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root, profiles = self.reuse_fixture(tmp)
                if change == "pin":
                    profile = profiles / "boardB" / "reuse.json"
                    config = json.loads(profile.read_text())
                    config["mechanism_pin"] = "0" * 64
                    profile.write_text(json.dumps(config))
                elif change == "modified":
                    (root / "bk" / "pipeline.py").write_text("modified")
                elif change == "added":
                    (root / "bk" / "extra.inc").write_text("new shared source")
                else:
                    (root / "bk" / "pipeline.py").unlink()
                with patch.object(checks, "ROOT", root), patch.object(checks, "PROFILES", profiles):
                    with self.assertRaisesRegex(checks.CheckFailure, "pin mismatch"):
                        checks.reuse()

    def test_reuse_rejects_copied_mechanism(self):
        for kind in ("directory", "file"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root, profiles = self.reuse_fixture(tmp)
                board = profiles / "boardA"
                if kind == "directory":
                    copied = board / "vendor" / "renamed"
                    shutil.copytree(root / "bk", copied)
                    for path in copied.glob("*.py"):
                        path.write_bytes(path.read_bytes() + b"\n# modified\n")
                else:
                    shutil.copyfile(root / "bk" / "pipeline.py", board / "copied.py")
                with patch.object(checks, "ROOT", root), patch.object(checks, "PROFILES", profiles):
                    with self.assertRaisesRegex(checks.CheckFailure, "copies mechanism"):
                        checks.reuse()

    def test_reuse_rejects_other_board_inputs_and_glue(self):
        for field in ("input", "glue"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                root, profiles = self.reuse_fixture(tmp)
                profile = profiles / "boardB" / "reuse.json"
                config = json.loads(profile.read_text())
                if field == "input":
                    config["inputs"]["prepare"] = "../boardA/prepare.txt"
                else:
                    config["glue"] = "../boardA/glue.py"
                profile.write_text(json.dumps(config))
                with patch.object(checks, "ROOT", root), patch.object(checks, "PROFILES", profiles):
                    with self.assertRaisesRegex(checks.CheckFailure, "borrows assets"):
                        checks.reuse()

    def test_reuse_rejects_mechanism_change_during_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, profiles = self.reuse_fixture(tmp)
            original_build = checks.build

            def change_mechanism(*args, **kwargs):
                result = original_build(*args, **kwargs)
                (root / "bk" / "pipeline.py").write_text("modified")
                return result

            with patch.object(checks, "ROOT", root), patch.object(checks, "PROFILES", profiles), \
                    patch("bk.checks.build", side_effect=change_mechanism):
                with self.assertRaisesRegex(checks.CheckFailure, "shared code changed"):
                    checks.reuse()

    def test_profile_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "out" / "old").mkdir(parents=True)
            source = root / "out" / "old" / "input"
            source.write_bytes(b"good")
            item = {"path": "out/old/input", "bytes": 4,
                    "sha256": hashlib.sha256(b"good").hexdigest()}
            inventory = root / "inventory.json"
            inventory.write_text(json.dumps({"inputs": [item]}), encoding="utf-8")
            data = inventory.read_bytes()
            profile = root / "profile.json"
            config = {"root": ".", "inputs": [
                {"inventory": "inventory.json", "bytes": len(data),
                 "sha256": hashlib.sha256(data).hexdigest()}, item]}
            profile.write_text(json.dumps(config), encoding="utf-8")

            def run(*options):
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile), *options])
                return result, output.getvalue()

            result, output = run("--cache=empty")
            self.assertEqual(result, 0)
            self.assertIn("2 unique files, 0 failures, 1 historical dependencies", output)
            self.assertEqual(run("--deny-history")[0], 1)
            source.write_bytes(b"evil")
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("mismatch: out/old/input", output)
            source.unlink()
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("missing file: out/old/input", output)

    def test_profile_inventory_pin_and_current(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "out" / "current").mkdir(parents=True)
            (root / "out" / "current" / "file").write_bytes(b"x")
            item = {"path": "out/current/file", "bytes": 1,
                    "sha256": hashlib.sha256(b"x").hexdigest()}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"root": ".", "inputs": [item]}))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile),
                                       "--deny-history"]), 0)
            (root / "inventory.json").write_text(json.dumps({"inputs": [item]}))
            profile.write_text(json.dumps({"root": ".", "inputs": [
                {"inventory": "inventory.json", "bytes": 0, "sha256": "0" * 64}]}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 1)
            self.assertNotIn("OK out/current/file", output.getvalue())

    def test_external_input_requires_declaration_hash_and_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "out" / "old" / "input"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"good")
            profile = root / "profile.json"
            provenance = {"source": "external image", "generation": "VM",
                          "irreproducible": "VM state is not a declared input"}
            item = {"path": "out/old/input", "sha256": hashlib.sha256(b"good").hexdigest(),
                    "origin": "external-input", "provenance": provenance}
            cases = [
                ("declared", item, 0),
                ("undeclared", {k: v for k, v in item.items()
                                if k not in ("origin", "provenance")}, 1),
                ("mismatch", {**item, "sha256": "0" * 64}, 1),
                ("missing-hash", {k: v for k, v in item.items() if k != "sha256"}, 1),
                ("empty-provenance", {**item, "provenance": {}}, 1),
                ("whitespace-provenance", {**item, "provenance": {
                    **provenance, "source": "  "}}, 1),
                ("misspelled-provenance", {**item, "provenance": {
                    "source": "image", "generation": "VM", "irreproducable": "VM state"}}, 1),
                ("misspelled-origin", {**item, "origin": "external-inpt"}, 1),
                ("misspelled-origin-field", {**{k: v for k, v in item.items() if k != "origin"},
                                             "orign": "external-input"}, 1),
                ("legacy-kind", {**item, "kind": "legacy"}, 1),
                ("null-kind", {**item, "kind": None}, 1),
            ]
            for style in ("node", "inventory"):
                for label, candidate, expected in cases:
                    with self.subTest(style=style, case=label):
                        if style == "node":
                            config = {"nodes": {"payload": {"command": ["true"],
                                      "inputs": [candidate], "outputs": ["{out}/result"]}}}
                        else:
                            config = {"root": ".", "inputs": [{**candidate, "bytes": 4}]}
                        profile.write_text(json.dumps(config))
                        output = io.StringIO()
                        with redirect_stdout(output), redirect_stderr(output):
                            result = main(["check", "inputs", "--profile", str(profile),
                                           "--deny-history"])
                        self.assertEqual(result, expected, output.getvalue())
                        if label == "declared":
                            self.assertIn("EXTERNAL out/old/input", output.getvalue())
                            self.assertIn("0 historical dependencies", output.getvalue())
                        elif label in ("undeclared", "mismatch"):
                            self.assertIn("HISTORY out/old/input", output.getvalue())
                        if label not in ("declared", "undeclared"):
                            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                                self.assertEqual(main(["check", "inputs", "--profile",
                                                       str(profile)]), 1)

    def test_external_input_in_pinned_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "out" / "old" / "input"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"good")
            item = {"path": "out/old/input", "bytes": 4,
                    "sha256": hashlib.sha256(b"good").hexdigest(),
                    "origin": "external-input", "provenance": {
                        "source": "image", "generation": "VM", "irreproducible": "VM state"}}
            inventory = root / "inventory.json"
            inventory.write_text(json.dumps({"inputs": [item]}))
            data = inventory.read_bytes()
            profile = root / "profile.json"
            profile.write_text(json.dumps({"root": ".", "inputs": [{
                "inventory": "inventory.json", "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest()}]}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile),
                                       "--deny-history"]), 0)
            self.assertIn("2 unique files, 0 failures, 0 historical dependencies",
                          output.getvalue())
            source.write_bytes(b"evil")
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile),
                                       "--deny-history"]), 1)
            self.assertIn("HISTORY out/old/input", output.getvalue())
            self.assertIn("mismatch: out/old/input", output.getvalue())

    def test_external_input_does_not_exempt_unmarked_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "out" / "old" / "input"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"good")
            profile = root / "profile.json"
            item = {"path": "out/old/input", "sha256": hashlib.sha256(b"good").hexdigest(),
                    "origin": "external-input", "provenance": {
                        "source": "image", "generation": "VM", "irreproducible": "VM state"}}
            plain = {k: v for k, v in item.items() if k not in ("origin", "provenance")}
            for style in ("node", "inventory"):
                for items in ([item, plain], [plain, item]):
                    with self.subTest(style=style, first=items[0]):
                        if style == "node":
                            config = {"nodes": {"payload": {"command": ["true"],
                                      "inputs": items, "outputs": ["{out}/result"]}}}
                        else:
                            config = {"root": ".", "inputs": [{**entry, "bytes": 4}
                                                              for entry in items]}
                        profile.write_text(json.dumps(config))
                        output = io.StringIO()
                        with redirect_stdout(output), redirect_stderr(output):
                            result = main(["check", "inputs", "--profile", str(profile),
                                           "--deny-history"])
                        self.assertEqual(result, 1, output.getvalue())
                        self.assertIn("1 historical dependencies", output.getvalue())

    def test_history_checks_declared_and_resolved_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = root / "out" / "old"
            safe = root / "safe"
            (old / "nested").mkdir(parents=True)
            safe.mkdir()
            (old / "input").write_bytes(b"good")
            (safe / "input").write_bytes(b"good")
            (root / "input").write_bytes(b"evil")
            try:
                (root / "alias").symlink_to(old, target_is_directory=True)
                (root / "nested-alias").symlink_to(old / "nested", target_is_directory=True)
                (root / "out" / "current").symlink_to(old, target_is_directory=True)
                (old / "from-safe").symlink_to(safe, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlinks unavailable: {exc}")

            profile = root / "profile.json"
            paths = ("alias/input", "nested-alias/../input", "out/current/input",
                     "out/old/from-safe/input", "out/old/../../safe/input")
            provenance = {"source": "image", "generation": "VM", "irreproducible": "VM state"}
            for style in ("node", "inventory"):
                for name in paths:
                    for external in (False, True):
                        with self.subTest(style=style, path=name, external=external):
                            resolved = (root / name).resolve()
                            historical = (name != "nested-alias/../input"
                                          or resolved == (old / "input").resolve())
                            item = {"path": name,
                                    "sha256": hashlib.sha256(resolved.read_bytes()).hexdigest()}
                            if external:
                                item.update(origin="external-input", provenance=provenance)
                            if style == "node":
                                config = {"nodes": {"payload": {"command": ["true"],
                                          "inputs": [item], "outputs": ["{out}/result"]}}}
                            else:
                                config = {"root": ".", "inputs": [{**item, "bytes": 4}]}
                            profile.write_text(json.dumps(config))
                            output = io.StringIO()
                            with redirect_stdout(output), redirect_stderr(output):
                                result = main(["check", "inputs", "--profile", str(profile),
                                               "--deny-history"])
                            self.assertEqual(result, 1 if historical and not external else 0,
                                             output.getvalue())
                            if external:
                                self.assertIn("EXTERNAL " + name, output.getvalue())
                            elif historical:
                                self.assertIn("HISTORY " + name, output.getvalue())
                            else:
                                self.assertNotIn("HISTORY ", output.getvalue())
                            self.assertIn("OK " + name, output.getvalue())
            config = {"source_trees": {"xnu": {"path": "out/old/from-safe"}},
                      "nodes": {"headers": {"command": ["true"],
                                "inputs": [{"tree": "xnu", "path": "input"}],
                                "outputs": ["{out}/result"]}}}
            profile.write_text(json.dumps(config))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = main(["check", "inputs", "--profile", str(profile), "--deny-history"])
            self.assertEqual(result, 1, output.getvalue())
            self.assertIn("1 historical dependencies", output.getvalue())

            external = {"path": "alias/input", "sha256": hashlib.sha256(b"good").hexdigest(),
                        "origin": "external-input", "provenance": provenance}
            plain = {"path": "out/old/input", "sha256": external["sha256"]}
            for style in ("node", "inventory"):
                for items in ([external, plain], [plain, external]):
                    with self.subTest(style=style, first=items[0]["path"]):
                        if style == "node":
                            config = {"nodes": {"payload": {"command": ["true"],
                                      "inputs": items, "outputs": ["{out}/result"]}}}
                        else:
                            config = {"root": ".", "inputs": [{**item, "bytes": 4}
                                                              for item in items]}
                        profile.write_text(json.dumps(config))
                        output = io.StringIO()
                        with redirect_stdout(output), redirect_stderr(output):
                            result = main(["check", "inputs", "--profile", str(profile),
                                           "--deny-history"])
                        self.assertEqual(result, 1, output.getvalue())
                        self.assertIn("1 unique files, 0 failures, 1 historical dependencies",
                                      output.getvalue())

    def test_history_uses_platform_case_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for directory in ("OLD", "CURRENT"):
                source = root / "OUT" / directory / "input"
                source.parent.mkdir(parents=True)
                source.write_bytes(b"good")
            profile = root / "profile.json"
            windows_normcase = ntpath.normcase
            for style in ("node", "inventory"):
                for directory, expected in (("OLD", 1), ("CURRENT", 0)):
                    with self.subTest(style=style, directory=directory):
                        item = {"path": f"OUT/{directory}/input",
                                "sha256": hashlib.sha256(b"good").hexdigest()}
                        if style == "node":
                            config = {"nodes": {"payload": {"command": ["true"],
                                      "inputs": [item], "outputs": ["{out}/result"]}}}
                        else:
                            config = {"root": ".", "inputs": [{**item, "bytes": 4}]}
                        profile.write_text(json.dumps(config))
                        output = io.StringIO()
                        with patch("bk.checks.os.path.normcase", new=windows_normcase), \
                                redirect_stdout(output), redirect_stderr(output):
                            result = main(["check", "inputs", "--profile", str(profile),
                                           "--deny-history"])
                        self.assertEqual(result, expected, output.getvalue())
                        self.assertIn(f"{expected} historical dependencies", output.getvalue())
            if os.name != "nt":
                self.assertFalse(checks.historical_path(root / "OUT" / "OLD" / "input"))

    def test_external_input_must_be_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "out" / "old" / "directory"
            source.mkdir(parents=True)
            item = {"path": "out/old/directory", "sha256": input_digest(source),
                    "origin": "external-input", "provenance": {
                        "source": "image", "generation": "VM", "irreproducible": "VM state"}}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"payload": {"command": ["true"],
                              "inputs": [item], "outputs": ["{out}/result"]}}}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = main(["check", "inputs", "--profile", str(profile), "--deny-history"])
            self.assertEqual(result, 1)
            self.assertIn("HISTORY out/old/directory", output.getvalue())
            self.assertIn("external input is not a file", output.getvalue())

    def test_node_kinds_deny_legacy_and_deduplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / ".cache" / "sources" / "header"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"legacy")
            item = {"path": ".cache/sources/header", "kind": "legacy",
                    "sha256": hashlib.sha256(b"legacy").hexdigest()}
            node = {"command": ["true"], "inputs": [item, dict(item)],
                    "outputs": ["{out}/result"]}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"headers": node}}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile),
                                       "--deny-history"]), 1)
            self.assertEqual(output.getvalue().count("HISTORY "), 1)
            self.assertIn("1 unique files, 0 failures, 1 historical dependencies",
                          output.getvalue())
            item["kind"] = "unknown"
            node["inputs"] = [item]
            profile.write_text(json.dumps({"nodes": {"headers": node}}))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 1)

            node["inputs"] = [{"node": "headers", "kind": "legacy"}]
            profile.write_text(json.dumps({"nodes": {"headers": node}}))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 1)

    def test_node_directory_digest_catches_changed_and_added_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "one").write_text("first")
            item = {"path": "source", "kind": "source", "sha256": input_digest(source)}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"headers": {
                "command": ["true"], "inputs": [item], "outputs": ["{out}/result"]}}}))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 0)
                (source / "one").write_text("changed")
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 1)
                (source / "one").write_text("first")
                (source / "two").write_text("added")
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 1)

    def test_source_tree_pin_is_checked_for_relative_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "one").write_text("one")
            (source / "two").write_text("two")
            config = {"source_trees": {"xnu": {"path": "source",
                                                "sha256": input_digest(source)}},
                      "nodes": {"one": {"command": ["true"],
                                        "inputs": [{"tree": "xnu", "path": "one"}],
                                        "outputs": ["{out}/result"]}}}
            profile = root / "profile.json"
            profile.write_text(json.dumps(config))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 0)
                (source / "two").write_text("changed")
                self.assertEqual(main(["check", "inputs", "--profile", str(profile)]), 1)

    def test_unpinned_inputs_require_source_kind_and_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.write_text("first")
            item = {"path": "source", "kind": "source"}
            node = {"command": ["true"], "inputs": [item],
                    "outputs": ["{out}/result"]}
            profile = root / "profile.json"

            def run():
                profile.write_text(json.dumps({"nodes": {"definition": node}}))
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    return main(["check", "inputs", "--profile", str(profile)])

            self.assertEqual(run(), 0)
            source.write_text("changed")
            self.assertEqual(run(), 0)
            item["kind"] = "patched-source"
            self.assertEqual(run(), 0)
            item["kind"] = "external"
            self.assertEqual(run(), 1)
            item["kind"] = "source"
            source.unlink()
            self.assertEqual(run(), 1)

    @unittest.skipIf(os.name == "nt", "requires executable shell scripts")
    def test_version_tool_warns_on_change_and_rejects_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "driver"
            tool.write_text("#!/bin/sh\nprintf 'driver 1\\n'\n")
            tool.chmod(0o755)
            item = {"path": "driver", "pin": "version", "version": "driver 1"}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [item], "outputs": ["{out}/result"]}}}))

            def run():
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("WARNING", output)
            tool.write_text("#!/bin/sh\nprintf 'driver 2\\n'\n")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING tool version mismatch", output)
            tool.chmod(0o644)
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING file version unavailable", output)
            tool.unlink()
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("missing input", output)

    @unittest.skipIf(os.name == "nt", "requires Unix file modes")
    def test_version_nonexecutable_file_warns_and_checks_optional_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            library = root / "libexample.so.1"
            library.write_bytes(b"library1")
            library.chmod(0o644)
            item = {"path": library.name, "pin": "version", "version": "example 1",
                    "bytes": 8, "resolved_path": str(library)}
            profile = root / "profile.json"

            def run(style):
                config = ({"nodes": {"one": {"command": ["true"], "inputs": [item],
                                              "outputs": ["{out}/result"]}}}
                          if style == "node" else {"root": ".", "inputs": [item]})
                profile.write_text(json.dumps(config))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output), \
                        patch("bk.nodes.subprocess.run", side_effect=AssertionError("file executed")):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            for style in ("node", "inventory"):
                with self.subTest(style=style):
                    library.write_bytes(b"library1")
                    result, output = run(style)
                    self.assertEqual(result, 0, output)
                    self.assertIn("WARNING file version unavailable", output)
                    self.assertIn("bytes=8", output)
                    self.assertNotIn("file size mismatch", output)
                    library.write_bytes(b"library2")
                    result, output = run(style)
                    self.assertEqual(result, 0, output)
                    self.assertIn("WARNING file version unavailable", output)
                    library.write_bytes(b"changed size")
                    result, output = run(style)
                    self.assertEqual(result, 0, output)
                    self.assertIn("WARNING file size mismatch", output)
                    self.assertIn("12 != 8", output)
                    library.unlink()
                    result, output = run(style)
                    self.assertEqual(result, 1, output)
                    self.assertIn("missing input", output)

    @unittest.skipIf(os.name == "nt", "requires Unix file modes")
    def test_version_unexecutable_format_warns_without_rejecting_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            library = root / "libexample.so.1"
            library.write_bytes(b"not an executable format")
            library.chmod(0o755)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [{"path": library.name, "pin": "version", "version": "1"}],
                "outputs": ["{out}/result"]}}}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = main(["check", "inputs", "--profile", str(profile)])
            self.assertEqual(result, 0, output.getvalue())
            self.assertIn("WARNING file version unavailable", output.getvalue())

    @unittest.skipIf(os.name == "nt", "requires Unix file modes")
    def test_version_tool_nonzero_timeout_and_missing_interpreter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "driver"
            tool.write_text("#!/bin/sh\nprintf 'driver 1\\n'\n")
            tool.chmod(0o755)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [{"path": "driver", "pin": "version", "version": "driver 1"}],
                "outputs": ["{out}/result"]}}}))
            cases = ((subprocess.CompletedProcess(["driver"], 1, "driver 1\n", ""),
                      None, 0, "WARNING tool version mismatch"),
                     (None, subprocess.TimeoutExpired("driver", 5), 0,
                      "WARNING tool version timed out"),
                     (None, FileNotFoundError(2, "missing interpreter"), 1,
                      "tool is not executable"))
            for completed, error, expected, message in cases:
                with self.subTest(message=message):
                    output = io.StringIO()
                    with redirect_stdout(output), redirect_stderr(output), \
                            patch("bk.nodes.subprocess.run", return_value=completed,
                                  side_effect=error):
                        result = main(["check", "inputs", "--profile", str(profile)])
                    self.assertEqual(result, expected, output.getvalue())
                    self.assertIn(message, output.getvalue())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_version_pin_rejects_special_file_before_hashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.mkfifo(root / "pipe")
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [{"path": "pipe", "pin": "version"}],
                "outputs": ["{out}/result"]}}}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output), \
                    patch("bk.nodes.digest", side_effect=AssertionError("FIFO hashed")):
                result = main(["check", "inputs", "--profile", str(profile)])
            self.assertEqual(result, 1, output.getvalue())
            self.assertIn("version input is not a regular file", output.getvalue())

    def test_version_size_requires_nonnegative_integer_and_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "headers").mkdir()
            profile = root / "profile.json"
            for size in (-1, True, "8", 1.5, None):
                with self.subTest(size=size):
                    profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                        "inputs": [{"path": "headers", "pin": "version", "bytes": size}],
                        "outputs": ["{out}/result"]}}}))
                    output = io.StringIO()
                    with redirect_stdout(output), redirect_stderr(output):
                        result = main(["check", "inputs", "--profile", str(profile)])
                    self.assertEqual(result, 1, output.getvalue())
                    self.assertIn("invalid version pin size", output.getvalue())
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [{"path": "headers", "pin": "version", "bytes": 0}],
                "outputs": ["{out}/result"]}}}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = main(["check", "inputs", "--profile", str(profile)])
            self.assertEqual(result, 1, output.getvalue())
            self.assertIn("directory cannot specify", output.getvalue())

    def test_version_directory_marker_and_content_directory_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            marker = directory / "VERSION"
            marker.write_text("one")
            item = {"path": "headers", "pin": "version",
                    "marker": {"path": "VERSION", "sha256": hashlib.sha256(b"one").hexdigest()}}
            profile = root / "profile.json"
            node = {"command": ["true"], "inputs": [item], "outputs": ["{out}/result"]}

            def run():
                profile.write_text(json.dumps({"nodes": {"one": node}}))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output), \
                        patch("bk.checks.input_digest", side_effect=AssertionError("tree hashed")):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("WARNING", output)
            marker.write_text("two")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING directory marker mismatch", output)
            marker.unlink()
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING directory marker mismatch", output)
            node["inputs"] = [{"path": "headers", "pin": "content", "sha256": "0" * 64}]
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("content pin is not supported for directories", output)
            node["inputs"] = [{"path": "missing", "pin": "version"}]
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("missing input", output)

    def test_tree_pin_checks_tree_changes_and_requires_a_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            nested = directory / "nested"
            nested.mkdir()
            header = nested / "header"
            header.write_text("one")
            baseline = input_digest(directory)
            item = {"path": "headers", "pin": "tree", "sha256": baseline}
            profile = root / "profile.json"
            node = {"command": ["true"], "inputs": [item], "outputs": ["{out}/result"]}

            def run():
                profile.write_text(json.dumps({"nodes": {"one": node}}))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("WARNING", output)
            header.write_text("two")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING directory tree mismatch: headers:", output)
            self.assertIn(input_digest(directory), output)
            self.assertIn(baseline, output)
            header.write_text("one")
            (nested / "extra").write_text("extra")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING directory tree mismatch", output)

            node["inputs"] = [item, {**item, "sha256": "0" * 64}]
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertEqual(output.count("WARNING directory tree mismatch"), 2)
            node["inputs"] = [{"path": "missing", "pin": "tree", "sha256": baseline}]
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("missing input: missing", output)
            node["inputs"] = [{"path": "headers/nested/header", "pin": "tree",
                               "sha256": baseline}]
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("tree input is not a directory", output)
            for invalid in ({"path": "headers", "pin": "tree"},
                            {"path": "headers", "pin": "tree", "sha256": "invalid"},
                            {**item, "version": "1.0"},
                            {**item, "marker": {"path": "header", "sha256": baseline}}):
                with self.subTest(invalid=invalid):
                    node["inputs"] = [invalid]
                    result, output = run()
                    self.assertEqual(result, 1, output)
                    self.assertIn("invalid tree pin", output)

    def test_tree_pin_in_legacy_input_list_and_inventory_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            (directory / "header").write_text("one")
            item = {"path": "headers", "pin": "tree", "sha256": input_digest(directory)}
            profile = root / "profile.json"

            def run(entry):
                profile.write_text(json.dumps({"root": ".", "inputs": [entry]}))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run(item)
            self.assertEqual(result, 0, output)
            (directory / "header").write_text("two")
            result, output = run(item)
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING directory tree mismatch", output)
            result, output = run({"inventory": "inventory.json", "pin": "tree",
                                  "sha256": "0" * 64})
            self.assertEqual(result, 1, output)
            self.assertIn("inventory must be content pinned", output)

    @unittest.skipIf(os.name == "nt", "requires Unix file modes and symlinks")
    def test_tree_pin_tracks_modes_and_symlink_targets_without_following(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            header = directory / "header"
            header.write_text("one")
            target = root / "target"
            target.write_text("outside")
            link = directory / "link"
            link.symlink_to(target)
            baseline = input_digest(directory)
            item = {"path": "headers", "pin": "tree", "sha256": baseline}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [item], "outputs": ["{out}/result"]}}}))

            def run():
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                self.assertEqual(result, 0, output.getvalue())
                return output.getvalue()

            target.write_text("changed outside")
            self.assertNotIn("WARNING", run())
            header.chmod(header.stat().st_mode ^ 0o100)
            self.assertIn("WARNING directory tree mismatch", run())
            header.chmod(header.stat().st_mode ^ 0o100)
            link.unlink()
            link.symlink_to(root / "different-target")
            self.assertIn("WARNING directory tree mismatch", run())

    @unittest.skipIf(os.name == "nt", "requires executable shell scripts")
    def test_multiline_tool_version_uses_first_dotted_version_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "llvm-cxxfilt"
            tool.write_text("#!/bin/sh\nprintf '/usr/lib/llvm-14/bin/llvm-cxxfilt\\n"
                            "Ubuntu LLVM version 14.0.0\\nmore information\\n'\n")
            tool.chmod(0o755)
            item = {"path": "llvm-cxxfilt", "pin": "version",
                    "version": "Ubuntu LLVM version 14.0.0"}
            profile = root / "profile.json"

            def run():
                profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                    "inputs": [item], "outputs": ["{out}/result"]}}}))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("WARNING", output)
            tool.write_text("#!/bin/sh\nprintf '%s\\n' 'C:\\llvm\\14.0\\llvm-cxxfilt' "
                            "'Ubuntu LLVM version 14.0.0'\n")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("WARNING", output)
            tool.write_text("#!/bin/sh\nprintf '/usr/lib/llvm-15/bin/llvm-cxxfilt\\n"
                            "Ubuntu LLVM version 15.0.0\\nUbuntu LLVM version 14.0.0\\n'\n")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING tool version mismatch", output)
            self.assertIn("Ubuntu LLVM version 15.0.0", output)
            tool.write_text("#!/bin/sh\nprintf '/usr/lib/llvm-14/bin/llvm-cxxfilt\\n"
                            "Ubuntu LLVM version 14.0.0\\n' >&2\n")
            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("WARNING", output)

    def test_content_source_tree_and_legacy_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "one").write_text("first")
            sha = input_digest(source)
            config = {"source_trees": {"xnu": {"path": "source", "pin": "content",
                                                 "sha256": sha}},
                      "nodes": {"one": {"command": ["true"], "inputs": [{"tree": "xnu"}],
                                         "outputs": ["{out}/result"]}}}
            profile = root / "profile.json"

            def run():
                profile.write_text(json.dumps(config))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertNotIn("NOTE inputs without pin", output)
            (source / "one").write_text("changed")
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("source tree mismatch", output)
            config["source_trees"]["xnu"].pop("pin")
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("source tree mismatch", output)
            self.assertEqual(output.count("NOTE inputs without pin"), 1)

    def test_content_file_pin_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "clang"
            source.write_bytes(b"compiler one")
            item = {"path": "clang", "pin": "content",
                    "sha256": hashlib.sha256(b"compiler one").hexdigest()}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [item], "outputs": ["{out}/result"]}}}))

            def run():
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            source.write_bytes(b"compiler two")
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("input mismatch", output)
            source.unlink()
            self.assertEqual(run()[0], 1)

    def test_legacy_inventory_version_pin_and_invalid_combinations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            config = {"root": ".", "inputs": [{"path": os.sys.executable, "pin": "version",
                                                  "version": "different"}]}

            def run():
                profile.write_text(json.dumps(config))
                output = io.StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    result = main(["check", "inputs", "--profile", str(profile)])
                return result, output.getvalue()

            result, output = run()
            self.assertEqual(result, 0, output)
            self.assertIn("WARNING tool version mismatch", output)
            config["inputs"][0]["sha256"] = "0" * 64
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("invalid version pin", output)
            config["inputs"] = [{"inventory": "inventory.json", "pin": "version"}]
            result, output = run()
            self.assertEqual(result, 1)
            self.assertIn("inventory must be content pinned", output)

    @unittest.skipIf(os.name == "nt", "requires executable shell scripts and symlinks")
    def test_version_probe_uses_declared_path_and_warns_on_resolved_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "real-tool"
            tool.write_text("#!/bin/sh\nbasename \"$0\"\n")
            tool.chmod(0o755)
            (root / "driver").symlink_to(tool)
            item = {"path": "driver", "pin": "version", "version": "driver",
                    "resolved_path": str(root / "other")}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {"command": ["true"],
                "inputs": [item], "outputs": ["{out}/result"]}}}))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = main(["check", "inputs", "--profile", str(profile)])
            self.assertEqual(result, 0, output.getvalue())
            self.assertIn("WARNING resolved path mismatch", output.getvalue())
            self.assertNotIn("tool version mismatch", output.getvalue())

    def test_version_pin_cannot_exempt_historical_external_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            provenance = {"source": "image", "generation": "VM", "irreproducible": "VM state"}
            for style in ("node", "inventory"):
                for sha in (None, "0" * 64):
                    with self.subTest(style=style, sha=sha):
                        item = {"path": "out/old/driver", "pin": "version",
                                "origin": "external-input", "provenance": provenance}
                        if sha is not None:
                            item["sha256"] = sha
                        config = ({"nodes": {"one": {"command": ["true"], "inputs": [item],
                                                     "outputs": ["{out}/result"]}}}
                                  if style == "node" else {"root": ".", "inputs": [item]})
                        profile.write_text(json.dumps(config))
                        output = io.StringIO()
                        with redirect_stdout(output), redirect_stderr(output):
                            result = main(["check", "inputs", "--profile", str(profile),
                                           "--deny-history"])
                        self.assertEqual(result, 1, output.getvalue())
