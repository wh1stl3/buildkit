import hashlib
import io
import json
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
