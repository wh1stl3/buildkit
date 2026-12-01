import copy
import json
import tempfile
import unittest
from pathlib import Path

from buildkit.conformance import assert_key_parity, assert_manifest_comparable, main
from buildkit.lint_shared import lint_shared, main as lint_main


class SharedConstraintsTests(unittest.TestCase):
    def test_steps_are_clean(self):
        self.assertEqual(lint_shared(), [])

    def test_missing_steps_directory_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            self.assertIn("steps directory not found", lint_shared(missing)[0])
            self.assertEqual(lint_main([str(missing)]), 2)

    def test_rejects_board_branch_paths_and_environment(self):
        examples = [
            'if board == "enuma":\n    pass\n',
            'def build_enuma():\n    pass\n',
            'x = "/mnt/d/example"\n',
            'x = "D:\\\\example"\n',
            'x = "/root/example"\n',
            'import os\nx = os.environ["BOARD"]\n',
            'from os import getenv\n',
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "step.py"
            for source in examples:
                with self.subTest(source=source):
                    path.write_text(source, encoding="utf-8")
                    self.assertTrue(lint_shared(directory))

    def test_action_key_parity(self):
        a = {"node": "kernel", "target": "target", "recipe_version": "1",
             "inputs": [{"path": "input", "sha256": "0" * 64}]}
        assert_key_parity(a, copy.deepcopy(a))
        b = copy.deepcopy(a)
        b["inputs"][0]["sha256"] = "1" * 64
        with self.assertRaises(AssertionError):
            assert_key_parity(a, b)

    def test_manifest_comparability(self):
        manifest = {"manifest_version": 1, "target": "target", "inputs": [],
                    "toolchain": {"name": "cc", "version": "1", "sha256": "0" * 64},
                    "macros": [], "patches": [], "outputs": [], "nondeterministic": []}
        assert_manifest_comparable(manifest, copy.deepcopy(manifest))
        incomplete = copy.deepcopy(manifest)
        del incomplete["inputs"]
        with self.assertRaises(ValueError):
            assert_manifest_comparable(manifest, incomplete)
        different = copy.deepcopy(manifest)
        different["extra"] = "value"
        with self.assertRaises(AssertionError):
            assert_manifest_comparable(manifest, different)

    def test_conformance_cli(self):
        manifest = {"manifest_version": 1, "target": "target", "inputs": [],
                    "toolchain": {"name": "cc", "version": "1", "sha256": "0" * 64},
                    "macros": [], "patches": [], "outputs": [], "nondeterministic": []}
        with tempfile.TemporaryDirectory() as directory:
            left = Path(directory) / "left.json"
            right = Path(directory) / "right.json"
            left.write_text(json.dumps(manifest), encoding="utf-8")
            right.write_text(json.dumps(manifest), encoding="utf-8")
            args = ["--manifest", str(left), "--manifest", str(right)]
            self.assertEqual(main(args), 0)
            del manifest["inputs"]
            right.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(main(args), 2)


if __name__ == "__main__":
    unittest.main()
