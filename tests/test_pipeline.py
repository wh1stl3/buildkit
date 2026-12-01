import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from buildkit.adapter import ToolSpec, version
from buildkit.cli import main
from buildkit.pipeline import Pipeline


SCRIPT = Path(__file__).parent / "fake_tools" / "fake_tool.py"
OUTPUTS = {"prepare": ["seed", "trust", "addon"],
           "definition": ["kernel", "prelink"], "payload": ["payload", "adt"],
           "bootimg": ["boot.img"], "firmware": ["firmware.fd"]}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.previous)
        self.tools = {
            name: ToolSpec(name, "cli",
                           [sys.executable, str(SCRIPT.resolve()), name, "{outdir}"],
                           version_probe=[sys.executable, str(SCRIPT.resolve()), "version"])
            for name in OUTPUTS
        }

    def pipeline(self, order=None):
        return Pipeline(workdir=self.root, tools=self.tools, outputs=OUTPUTS, adt="adt",
                        toolchain={"name": "fake", "version": "1", "sha256": "0" * 64},
                        order=order)

    def run_pipeline(self, output="out/run", cache="off", order=None):
        return main(["--target", "test", "--out", output, "--cache", cache],
                    {"test": self.pipeline(order)})

    def test_end_to_end(self):
        self.assertEqual(self.run_pipeline(cache="on"), 0)
        output = self.root / "out/run"
        manifest = json.loads((output / "manifest.json").read_text())
        self.assertEqual(set(manifest), {"manifest_version", "target", "inputs", "toolchain",
                                         "macros", "patches", "outputs", "nondeterministic"})
        self.assertEqual(manifest["nondeterministic"], ["adt.random-seed"])
        self.assertEqual({item["path"] for item in manifest["outputs"]},
                         {path for paths in OUTPUTS.values() for path in paths})
        adt = next(item for item in manifest["outputs"] if item["path"] == "adt")
        self.assertEqual(adt["sha256"], hashlib.sha256((output / "adt").read_bytes()).hexdigest())
        self.assertEqual((output / "fake-tools.log").read_text().splitlines(),
                         ["prepare", "definition", "payload", "firmware", "bootimg"])
        self.assertFalse((self.root / "out/build-cache").exists())

    def test_declared_order_and_manifest(self):
        order = ["prepare", "definition", "firmware", "payload", "bootimg"]
        self.assertEqual(self.run_pipeline(order=order), 0)
        output = self.root / "out/run"
        manifest = json.loads((output / "manifest.json").read_text())
        self.assertEqual((output / "fake-tools.log").read_text().splitlines(), order)
        self.assertEqual([item["path"] for item in manifest["outputs"]],
                         [path for name in order for path in OUTPUTS[name]])
        for item in manifest["outputs"]:
            data = (output / item["path"]).read_bytes()
            self.assertEqual((item["bytes"], item["sha256"]),
                             (len(data), hashlib.sha256(data).hexdigest()))
        self.assertEqual(manifest["nondeterministic"], ["adt.random-seed"])

    def test_order_changes_action_key_without_enabling_cache(self):
        other = self.pipeline(["prepare", "definition", "firmware", "payload", "bootimg"])
        default = self.pipeline()
        fields = {"node": "definition", "target": "test", "recipe_version": "1"}
        self.assertNotEqual(default.action_key(**fields), other.action_key(**fields))
        self.assertIsNone(default.key({}, None))
        self.assertIsNone(other.key({}, None))

    def test_invalid_order_fails_before_execution(self):
        orders = [
            ["prepare", "definition", "payload", "bootimg", "firmware"],
            ["prepare", "payload", "definition", "firmware", "bootimg"],
            ["prepare", "definition", "firmware", "payload", "payload"],
            ["prepare", "definition", "firmware", "bootimg"],
        ]
        for order in orders:
            with self.subTest(order=order):
                self.assertEqual(self.run_pipeline(order=order), 5)
                self.assertFalse((self.root / "out/run").exists())

    def test_missing_registration(self):
        del self.tools["payload"]
        self.assertEqual(self.run_pipeline(), 3)
        self.assertFalse((self.root / "out/run").exists())

    def test_failure_does_not_publish(self):
        self.tools["definition"].argv.append("--fail")
        self.assertEqual(self.run_pipeline(cache="on"), 5)
        self.assertFalse((self.root / "out/build-cache").exists())
        self.assertFalse((self.root / "out/run/manifest.json").exists())
        self.assertEqual((self.root / "out/run/fake-tools.log").read_text().splitlines(),
                         ["prepare", "definition"])

    def test_python_tool_and_version(self):
        def fake(ctx, **kwargs):
            for path in OUTPUTS["prepare"]:
                (ctx.outdir / path).write_text(path)
            return {"outputs": OUTPUTS["prepare"]}
        self.assertEqual(version(self.tools["prepare"], self.root), "fake-tool 1")
        self.tools["prepare"] = ToolSpec("prepare", "python", func=fake)
        self.assertEqual(self.run_pipeline(), 0)

    def test_missing_adt_output_fails(self):
        self.tools["payload"] = ToolSpec("payload", "python", func=lambda ctx: {"outputs": []})
        self.assertEqual(self.run_pipeline(), 5)


if __name__ == "__main__":
    unittest.main()
