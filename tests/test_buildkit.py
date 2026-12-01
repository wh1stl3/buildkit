import copy
import hashlib
import json
import multiprocessing
import os
import tempfile
import unittest
from pathlib import Path

from buildkit.actionkey import action_key, canonical_bytes
from buildkit.cache import Cache, CacheError
from buildkit.cli import InputError, main as build
from buildkit.compare import compare_manifests, main as compare
from buildkit.manifest import read_manifest, validate_manifest, write_manifest
from buildkit.node import NodeResult

H = hashlib.sha256(b"hello").hexdigest()
KEY = "1" * 64


def manifest():
    return {"manifest_version": 1, "target": "test", "inputs": [],
            "toolchain": {"name": "tool", "version": "1", "sha256": H},
            "macros": [], "patches": [],
            "outputs": [{"path": "file", "sha256": H, "bytes": 5}],
            "nondeterministic": []}


def publish_process(root, source, barrier, result, macro=None):
    barrier.wait()
    try:
        value = manifest()
        if macro is not None:
            value["macros"] = [macro]
        Cache(root).publish(KEY, value, source)
        result.put("ok")
    except Exception as exc:
        result.put(type(exc).__name__)


class Target:
    toolchain = manifest()["toolchain"]
    macros = []
    patches = []

    def validate(self, options):
        return {}

    def key(self, inputs, options):
        return KEY

    def node(self, inputs, options, workdir):
        (workdir / "file").write_bytes(b"hello")
        return NodeResult(["file"])


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def test_manifest_roundtrip(self):
        write_manifest(self.root / "m", manifest())
        self.assertEqual(read_manifest(self.root / "m"), manifest())

    def test_manifest_missing(self):
        value = manifest()
        del value["inputs"]
        with self.assertRaises(ValueError):
            validate_manifest(value)

    def test_manifest_bad_sha(self):
        value = manifest()
        value["toolchain"]["sha256"] = "x" * 64
        with self.assertRaises(ValueError):
            validate_manifest(value)

    def test_manifest_bad_paths(self):
        for path in ("/absolute", "../up", "a/../b", "C:\\absolute"):
            with self.subTest(path=path):
                value = manifest()
                value["outputs"][0]["path"] = path
                with self.assertRaises(ValueError):
                    validate_manifest(value)

    def test_canonical(self):
        self.assertEqual(canonical_bytes({"z": "\n", "a": "é"}), b'{"a":"\xc3\xa9","z":"\\u000a"}')
        self.assertNotEqual(canonical_bytes("é"), canonical_bytes("e\u0301"))
        with self.assertRaises(ValueError):
            canonical_bytes(1.5)

    def test_keys(self):
        base = dict(node="n", target="t", recipe_version="1", inputs=[{"path": "a", "sha256": H}],
                    macros=["X=1"], patches=[{"path": "p", "sha256": H}],
                    upstream=[{"path": "u", "sha256": H}])
        key = action_key(**base)
        for field in ("inputs", "macros", "patches", "upstream"):
            changed = copy.deepcopy(base)
            changed[field].append("different")
            self.assertNotEqual(key, action_key(**changed))

    def prepare_cache(self):
        source = self.root / "source"
        source.mkdir()
        (source / "file").write_bytes(b"hello")
        return Cache(self.root / "cache"), source

    def test_cache_hit(self):
        cache, source = self.prepare_cache()
        cache.publish(KEY, manifest(), source)
        self.assertEqual(cache.lookup(KEY), manifest())
        self.assertIsNone(cache.lookup("2" * 64))
        dest = self.root / "dest"
        dest.mkdir()
        cache.materialize(cache.lookup(KEY), dest)
        self.assertEqual((dest / "file").read_bytes(), b"hello")

    def test_cache_corrupt(self):
        cache, source = self.prepare_cache()
        cache.publish(KEY, manifest(), source)
        (cache.root / "objects" / "sha256" / H).write_bytes(b"wrong")
        with self.assertRaises(CacheError):
            cache.lookup(KEY)

    def test_cache_conflict_and_no_overwrite(self):
        cache, source = self.prepare_cache()
        cache.publish(KEY, manifest(), source)
        changed = manifest()
        changed["macros"] = ["other"]
        with self.assertRaises(CacheError):
            cache.publish(KEY, changed, source)
        self.assertEqual(cache.lookup(KEY), manifest())
        self.assertEqual(len(list((cache.root / "staging").iterdir())), 2)

    def test_cache_two_processes(self):
        cache, source = self.prepare_cache()
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(2)
        result = context.Queue()
        workers = [context.Process(target=publish_process, args=(str(cache.root), str(source), barrier, result)) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(20)
            self.assertEqual(worker.exitcode, 0)
        self.assertEqual(sorted([result.get(timeout=2), result.get(timeout=2)]), ["ok", "ok"])
        self.assertEqual(cache.lookup(KEY), manifest())

    def test_cache_two_process_conflict(self):
        cache, source = self.prepare_cache()
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(2)
        result = context.Queue()
        workers = [context.Process(target=publish_process, args=(str(cache.root), str(source), barrier, result, str(i))) for i in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(20)
            self.assertEqual(worker.exitcode, 0)
        self.assertEqual(sorted([result.get(timeout=2), result.get(timeout=2)]), ["CacheError", "ok"])
        self.assertIn(cache.lookup(KEY)["macros"], [["0"], ["1"]])
        self.assertEqual(len(list((cache.root / "staging").iterdir())), 2)

    def test_cache_interrupted_staging_is_not_action(self):
        cache, source = self.prepare_cache()
        (source / "file").write_bytes(b"wrong")
        with self.assertRaises(CacheError):
            cache.publish(KEY, manifest(), source)
        self.assertIsNone(cache.lookup(KEY))

    def test_compare_verdicts(self):
        self.assertEqual(compare_manifests(manifest(), manifest())[0], "identical")
        changed = manifest()
        changed["macros"] = ["changed"]
        self.assertEqual(compare_manifests(manifest(), changed, ["macros"])[0], "different")

    def test_compare_cli_four_outcomes(self):
        left = self.root / "left"
        right = self.root / "right"
        left.mkdir()
        right.mkdir()
        for path in (left, right):
            (path / "file").write_bytes(b"hello")
            write_manifest(path / "manifest.json", manifest())
        args = ["--baseline", str(left / "manifest.json"), "--candidate", str(right / "manifest.json")]
        self.assertEqual(compare(args + ["--json", str(self.root / "same.json")]), 0)
        changed = manifest()
        changed["macros"] = ["X"]
        (right / "manifest.json").unlink()
        write_manifest(right / "manifest.json", changed)
        self.assertEqual(compare(args + ["--json", str(self.root / "diff.json")]), 2)
        self.assertEqual(compare(["--baseline", str(self.root / "missing"), "--candidate", str(right / "manifest.json"), "--json", str(self.root / "missing.json")]), 3)
        (right / "manifest.json").write_text("{", encoding="utf-8")
        self.assertEqual(compare(args + ["--json", str(self.root / "bad.json")]), 5)
        for name, verdict in (("same", "identical"), ("diff", "different"), ("missing", "error"), ("bad", "error")):
            self.assertEqual(json.loads((self.root / (name + ".json")).read_text())["verdict"], verdict)

    def test_cli_errors(self):
        previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        self.assertEqual(build(["--target", "missing"], {}), 3)
        self.assertEqual(build(["--target", "t", "--jobs", "0"], {"t": Target()}), 3)
        class Broken(Target):
            def node(self, inputs, options, workdir):
                raise RuntimeError("failed")
        self.assertEqual(build(["--target", "t", "--out", "out/one"], {"t": Broken()}), 5)
        cache = Cache(self.root / "out" / "build-cache")
        (cache.root / "actions" / KEY).mkdir(parents=True)
        self.assertEqual(build(["--target", "t", "--out", "out/two", "--cache", "on"], {"t": Target()}), 4)

    def test_cli_shadow_executes(self):
        previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        self.assertEqual(build(["--target", "t", "--out", "out/run", "--cache", "shadow"], {"t": Target()}), 0)
        event = json.loads((self.root / "out/run/build.log").read_text())
        self.assertEqual(list(event), ["ts", "node", "key", "hit", "reason"])
        self.assertFalse(event["hit"])
        self.assertFalse((self.root / "out/build-cache").exists())


if __name__ == "__main__":
    unittest.main()
