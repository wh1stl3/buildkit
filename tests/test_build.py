import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bk.checks import PROFILES, ROOT
from bk.delivery import verify
from bk.key import digest
from bk.pipeline import build


class BuildTests(unittest.TestCase):
    def test_unpinned_source_rebuilds_only_affected_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "definition.json"
            source.write_text('{"format":"fixture-kernel-v1","payload":"first"}')
            other = root / "other"
            other.write_text("other")
            directory = root / "patches"
            directory.mkdir()
            (directory / "one.patch").write_text("first")
            tool = ROOT / "tests" / "fixtures" / "fake_tool.py"
            pin = lambda path: {"path": str(path), "sha256": digest(path)}
            nodes = {
                "other": {"command": [sys.executable, "-B", str(tool), "other",
                                      "{out}/result", str(other)],
                          "inputs": [pin(tool), pin(other)],
                          "outputs": ["{out}/result"]},
                "definition": {
                    "command": [sys.executable, "-B", str(tool), "definition",
                                "{out}/result", str(source), "{node:other}"],
                    "inputs": [pin(tool), {"path": str(source), "kind": "source"},
                               {"path": str(directory), "kind": "patched-source"},
                               {"node": "other", "kind": "generated"}],
                    "outputs": ["{out}/result"]},
            }
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-B", "-m", "bk", "build",
                       "--profile", str(profile), "--to=definition", "--json"]

            def run():
                result = subprocess.run(command, cwd=root, env=env, text=True,
                                        capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout), verify(root / "out" / "current")

            first, manifest = run()
            self.assertEqual(first["executed"], ["other", "definition"])
            self.assertEqual(first["reused"], [])
            inputs = {item["name"]: item["sha256"] for item in manifest["inputs"]}
            self.assertEqual(inputs["definition-1"], digest(source))
            warm, _ = run()
            self.assertEqual(warm["executed"], [])
            self.assertEqual(warm["reused"], ["other", "definition"])

            source.write_text('{"format":"fixture-kernel-v1","payload":"changed"}')
            changed, manifest = run()
            self.assertEqual(changed["executed"], ["definition"])
            self.assertEqual(changed["reused"], ["other"])
            inputs = {item["name"]: item["sha256"] for item in manifest["inputs"]}
            self.assertEqual(inputs["definition-1"], digest(source))
            (directory / "two.patch").write_text("second")
            changed, _ = run()
            self.assertEqual(changed["executed"], ["definition"])
            self.assertEqual(changed["reused"], ["other"])

            other.write_text("pinned input changed")
            failed = subprocess.run(command, cwd=root, env=env, text=True,
                                    capture_output=True)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("input mismatch for other", failed.stderr)

    def test_profile_nodes_build_cache_and_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            other = root / "other"
            source.write_text("first")
            other.write_text("other")
            tool = ROOT / "tests" / "fixtures" / "fake_tool.py"

            def file_input(path):
                return {"path": str(path), "sha256": digest(path)}

            def node(name, path, deps=()):
                return {"command": [sys.executable, "-B", str(tool), name,
                                    "{out}/result", str(path)]
                                   + ["{node:" + dep + "}" for dep in deps],
                        "inputs": [file_input(tool), file_input(path)]
                                  + [{"node": dep, "kind": "generated"} for dep in deps],
                        "outputs": ["{out}/result"], "cwd": "."}

            nodes = {"headers": node("headers", source),
                     "other": node("other", other),
                     "library": node("library", source, ("headers", "other")),
                     "downstream": node("downstream", other, ("library",))}
            profile = root / "profile.json"

            def save():
                profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")

            save()
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-B", "-m", "bk", "build",
                       "--profile", str(profile), "--to=library", "--json"]

            def run():
                return subprocess.run(command, cwd=root, env=env, text=True,
                                      capture_output=True)

            first = run()
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(json.loads(first.stdout)["executed"],
                             ["headers", "other", "library"])
            warm = run()
            self.assertEqual(warm.returncode, 0, warm.stderr)
            self.assertEqual(json.loads(warm.stdout)["executed"], [])
            nodes["headers"]["inputs"][1]["kind"] = "source"
            save()
            reclassified = run()
            self.assertEqual(reclassified.returncode, 0, reclassified.stderr)
            self.assertEqual(json.loads(reclassified.stdout)["executed"], ["headers", "library"])
            check = subprocess.run([sys.executable, "-B", "-m", "bk", "check",
                                    "inputs", "--profile", str(profile)],
                                   cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(check.returncode, 0, check.stderr)

            source.write_text("changed")
            nodes["headers"]["inputs"][1] = file_input(source)
            nodes["library"]["inputs"][1] = file_input(source)
            save()
            changed = run()
            self.assertEqual(changed.returncode, 0, changed.stderr)
            self.assertEqual(json.loads(changed.stdout)["executed"], ["headers", "library"])

            _, _, keys = build(profile, tool, root / "inspect", root / ".bk-cache",
                               to="library")
            entry = root / ".bk-cache" / "profile-nodes" / keys["library"]
            (entry / "0").write_text("corrupt")
            recovered = run()
            self.assertEqual(recovered.returncode, 0, recovered.stderr)
            self.assertEqual(json.loads(recovered.stdout)["executed"], ["library"])

            before = verify(root / "out" / "current")
            cache_before = {p.name for p in (root / ".bk-cache" / "profile-nodes").iterdir()}
            nodes["library"]["command"] = [sys.executable, "-c", "pass"]
            save()
            failed = run()
            self.assertEqual(failed.returncode, 1)
            self.assertIn("missing output for library", failed.stderr)
            self.assertEqual(verify(root / "out" / "current"), before)
            self.assertEqual(cache_before, {p.name for p in
                             (root / ".bk-cache" / "profile-nodes").iterdir()})
            self.assertTrue(list((root / ".bk-work").glob("build-*/library-*")))

    def test_build_incremental_partial_and_no_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile"
            shutil.copytree(PROFILES / "boardA", profile)
            env = {**os.environ, "PYTHONPATH": str(ROOT)}

            def run(*options):
                command = [sys.executable, "-B", "-m", "bk", "build",
                           "--profile", str(profile), "--json", *options]
                result = subprocess.run(command, cwd=root, env=env, text=True,
                                        capture_output=True, check=True)
                data = json.loads(result.stdout)
                manifest = verify(root / "out" / "current")
                self.assertEqual(Path(data["manifest"]), root / "out" / "current" / "manifest.json")
                self.assertEqual(data["partial"], manifest["partial"])
                return data, {x["name"]: x["sha256"] for x in manifest["outputs"]}

            first, initial = run()
            self.assertEqual(first["executed"], ["prepare", "definition", "payload", "firmware", "bootimg"])
            self.assertEqual(first["reused"], [])
            self.assertFalse(first["partial"])
            warm, hashes = run("--to=bootimg")
            self.assertEqual(warm["executed"], [])
            self.assertEqual(warm["reused"], first["executed"])
            self.assertEqual(initial, hashes)
            (profile / "definition.txt").write_text(
                '{"format":"fixture-kernel-v1","payload":"changed"}', encoding="utf-8")
            changed, hashes = run()
            self.assertEqual(changed["executed"], ["definition", "payload", "bootimg"])
            self.assertEqual(changed["reused"], ["prepare", "firmware"])
            cache_before = {p.relative_to(root / ".bk-cache"): digest(p)
                            for p in (root / ".bk-cache").rglob("*") if p.is_file()}
            clean, clean_hashes = run("--cache=off")
            self.assertEqual(clean["executed"], first["executed"])
            self.assertEqual(clean["reused"], [])
            self.assertEqual(clean_hashes, hashes)
            self.assertEqual(cache_before, {p.relative_to(root / ".bk-cache"): digest(p)
                             for p in (root / ".bk-cache").rglob("*") if p.is_file()})
            partial, _ = run("--to=payload")
            self.assertTrue(partial["partial"])
            self.assertEqual(partial["executed"], [])
            self.assertEqual(partial["reused"], ["prepare", "definition", "payload"])
            (profile / "firmware.txt").unlink()
            partial, _ = run("--to=payload")
            self.assertTrue(partial["partial"])

    def test_cache_off_ignores_corrupt_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile"
            shutil.copytree(PROFILES / "boardA", profile)
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-B", "-m", "bk", "build",
                       "--profile", str(profile), "--json"]
            first = subprocess.run(command, cwd=root, env=env, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            record = next((root / ".bk-cache").rglob("record.json"))
            record.write_text("corrupt", encoding="utf-8")
            before = verify(root / "out" / "current")
            failed = subprocess.run(command, cwd=root, env=env, capture_output=True)
            self.assertEqual(failed.returncode, 1)
            self.assertEqual(verify(root / "out" / "current"), before)
            clean = subprocess.run(command + ["--cache=off"], cwd=root, env=env,
                                   capture_output=True)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertEqual(json.loads(clean.stdout)["reused"], [])
            self.assertEqual(record.read_text(encoding="utf-8"), "corrupt")

    def test_exit_codes_and_preserve_delivery_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile"
            shutil.copytree(PROFILES / "boardA", profile)
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-B", "-m", "bk", "build",
                       "--profile", str(profile)]
            first = subprocess.run(command, cwd=root, env=env, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            before = verify(root / "out" / "current")
            (profile / "definition.txt").write_text("FAIL\n", encoding="utf-8")
            failed = subprocess.run(command, cwd=root, env=env, capture_output=True)
            self.assertEqual(failed.returncode, 1)
            self.assertEqual(verify(root / "out" / "current"), before)
            invalid = subprocess.run(command + ["--to=unknown"], cwd=root, env=env,
                                     capture_output=True)
            self.assertEqual(invalid.returncode, 2)
