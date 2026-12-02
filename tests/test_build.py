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


class BuildTests(unittest.TestCase):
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
