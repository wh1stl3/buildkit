import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from bk.checks import PROFILES, ROOT
from bk.cli import main
from bk.delivery import verify
from bk.key import digest, input_digest
from bk.pipeline import build, logical_environment


class BuildTests(unittest.TestCase):
    def assert_external_nonfile_rejected(self, root, source, sha):
        profile = root / "profile.json"
        item = {"path": str(source), "sha256": sha, "origin": "external-input",
                "provenance": {"source": "image", "generation": "VM",
                               "irreproducible": "VM state"}}
        node = {"command": [sys.executable, "-c", "pass"], "inputs": [item],
                "outputs": ["{out}/result"]}
        with mock.patch("bk.nodes.digest", side_effect=AssertionError("external digest called")) as file_hash, \
                mock.patch("bk.checks.digest", side_effect=AssertionError("legacy digest called")) as legacy_hash, \
                mock.patch("bk.pipeline.input_digest", side_effect=AssertionError("build digest called")) as build_hash:
            for style in ("node", "inventory"):
                with self.subTest(style=style):
                    config = ({"nodes": {"payload": node}} if style == "node"
                              else {"root": ".", "inputs": [item]})
                    profile.write_text(json.dumps(config))
                    output = io.StringIO()
                    with redirect_stdout(output), redirect_stderr(output):
                        result = main(["check", "inputs", "--profile", str(profile)])
                    self.assertEqual(result, 1, output.getvalue())
                    self.assertIn("external input is not a file", output.getvalue())
            profile.write_text(json.dumps({"nodes": {"payload": node}}))
            with self.assertRaisesRegex(ValueError, "external input is not a file"):
                build(profile, "", root / "work", root / "cache", cache_enabled=False)
            file_hash.assert_not_called()
            legacy_hash.assert_not_called()
            build_hash.assert_not_called()

    def test_external_directory_rejected_before_hash_in_check_and_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "directory"
            source.mkdir()
            (source / "member").write_text("content")
            self.assert_external_nonfile_rejected(root, source, input_digest(source))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_external_fifo_rejected_before_hash_in_check_and_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "fifo"
            os.mkfifo(source)
            self.assert_external_nonfile_rejected(root, source, "0" * 64)

    def test_external_symlink_dotdot_build_uses_resolved_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "out" / "old"
            (source / "nested").mkdir(parents=True)
            (source / "input").write_bytes(b"good")
            (root / "input").write_bytes(b"evil")
            try:
                (root / "alias").symlink_to(source / "nested", target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlinks unavailable: {exc}")
            resolved = (root / "alias" / ".." / "input").resolve()
            if os.name != "nt":
                self.assertEqual(resolved, (source / "input").resolve())
            sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
            item = {"path": "alias/../input", "sha256": sha, "origin": "external-input",
                    "provenance": {"source": "image", "generation": "VM",
                                   "irreproducible": "VM state"}}
            node = {"command": [sys.executable, "-c",
                                "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                                "{out}/result"],
                    "inputs": [item], "outputs": ["{out}/result"]}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"payload": node}}))
            records = []
            result, executed, _ = build(profile, "", root / "work", root / "cache",
                                         cache_enabled=False, input_records=records)
            self.assertEqual(executed, ["payload"])
            self.assertEqual(result["payload"][0].read_text(), "ok")
            self.assertEqual(records, [{"name": "payload-0", "sha256": sha}])

    def test_logical_environment_path_boundaries(self):
        def normalized(work):
            out = work / "node"
            home = work.parent / ".bk-env/home"
            tmp = work.parent / ".bk-env/tmp"
            env = {"HOME": str(home), "TMPDIR": str(tmp),
                   "FIXED": str(work) + "-different"}
            return logical_environment(env, work, out, {})
        first_env = normalized(Path("/a/work"))
        second_env = normalized(Path("/z/work"))
        self.assertEqual(first_env["HOME"], second_env["HOME"])
        self.assertEqual(first_env["FIXED"], "/a/work-different")
        self.assertNotEqual(first_env["FIXED"], second_env["FIXED"])

    def test_tree_relative_input_supplies_authoritative_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "tree"
            source.mkdir()
            (source / "input").write_text("tree content")
            code = ("import os,pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text("
                    "(pathlib.Path(os.environ['BK_SOURCE_TREE_XNU'])/'input').read_text())")
            profile = root / "profile.json"
            profile.write_text(json.dumps({"source_trees": {"xnu": {"path": "tree"}},
                "nodes": {"one": {"command": [sys.executable, "-c", code, "{out}/result"],
                    "inputs": [{"tree": "xnu", "path": "input"}],
                    "outputs": ["{out}/result"]}}}))
            done, executed, _ = build(profile, "", root / "work", root / "cache")
            self.assertEqual(executed, ["one"])
            self.assertEqual(done["one"][0].read_text(), "tree content")

    def test_relocatable_node_reuses_cache_across_work_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            node = {"command": [sys.executable, "-c",
                                "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                                "{out}/result"], "inputs": [], "outputs": ["{out}/result"],
                    "relocatable": True}
            profile.write_text(json.dumps({"nodes": {"one": node}}))
            first, executed, keys = build(profile, "", root / "a/first", root / "cache")
            self.assertEqual(executed, ["one"])
            second, executed, warm = build(profile, "", root / "b/second", root / "cache")
            self.assertEqual(executed, [])
            self.assertEqual(keys, warm)
            self.assertEqual(first["one"][0].read_bytes(), second["one"][0].read_bytes())
            cold, executed, _ = build(profile, "", root / "c/third", root / "cache",
                                      cache_enabled=False)
            self.assertEqual(executed, ["one"])
            self.assertEqual(first["one"][0].read_bytes(), cold["one"][0].read_bytes())

    def test_source_tree_references_track_files_and_root_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "one").write_text("one")
            (source / "two").write_text("two")
            profile = root / "profile.json"
            def node(item):
                return {"command": [sys.executable, "-c",
                                    "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                                    "{out}/result"], "inputs": [item],
                        "outputs": ["{out}/result"], "relocatable": True}
            config = {"source_trees": {"xnu": {"path": "source"}}, "nodes": {
                "one": node({"tree": "xnu", "path": "one"}),
                "two": node({"tree": "xnu", "path": "two"}),
                "all": {**node({"tree": "xnu"}),
                        "inputs": [{"tree": "xnu"}, {"node": "one"}, {"node": "two"}]}}}
            profile.write_text(json.dumps(config))
            _, executed, first = build(profile, "", root / "a/work", root / "cache", to="all")
            self.assertEqual(set(executed), {"one", "two", "all"})
            (source / "one").write_text("changed")
            _, executed, second = build(profile, "", root / "b/work", root / "cache", to="all")
            self.assertEqual(set(executed), {"one", "all"})
            self.assertEqual(first["two"], second["two"])
            config["source_trees"]["xnu"]["sha256"] = "0" * 64
            profile.write_text(json.dumps(config))
            with self.assertRaisesRegex(ValueError, "source tree mismatch"):
                build(profile, "", root / "c/work", root / "cache", to="one")
            config["nodes"]["one"]["inputs"] = [{"tree": "xnu", "path": "../outside"}]
            config["source_trees"]["xnu"].pop("sha256")
            profile.write_text(json.dumps(config))
            with self.assertRaisesRegex(ValueError, "tree input escapes"):
                build(profile, "", root / "d/work", root / "cache", to="one")

    def test_incremental_workspace_tracks_non_tree_inputs_and_cache_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "one").write_text("one")
            other = root / "other"
            other.write_text("other")
            code = ("import json,os,pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text(json.dumps({"
                    "'family':pathlib.Path(os.environ.get('BK_INCREMENTAL_WORKSPACE','off')).name,"
                    "'source':os.environ['BK_INCREMENTAL_SOURCE'],"
                    "'digest':os.environ['BK_INCREMENTAL_DIGEST']}))")
            profile = root / "profile.json"
            profile.write_text(json.dumps({"source_trees": {"xnu": {"path": "source"}},
                "nodes": {"one": {"command": [sys.executable, "-c", code, "{out}/result"],
                    "inputs": [{"tree": "xnu"}, {"path": "other", "kind": "source"}],
                    "outputs": ["{out}/result"], "relocatable": True,
                    "incremental_tree": "xnu"}}}))
            def run(name, enabled=True):
                result, executed, _ = build(profile, "", root / name / "work",
                                            root / "cache", cache_enabled=enabled)
                return json.loads(result["one"][0].read_text()), executed
            first, executed = run("one")
            self.assertEqual(executed, ["one"])
            self.assertEqual(first["source"], str(source))
            (source / "one").write_text("changed")
            second, executed = run("two")
            self.assertEqual(executed, ["one"])
            self.assertEqual(first["family"], second["family"])
            self.assertNotEqual(first["digest"], second["digest"])
            other.write_text("changed")
            third, executed = run("three")
            self.assertEqual(executed, ["one"])
            self.assertNotEqual(second["family"], third["family"])
            cold, executed = run("cold", False)
            self.assertEqual(executed, ["one"])
            self.assertEqual(cold["family"], "off")

    def test_node_environment_is_controlled_and_in_cache_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            code = ("import json,os,pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text(json.dumps(dict(os.environ)))")
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c", code, "{out}/result"],
                "inputs": [], "outputs": ["{out}/result"]}}}))
            env = {"env": {"TZ": "UTC", "ZERO_AR_DATE": "1"}}
            with mock.patch.dict(os.environ, {"BK_TEST_HOST_SECRET": "not-declared"}):
                outputs, executed, first = build(profile, "", root / "first", root / "cache",
                                                   environment=env)
                self.assertEqual(executed, ["one"])
                record = json.loads(outputs["one"][0].read_text())
                self.assertNotIn("BK_TEST_HOST_SECRET", record)
                self.assertEqual(record["TZ"], "UTC")
                self.assertEqual(record["SOURCE_DATE_EPOCH"], "0")
                self.assertEqual(record["PYTHONHASHSEED"], "0")
                self.assertEqual(record["ZERO_AR_DATE"], "1")
                self.assertNotIn("GIT_CONFIG_GLOBAL", record)
                self.assertNotIn("GIT_CONFIG_NOSYSTEM", record)
                _, executed, warm = build(profile, "", root / "warm", root / "cache",
                                            environment=env)
                self.assertEqual(executed, [])
                self.assertEqual(first, warm)
                changed = {"env": {**env["env"], "TZ": "GMT"}}
                _, executed, last = build(profile, "", root / "changed", root / "cache",
                                            environment=changed)
                self.assertEqual(executed, ["one"])
                self.assertNotEqual(first, last)

    def test_each_controlled_variable_changes_the_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c",
                            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                            "{out}/result"], "inputs": [], "outputs": ["{out}/result"]}}}))
            options = {"env": {"HOME": str(root / "home"), "TMPDIR": str(root / "tmp"),
                               "TZ": "UTC", "SOURCE_DATE_EPOCH": "0", "LC_ALL": "C",
                               "PYTHONHASHSEED": "0", "PATH": os.defpath}}
            _, _, first = build(profile, "", root / "first", root / "cache",
                                environment=options)
            changes = {"HOME": str(root / "other-home"), "TMPDIR": str(root / "other-tmp"),
                       "TZ": "GMT", "SOURCE_DATE_EPOCH": "1", "LC_ALL": "POSIX",
                       "PYTHONHASHSEED": "1", "PATH": os.defpath + os.pathsep + str(root)}
            for name, value in changes.items():
                with self.subTest(name=name):
                    changed = {"env": {**options["env"], name: value}}
                    _, executed, last = build(profile, "", root / ("change-" + name),
                                               root / "cache", environment=changed)
                    self.assertEqual(executed, ["one"])
                    self.assertNotEqual(first, last)
            for name, value in (("PYTHONHASHSEED", "random"),
                                ("SOURCE_DATE_EPOCH", "-1"),
                                ("BK_SOURCE_TREE_X", "/tmp/other")):
                with self.subTest(invalid=name):
                    with self.assertRaises(ValueError):
                        build(profile, "", root / ("invalid-" + name), root / "cache",
                              environment={"env": {name: value}})

    def test_cli_environment_file_and_work_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c",
                            "import os,pathlib,sys;pathlib.Path(sys.argv[1]).write_text(os.environ['TZ'])",
                            "{out}/result"], "inputs": [], "outputs": ["{out}/result"]}}}))
            config = root / "environment.json"
            config.write_text(json.dumps({"env": {"TZ": "GMT"}}))
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-B", "-m", "bk", "build",
                       "--profile", str(profile), "--environment", str(config),
                       "--work-root", str(root / "custom-work"), "--json"]
            result = subprocess.run(command, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "out/current/one-0.bin").read_text(), "GMT")
            self.assertTrue((root / "custom-work/.bk-env/home").is_dir())

    def test_cli_cache_root_shared_across_cwds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c",
                            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                            "{out}/result"], "inputs": [], "outputs": ["{out}/result"]}}}))
            cache_root = root / "shared-cache"
            work_root = root / "shared-work"
            out_a, out_b = root / "out-a", root / "out-b"
            out_a.mkdir()
            out_b.mkdir()
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            base = [sys.executable, "-B", "-m", "bk", "build",
                    "--profile", str(profile),
                    "--work-root", str(work_root),
                    "--cache-root", str(cache_root), "--json"]
            first = subprocess.run(base, cwd=out_a, env=env, text=True, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(json.loads(first.stdout)["executed"], ["one"])
            second = subprocess.run(base, cwd=out_b, env=env, text=True, capture_output=True)
            self.assertEqual(second.returncode, 0, second.stderr)
            payload = json.loads(second.stdout)
            self.assertEqual(payload["executed"], [])
            self.assertEqual(payload["reused"], ["one"])
            self.assertFalse((out_a / ".bk-cache").exists())
            self.assertFalse((out_b / ".bk-cache").exists())
            self.assertTrue((cache_root / "profile-nodes").is_dir())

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

            _, _, keys = build(profile, tool, root / ".bk-work" / "inspect", root / ".bk-cache",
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

    def test_expected_outputs_isolate_node_pins_and_reject_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared = root / "shared.py"
            shared.write_text(
                "import hashlib, json, os, pathlib, sys\n"
                "path = pathlib.Path(sys.argv[1])\n"
                "path.write_text(sys.argv[2])\n"
                "pins = json.loads(os.environ['BK_EXPECTED_OUTPUTS'])\n"
                "assert hashlib.sha256(path.read_bytes()).hexdigest() == pins['{out}/result']\n",
                encoding="utf-8",
            )
            a_sha = hashlib.sha256(b"alpha").hexdigest()
            b_sha = hashlib.sha256(b"beta").hexdigest()
            nodes = {
                "a": {"command": [sys.executable, "-B", str(shared), "{out}/result", "alpha"],
                      "inputs": [{"path": str(shared), "kind": "source"}],
                      "outputs": ["{out}/result"],
                      "expected_outputs": {"{out}/result": a_sha}},
                "b": {"command": [sys.executable, "-B", str(shared), "{out}/result", "beta"],
                      "inputs": [{"path": str(shared), "kind": "source"}],
                      "outputs": ["{out}/result"],
                      "expected_outputs": {"{out}/result": b_sha}},
                "final": {"command": [sys.executable, "-c",
                                      "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[2]).read_text()+pathlib.Path(sys.argv[3]).read_text())",
                                      "{out}/result", "{node:a}", "{node:b}"],
                          "inputs": [{"node": "a", "kind": "generated"},
                                     {"node": "b", "kind": "generated"}],
                          "outputs": ["{out}/result"]},
            }
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            cmd = [sys.executable, "-B", "-m", "bk", "build",
                   "--profile", str(profile), "--json"]

            first = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(json.loads(first.stdout)["executed"], ["a", "b", "final"])

            nodes["a"]["command"][-1] = "alpha-v2"
            nodes["a"]["expected_outputs"]["{out}/result"] = hashlib.sha256(b"alpha-v2").hexdigest()
            profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
            second = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(second.returncode, 0, second.stderr)
            payload = json.loads(second.stdout)
            self.assertEqual(payload["executed"], ["a", "final"])
            self.assertEqual(payload["reused"], ["b"])

            nodes["a"]["expected_outputs"]["{out}/result"] = "0" * 64
            nodes["a"]["command"] = [sys.executable, "-c",
                                     "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('bad')",
                                     "{out}/result"]
            profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
            failed = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("output mismatch for {out}/result", failed.stderr)

            nodes["a"]["expected_outputs"] = {"{out}/unknown": a_sha}
            profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
            invalid = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(invalid.returncode, 1)
            self.assertIn("invalid expected_outputs for a", invalid.stderr)

    def test_why_rebuild_explains_cache_misses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src.txt"
            src.write_text("v1", encoding="utf-8")
            nodes = {
                "up": {"command": [sys.executable, "-c",
                                   "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[2]).read_text())",
                                   "{out}/up.txt", str(src)],
                       "inputs": [{"path": str(src), "kind": "source"}],
                       "outputs": ["{out}/up.txt"]},
                "down": {"command": [sys.executable, "-c",
                                     "import os,pathlib,sys;pathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[2]).read_text()+os.environ['TZ'])",
                                     "{out}/down.txt", "{node:up}"],
                         "inputs": [{"node": "up", "kind": "generated"}],
                         "outputs": ["{out}/down.txt"]},
            }
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            cmd = [sys.executable, "-B", "-m", "bk", "build",
                   "--profile", str(profile), "--why-rebuild", "--json"]

            cold = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(cold.returncode, 0, cold.stderr)
            self.assertIn("rebuild up: cold cache", cold.stderr)
            self.assertIn("rebuild down: cold cache", cold.stderr)
            self.assertEqual(json.loads(cold.stdout)["executed"], ["up", "down"])

            src.write_text("v2", encoding="utf-8")
            changed = subprocess.run(cmd, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(changed.returncode, 0, changed.stderr)
            self.assertIn(f"rebuild up: input changed: {src.resolve()}", changed.stderr)
            self.assertIn("rebuild down: upstream output changed: up", changed.stderr)

            env_file = root / "env.json"
            env_file.write_text(json.dumps({"env": {"TZ": "GMT"}}), encoding="utf-8")
            env_changed = subprocess.run(cmd + ["--environment", str(env_file)],
                                         cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(env_changed.returncode, 0, env_changed.stderr)
            self.assertIn("environment changed: TZ", env_changed.stderr)

    def test_object_cache_configures_ccache_without_polluting_node_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            ccache = bin_dir / ("ccache.bat" if os.name == "nt" else "ccache")
            ccache.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            ccache.chmod(0o755)
            profile = root / "profile.json"
            script = (
                "import json, os, pathlib, sys\n"
                "payload = {k: os.environ.get(k) for k in ("
                "'CCACHE_DIR', 'CCACHE_BASEDIR', 'CCACHE_NOHASHDIR', 'CCACHE_COMPILERCHECK', "
                "'CCACHE_SLOPPINESS', 'BK_OBJECT_CACHE_WRAPPER', 'PATH')}\n"
                "payload['out'] = str(pathlib.Path(sys.argv[1]).parent.resolve())\n"
                "pathlib.Path(sys.argv[1]).write_text(json.dumps(payload))\n"
            )
            profile.write_text(json.dumps({"nodes": {"compile": {
                "relocatable": True,
                "object_cache": True,
                "command": [sys.executable, "-c", script, "{out}/env.json"],
                "inputs": [],
                "outputs": ["{out}/env.json"],
            }}}), encoding="utf-8")
            options = {"env": {"PATH": f"{bin_dir}{os.pathsep}{os.defpath}"}}
            done_a, executed_a, keys_a = build(
                profile, "", root / "work-a", root / "cache-a", environment=options)
            self.assertEqual(executed_a, ["compile"])
            env_a = json.loads(done_a["compile"][0].read_text(encoding="utf-8"))
            self.assertEqual(env_a["CCACHE_DIR"], str((root / "cache-a/object-cache").resolve()))
            self.assertEqual(env_a["CCACHE_BASEDIR"], str((root / "cache-a").resolve()))
            self.assertEqual(env_a["CCACHE_NOHASHDIR"], "1")
            self.assertEqual(env_a["CCACHE_COMPILERCHECK"], "content")
            self.assertEqual(env_a["CCACHE_SLOPPINESS"], "locale,time_macros")
            self.assertEqual(env_a["BK_OBJECT_CACHE_WRAPPER"], str(ccache.resolve()))
            self.assertEqual(env_a["out"], str((root / "cache-a/object-work/compile").resolve()))
            if os.name == "posix":
                self.assertTrue(env_a["PATH"].startswith(str((root / "work-a/.bk-ccache/compile").resolve())))

            _, executed_b, keys_b = build(
                profile, "", root / "work-b", root / "cache-b", environment=options)
            self.assertEqual(executed_b, ["compile"])
            self.assertEqual(keys_a, keys_b)

            bad = root / "bad.json"
            bad.write_text(json.dumps({"nodes": {"compile": {
                "object_cache": True,
                "command": [sys.executable, "-c", "pass"],
                "inputs": [],
                "outputs": ["{out}/out"],
            }}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                build(bad, "", root / "work-bad", root / "cache-bad")

    def test_relocatable_object_cache_reuses_fixed_work_dir_with_prefix_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            ccache = bin_dir / ("ccache.py" if os.name == "nt" else "ccache")
            ccache.write_text(
                f"#!{sys.executable}\n"
                "import hashlib, json, os, pathlib, sys\n"
                "cache = pathlib.Path(os.environ['CCACHE_DIR'])\n"
                "stats_path = cache / 'stats.json'\n"
                "stats = json.loads(stats_path.read_text()) if stats_path.exists() else {'hits': 0, 'misses': 0}\n"
                "args = sys.argv[1:]\n"
                "out = pathlib.Path(args[args.index('-o') + 1])\n"
                "src = pathlib.Path(args[args.index('-c') + 1])\n"
                "key = hashlib.sha256(json.dumps({'args': args, 'src': src.read_text()}).encode()).hexdigest()\n"
                "entry = cache / f'{key}.o'\n"
                "if entry.exists():\n"
                "    stats['hits'] += 1\n"
                "    out.write_bytes(entry.read_bytes())\n"
                "else:\n"
                "    stats['misses'] += 1\n"
                "    data = f'obj:{src.name}:{key}'.encode()\n"
                "    entry.write_bytes(data)\n"
                "    out.write_bytes(data)\n"
                "stats_path.write_text(json.dumps(stats))\n",
                encoding="utf-8",
            )
            ccache.chmod(0o755)
            builder = root / "compile.py"
            builder.write_text(
                "import os, pathlib, subprocess, sys\n"
                "out = pathlib.Path(sys.argv[1])\n"
                "macro_b = sys.argv[2]\n"
                "tree = out / 'tree'\n"
                "tree.mkdir(parents=True, exist_ok=True)\n"
                "prefix_flag = f'-ffile-prefix-map={tree}=/__build__'\n"
                "wrapper = os.environ.get('BK_OBJECT_CACHE_WRAPPER')\n"
                "objs = []\n"
                "for name, flag in (('a', '-DA=1'), ('b', macro_b)):\n"
                "    src = tree / f'{name}.c'\n"
                "    src.write_text(f'int {name}(void) {{ return 1; }}\\n')\n"
                "    obj = tree / f'{name}.o'\n"
                "    cmd = ([wrapper] if wrapper else []) + ['clang', prefix_flag, flag, '-c', str(src), '-o', str(obj)]\n"
                "    subprocess.run(cmd, check=True)\n"
                "    objs.append(obj.read_bytes())\n"
                "(out / 'linked.bin').write_bytes(b'|'.join(objs))\n",
                encoding="utf-8",
            )
            profile = root / "profile.json"
            def write_profile(macro_b):
                profile.write_text(json.dumps({"nodes": {"compile": {
                    "relocatable": True,
                    "object_cache": True,
                    "command": [sys.executable, "-B", str(builder), "{out}", macro_b],
                    "inputs": [{"path": str(builder), "kind": "source"}],
                    "outputs": ["{out}/linked.bin"],
                }}}), encoding="utf-8")

            cache_dir = root / "cache"
            options = {"env": {"PATH": f"{bin_dir}{os.pathsep}{os.defpath}"}}

            write_profile("-DB=1")
            done_1, exec_1, _ = build(profile, "", root / "work-1", cache_dir, environment=options)
            self.assertEqual(exec_1, ["compile"])
            self.assertEqual(done_1["compile"][0].parent, (cache_dir / "object-work/compile").resolve())
            stats_1 = json.loads((cache_dir / "object-cache/stats.json").read_text())
            self.assertEqual(stats_1, {"hits": 0, "misses": 2})

            write_profile("-DB=2")
            done_2, exec_2, _ = build(profile, "", root / "work-2", cache_dir, environment=options)
            self.assertEqual(exec_2, ["compile"])
            self.assertEqual(done_2["compile"][0].parent, (cache_dir / "object-work/compile").resolve())
            stats_2 = json.loads((cache_dir / "object-cache/stats.json").read_text())
            self.assertEqual(stats_2["hits"], 1)
            self.assertEqual(stats_2["misses"], 3)

            if os.name == "posix":
                import fcntl
                lock_path = cache_dir / "object-work/compile.lock"
                with lock_path.open("a+") as handle:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    try:
                        write_profile("-DB=3")
                        done_3, exec_3, _ = build(profile, "", root / "work-3", cache_dir, environment=options)
                        self.assertEqual(exec_3, ["compile"])
                        self.assertTrue(done_3["compile"][0].parent.is_relative_to((root / "work-3").resolve()))
                    finally:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def test_incremental_tree_with_object_cache_keeps_fixed_workspace_across_family_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            ccache = bin_dir / ("ccache.py" if os.name == "nt" else "ccache")
            ccache.write_text(
                f"#!{sys.executable}\n"
                "import hashlib, json, os, pathlib, sys\n"
                "cache = pathlib.Path(os.environ['CCACHE_DIR'])\n"
                "stats_path = cache / 'stats.json'\n"
                "stats = json.loads(stats_path.read_text()) if stats_path.exists() else {'hits': 0, 'misses': 0}\n"
                "args = sys.argv[1:]\n"
                "out = pathlib.Path(args[args.index('-o') + 1])\n"
                "src = pathlib.Path(args[args.index('-c') + 1])\n"
                "key = hashlib.sha256(json.dumps({'args': args, 'src': src.read_text()}).encode()).hexdigest()\n"
                "entry = cache / f'{key}.o'\n"
                "if entry.exists():\n"
                "    stats['hits'] += 1\n"
                "    out.write_bytes(entry.read_bytes())\n"
                "else:\n"
                "    stats['misses'] += 1\n"
                "    data = f'obj:{src.name}:{key}'.encode()\n"
                "    entry.write_bytes(data)\n"
                "    out.write_bytes(data)\n"
                "stats_path.write_text(json.dumps(stats))\n",
                encoding="utf-8",
            )
            ccache.chmod(0o755)
            tree = root / "src-tree"
            tree.mkdir()
            (tree / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
            (tree / "b.c").write_text("int b(void) { return 2; }\n", encoding="utf-8")
            builder = root / "xnu_objects.py"
            def write_builder(macro_b):
                builder.write_text(
                    "import json, os, pathlib, shutil, subprocess, sys\n"
                    "out = pathlib.Path(sys.argv[1])\n"
                    "ws = pathlib.Path(os.environ['BK_INCREMENTAL_WORKSPACE'])\n"
                    "src_root = pathlib.Path(os.environ['BK_INCREMENTAL_SOURCE'])\n"
                    "work_tree = ws / 'work' / 'tree'\n"
                    "work_tree.mkdir(parents=True, exist_ok=True)\n"
                    "prefix_flag = f'-ffile-prefix-map={work_tree}=/__build__'\n"
                    "wrapper = os.environ['BK_OBJECT_CACHE_WRAPPER']\n"
                    "objs = []\n"
                    f"for name, flag in (('a', '-DA=1'), ('b', {macro_b!r})):\n"
                    "    src = work_tree / f'{name}.c'\n"
                    "    shutil.copyfile(src_root / f'{name}.c', src)\n"
                    "    obj = work_tree / f'{name}.o'\n"
                    "    subprocess.run([wrapper, 'clang', prefix_flag, flag, '-c', str(src), '-o', str(obj)], check=True)\n"
                    "    objs.append(obj.read_bytes())\n"
                    "(out / 'objects.tar').write_bytes(b'|'.join(objs))\n"
                    "(out / 'meta.json').write_text(json.dumps({'ws': str(ws), 'digest': os.environ['BK_INCREMENTAL_DIGEST']}))\n",
                    encoding="utf-8",
                )

            profile = root / "profile.json"
            profile.write_text(json.dumps({
                "source_trees": {"src": {"path": str(tree)}},
                "nodes": {"xnu-objects": {
                    "relocatable": True,
                    "object_cache": True,
                    "incremental_tree": "src",
                    "command": [sys.executable, "-B", str(builder), "{out}"],
                    "inputs": [{"tree": "src"}, {"path": str(builder), "kind": "source"}],
                    "outputs": ["{out}/objects.tar", "{out}/meta.json"],
                }},
            }), encoding="utf-8")
            cache_dir = root / "cache"
            options = {"env": {"PATH": f"{bin_dir}{os.pathsep}{os.defpath}"}}

            write_builder("-DB=1")
            done_1, exec_1, _ = build(profile, "", root / "work-1", cache_dir, environment=options)
            self.assertEqual(exec_1, ["xnu-objects"])
            meta_1 = json.loads(done_1["xnu-objects"][1].read_text())
            self.assertEqual(meta_1["ws"], str((cache_dir / "incremental/xnu-objects").resolve()))
            self.assertEqual(meta_1["digest"], input_digest(tree))
            self.assertEqual(json.loads((cache_dir / "object-cache/stats.json").read_text()),
                             {"hits": 0, "misses": 2})

            write_builder("-DB=2")
            done_2, exec_2, _ = build(profile, "", root / "work-2", cache_dir, environment=options)
            self.assertEqual(exec_2, ["xnu-objects"])
            meta_2 = json.loads(done_2["xnu-objects"][1].read_text())
            self.assertEqual(meta_2["ws"], meta_1["ws"])
            self.assertEqual(meta_2["digest"], meta_1["digest"])
            stats_2 = json.loads((cache_dir / "object-cache/stats.json").read_text())
            self.assertEqual(stats_2["hits"], 1)
            self.assertEqual(stats_2["misses"], 3)

            if os.name == "posix":
                import fcntl
                lock_path = cache_dir / "object-work/xnu-objects.lock"
                with lock_path.open("a+") as handle:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    try:
                        write_builder("-DB=3")
                        done_3, exec_3, _ = build(profile, "", root / "work-3", cache_dir, environment=options)
                        self.assertEqual(exec_3, ["xnu-objects"])
                        meta_3 = json.loads(done_3["xnu-objects"][1].read_text())
                        self.assertNotEqual(meta_3["ws"], meta_1["ws"])
                        self.assertTrue(Path(meta_3["ws"]).is_relative_to((root / "work-3").resolve()))
                    finally:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
