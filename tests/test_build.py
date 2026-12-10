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
    @unittest.skipIf(os.name == "nt", "requires executable shell scripts")
    def test_version_driver_change_warns_rebuilds_and_content_change_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = root / "driver"
            driver.write_text("#!/bin/sh\nprintf 'driver 1\\n'\n")
            driver.chmod(0o755)
            source = root / "generator"
            source.write_text("first")
            config = {"nodes": {"one": {"command": [sys.executable, "-c",
                "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')", "{out}/result"],
                "inputs": [{"path": "driver", "pin": "version", "version": "driver 1"},
                           {"path": "generator", "pin": "content", "sha256": digest(source)}],
                "outputs": ["{out}/result"], "relocatable": True}}}
            profile = root / "profile.json"
            profile.write_text(json.dumps(config))
            _, executed, first = build(profile, "", root / "a/work", root / "cache")
            self.assertEqual(executed, ["one"])
            _, executed, warm = build(profile, "", root / "b/work", root / "cache")
            self.assertEqual(executed, [])
            self.assertEqual(first, warm)
            driver.write_text("#!/bin/sh\nprintf 'driver 2\\n'\n")
            warning = io.StringIO()
            with redirect_stderr(warning):
                _, executed, changed = build(profile, "", root / "c/work", root / "cache")
            self.assertEqual(executed, ["one"])
            self.assertNotEqual(first, changed)
            self.assertIn("WARNING tool version mismatch", warning.getvalue())
            source.write_text("changed")
            with redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, "input mismatch"):
                build(profile, "", root / "d/work", root / "cache")
            source.write_text("first")
            driver.chmod(0o644)
            warning = io.StringIO()
            with redirect_stderr(warning):
                _, executed, unchanged = build(profile, "", root / "e/work", root / "cache")
            self.assertEqual(executed, [])
            self.assertEqual(unchanged, changed)
            self.assertIn("WARNING file version unavailable", warning.getvalue())
            driver.unlink()
            with self.assertRaisesRegex(ValueError, "missing input"):
                build(profile, "", root / "f/work", root / "cache")

    @unittest.skipIf(os.name == "nt", "requires Unix file modes")
    def test_version_library_warns_and_content_changes_invalidate_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            library = root / "libexample.so.1"
            library.write_bytes(b"library1")
            library.chmod(0o644)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c",
                            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes("
                            "pathlib.Path(sys.argv[2]).read_bytes())",
                            "{out}/result", str(library)],
                "inputs": [{"path": library.name, "pin": "version", "bytes": 8}],
                "outputs": ["{out}/result"], "relocatable": True}}}))
            warning = io.StringIO()
            with redirect_stderr(warning):
                first, executed, first_keys = build(profile, "", root / "a/work", root / "cache")
                self.assertEqual(executed, ["one"])
                self.assertEqual(first["one"][0].read_bytes(), b"library1")
                _, executed, warm_keys = build(profile, "", root / "b/work", root / "cache")
                self.assertEqual(executed, [])
                self.assertEqual(first_keys, warm_keys)
                library.write_bytes(b"library2")
                changed, executed, changed_keys = build(profile, "", root / "c/work", root / "cache")
            self.assertEqual(executed, ["one"])
            self.assertEqual(changed["one"][0].read_bytes(), b"library2")
            self.assertNotEqual(first_keys, changed_keys)
            self.assertIn("WARNING file version unavailable", warning.getvalue())
            library.write_bytes(b"changed size")
            warning = io.StringIO()
            with redirect_stderr(warning):
                _, executed, _ = build(profile, "", root / "d/work", root / "cache")
            self.assertEqual(executed, ["one"])
            self.assertIn("WARNING file size mismatch", warning.getvalue())
            library.unlink()
            with self.assertRaisesRegex(ValueError, "missing input"):
                build(profile, "", root / "e/work", root / "cache")

    def test_version_directory_bypasses_cache_and_updates_downstream(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            (directory / "header").write_text("first")
            source = root / "source"
            source.mkdir()
            (source / "file").write_text("source")
            code = ("import os,pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text("
                    "pathlib.Path(sys.argv[2]).read_text()+"
                    "os.environ.get('BK_INCREMENTAL_WORKSPACE','off'))")
            copy = ("import pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[2]).read_text())")
            config = {"source_trees": {"xnu": {"path": "source", "pin": "content",
                                                 "sha256": input_digest(source)}},
                      "nodes": {
                          "one": {"command": [sys.executable, "-c", code, "{out}/result",
                                              str(directory / "header")],
                                  "inputs": [{"tree": "xnu"},
                                             {"path": "headers", "pin": "version"}],
                                  "outputs": ["{out}/result"], "relocatable": True,
                                  "incremental_tree": "xnu"},
                          "two": {"command": [sys.executable, "-c", copy, "{out}/result",
                                              "{node:one}"],
                                  "inputs": [{"node": "one"}], "outputs": ["{out}/result"],
                                  "relocatable": True}}}
            profile = root / "profile.json"
            profile.write_text(json.dumps(config))
            first, executed, _ = build(profile, "", root / "a/work", root / "cache")
            self.assertEqual(executed, ["one", "two"])
            self.assertEqual(first["two"][0].read_text(), "firstoff")
            _, executed, _ = build(profile, "", root / "b/work", root / "cache")
            self.assertEqual(executed, ["one"])
            (directory / "header").write_text("changed")
            last, executed, _ = build(profile, "", root / "c/work", root / "cache")
            self.assertEqual(executed, ["one", "two"])
            self.assertEqual(last["two"][0].read_text(), "changedoff")

    def test_tree_pin_keys_cache_and_incremental_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            header = directory / "header"
            header.write_text("first")
            baseline = input_digest(directory)
            source = root / "source"
            source.mkdir()
            (source / "file").write_text("source")
            code = ("import json,os,pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text(json.dumps({"
                    "'header':pathlib.Path(sys.argv[2]).read_text(),"
                    "'workspace':os.environ.get('BK_INCREMENTAL_WORKSPACE','off'),"
                    "'source_digest':os.environ['BK_INCREMENTAL_DIGEST']}))")
            copy = ("import pathlib,sys;"
                    "pathlib.Path(sys.argv[1]).write_text(pathlib.Path(sys.argv[2]).read_text())")
            config = {"source_trees": {"xnu": {"path": "source"}},
                      "nodes": {
                          "one": {"command": [sys.executable, "-c", code, "{out}/result",
                                              str(header)],
                                  "inputs": [{"tree": "xnu"},
                                             {"path": "headers", "pin": "tree",
                                              "sha256": baseline}],
                                  "outputs": ["{out}/result"], "relocatable": True,
                                  "incremental_tree": "xnu"},
                          "two": {"command": [sys.executable, "-c", copy, "{out}/result",
                                              "{node:one}"],
                                  "inputs": [{"node": "one"}], "outputs": ["{out}/result"],
                                  "relocatable": True}}}
            profile = root / "profile.json"
            profile.write_text(json.dumps(config))
            cache = root / "cache"
            records = []
            first, executed, first_keys = build(profile, "", root / "a/work", cache,
                                                input_records=records)
            self.assertEqual(executed, ["one", "two"])
            first_result = json.loads(first["two"][0].read_text())
            self.assertEqual(first_result["header"], "first")
            self.assertNotEqual(first_result["workspace"], "off")
            self.assertEqual(records[1], {"name": "one-1", "sha256": baseline})
            self.assertTrue((cache / "profile-nodes" / first_keys["one"]).exists())

            warm, executed, warm_keys = build(profile, "", root / "b/work", cache)
            self.assertEqual(executed, [])
            self.assertEqual(json.loads(warm["two"][0].read_text()), first_result)
            self.assertEqual(first_keys, warm_keys)

            info = header.stat()
            os.utime(header, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
            touched, executed, touched_keys = build(profile, "", root / "touch/work", cache)
            self.assertEqual(executed, [])
            self.assertEqual(touched_keys, first_keys)
            self.assertEqual(json.loads(touched["two"][0].read_text()), first_result)

            header.write_text("changed")
            actual = input_digest(directory)
            records = []
            warning = io.StringIO()
            with redirect_stderr(warning):
                last, executed, last_keys = build(profile, "", root / "c/work", cache,
                                                  input_records=records)
            self.assertEqual(executed, ["one", "two"])
            last_result = json.loads(last["two"][0].read_text())
            self.assertEqual(last_result["header"], "changed")
            self.assertNotEqual(first_result["workspace"], last_result["workspace"])
            self.assertNotEqual(first_keys["one"], last_keys["one"])
            self.assertEqual(records[1], {"name": "one-1", "sha256": actual})
            self.assertIn("WARNING directory tree mismatch", warning.getvalue())
            self.assertIn(actual, warning.getvalue())
            self.assertIn(baseline, warning.getvalue())

            (source / "file").write_text("changed source")
            with redirect_stderr(io.StringIO()):
                incremental, executed, incremental_keys = build(
                    profile, "", root / "incremental/work", cache)
            incremental_result = json.loads(incremental["two"][0].read_text())
            self.assertEqual(executed, ["one", "two"])
            self.assertNotEqual(last_keys["one"], incremental_keys["one"])
            self.assertEqual(last_result["workspace"], incremental_result["workspace"])
            self.assertNotEqual(last_result["source_digest"], incremental_result["source_digest"])
            cache_before = {p.relative_to(cache): digest(p)
                            for p in cache.rglob("*") if p.is_file()}
            with redirect_stderr(io.StringIO()):
                cold, executed, _ = build(profile, "", root / "cold/work", cache,
                                          cache_enabled=False)
            self.assertEqual(executed, ["one", "two"])
            self.assertEqual(json.loads(cold["two"][0].read_text())["workspace"], "off")
            self.assertEqual(cache_before, {p.relative_to(cache): digest(p)
                                           for p in cache.rglob("*") if p.is_file()})

            header.write_text("first")
            warning = io.StringIO()
            with redirect_stderr(warning):
                restored, executed, restored_keys = build(profile, "", root / "restore/work", cache)
            self.assertEqual(executed, ["one", "two"])
            self.assertNotEqual(incremental_keys["one"], restored_keys["one"])
            self.assertEqual(json.loads(restored["two"][0].read_text())["header"], "first")
            self.assertIn("WARNING directory tree changed: headers:", warning.getvalue())

            header.unlink()
            directory.rmdir()
            with self.assertRaisesRegex(ValueError, "missing input: headers"):
                build(profile, "", root / "d/work", cache)

    def test_tree_pin_cli_records_observed_tree_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "headers"
            directory.mkdir()
            header = directory / "header"
            header.write_text("first")
            baseline = input_digest(directory)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c",
                            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                            "{out}/result"],
                "inputs": [{"path": "headers", "pin": "tree", "sha256": baseline}],
                "outputs": ["{out}/result"], "relocatable": True}}}))
            command = [sys.executable, "-B", "-m", "bk", "build",
                       "--profile", str(profile), "--json"]
            env = {**os.environ, "PYTHONPATH": str(ROOT)}

            first = subprocess.run(command, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(verify(root / "out/current")["inputs"],
                             [{"name": "one-0", "sha256": baseline}])
            warm = subprocess.run(command, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(warm.returncode, 0, warm.stderr)
            self.assertEqual(json.loads(warm.stdout)["executed"], [])
            self.assertEqual(json.loads(warm.stdout)["reused"], ["one"])
            header.write_text("changed")
            changed = subprocess.run(command, cwd=root, env=env, text=True, capture_output=True)
            self.assertEqual(changed.returncode, 0, changed.stderr)
            self.assertEqual(json.loads(changed.stdout)["executed"], ["one"])
            self.assertIn("WARNING directory tree mismatch", changed.stderr)
            self.assertEqual(verify(root / "out/current")["inputs"],
                             [{"name": "one-0", "sha256": input_digest(directory)}])

    def test_content_directory_rejected_and_legacy_json_notice_is_stderr(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "directory"
            directory.mkdir()
            source = root / "source"
            source.write_text("content")
            node = {"command": [sys.executable, "-c",
                                "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                                "{out}/result"],
                    "inputs": [{"path": "directory", "pin": "content", "sha256": "0" * 64}],
                    "outputs": ["{out}/result"]}
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": node}}))
            with self.assertRaisesRegex(ValueError, "content pin is not supported for directories"):
                build(profile, "", root / "work", root / "cache")
            node["inputs"] = [{"path": "source", "sha256": digest(source)},
                              {"path": "source", "sha256": digest(source)}]
            profile.write_text(json.dumps({"nodes": {"one": node}}))
            result = subprocess.run([sys.executable, "-B", "-m", "bk", "build",
                                     "--profile", str(profile), "--json"],
                                    cwd=root, env={**os.environ, "PYTHONPATH": str(ROOT)},
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["executed"], ["one"])
            self.assertEqual(result.stderr.count("NOTE inputs without pin"), 1)
            source.write_text("changed")
            result = subprocess.run([sys.executable, "-B", "-m", "bk", "build",
                                     "--profile", str(profile), "--json"],
                                    cwd=root, env={**os.environ, "PYTHONPATH": str(ROOT)},
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("input mismatch for one", result.stderr)

    def assert_external_nonfile_rejected(self, root, source, sha):
        profile = root / "profile.json"
        item = {"path": str(source), "sha256": sha, "origin": "external-input",
                "provenance": {"source": "image", "generation": "VM",
                               "irreproducible": "VM state"}}
        node = {"command": [sys.executable, "-c", "pass"], "inputs": [item],
                "outputs": ["{out}/result"]}
        with mock.patch("bk.nodes.digest", side_effect=AssertionError("external digest called")) as file_hash, \
                mock.patch("bk.checks.input_digest", side_effect=AssertionError("check digest called")) as check_hash, \
                mock.patch("bk.checks.digest", side_effect=AssertionError("legacy digest called")) as legacy_hash, \
                mock.patch("bk.pipeline.input_digest", side_effect=AssertionError("build digest called")) as build_hash:
            for style in ("node", "inventory"):
                with self.subTest(style=style):
                    config = ({"nodes": {"payload": node}} if style == "node"
                              else {"root": ".", "inputs": [{**item, "bytes": 0}]})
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
            check_hash.assert_not_called()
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

    def test_logical_git_config_sorting_and_path_boundaries(self):
        def normalized(work):
            out = work / "node"
            home = work.parent / ".bk-env/home"
            tmp = work.parent / ".bk-env/tmp"
            env = {"HOME": str(home), "TMPDIR": str(tmp),
                   "GIT_CONFIG_GLOBAL": str(tmp / "config"),
                   "FIXED": str(work) + "-different"}
            paths = sorted(("/m/repository", str(out / "repo")))
            git = "[safe]\n" + "".join("\tdirectory = " + json.dumps(p) + "\n" for p in paths)
            return logical_environment(env, git, work, out, {})
        first_env, first_git = normalized(Path("/a/work"))
        second_env, second_git = normalized(Path("/z/work"))
        self.assertEqual(first_git, second_git)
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
            options = {"safe_directories": {"one": ["{out}/repo"]}}
            first, executed, keys = build(profile, "", root / "a/first", root / "cache",
                                          environment=options)
            self.assertEqual(executed, ["one"])
            second, executed, warm = build(profile, "", root / "b/second", root / "cache",
                                           environment=options)
            self.assertEqual(executed, [])
            self.assertEqual(keys, warm)
            self.assertEqual(first["one"][0].read_bytes(), second["one"][0].read_bytes())
            cold, executed, _ = build(profile, "", root / "c/third", root / "cache",
                                      cache_enabled=False, environment=options)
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
                    "pathlib.Path(sys.argv[1]).write_text(json.dumps({"
                    "'env':dict(os.environ),"
                    "'git':pathlib.Path(os.environ['GIT_CONFIG_GLOBAL']).read_text()}))")
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c", code, "{out}/result"],
                "inputs": [], "outputs": ["{out}/result"]}}}))
            env = {"env": {"TZ": "UTC", "ZERO_AR_DATE": "1"},
                   "safe_directories": {"one": [str(root / "trusted")]}}
            with mock.patch.dict(os.environ, {"BK_TEST_HOST_SECRET": "not-declared"}):
                outputs, executed, first = build(profile, "", root / "first", root / "cache",
                                                   environment=env)
                self.assertEqual(executed, ["one"])
                record = json.loads(outputs["one"][0].read_text())
                self.assertNotIn("BK_TEST_HOST_SECRET", record["env"])
                self.assertEqual(record["env"]["TZ"], "UTC")
                self.assertEqual(record["env"]["SOURCE_DATE_EPOCH"], "0")
                self.assertEqual(record["env"]["PYTHONHASHSEED"], "0")
                self.assertEqual(record["env"]["ZERO_AR_DATE"], "1")
                self.assertEqual(record["env"]["GIT_CONFIG_NOSYSTEM"], "1")
                self.assertIn(str(root / "trusted").replace("\\", "\\\\"), record["git"])
                git = shutil.which("git")
                if git:
                    result = subprocess.run([git, "config", "--global", "--get-all",
                                             "safe.directory"], env=record["env"],
                                            capture_output=True, text=True, check=True)
                    self.assertEqual(set(result.stdout.splitlines()),
                                     {str(root), str(root / "trusted")})
                _, executed, warm = build(profile, "", root / "warm", root / "cache",
                                            environment=env)
                self.assertEqual(executed, [])
                self.assertEqual(first, warm)
                changed = {"env": {**env["env"], "TZ": "GMT"},
                           "safe_directories": env["safe_directories"]}
                _, executed, last = build(profile, "", root / "changed", root / "cache",
                                            environment=changed)
                self.assertEqual(executed, ["one"])
                self.assertNotEqual(first, last)
                other_safe = {"env": env["env"],
                              "safe_directories": {"one": [str(root / "other")]}}
                _, executed, last = build(profile, "", root / "other", root / "cache",
                                            environment=other_safe)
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
                                ("GIT_CONFIG_GLOBAL", "/tmp/other")):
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

    def test_dynamic_safe_directory_participates_in_cache_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"nodes": {"one": {
                "command": [sys.executable, "-c",
                            "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('ok')",
                            "{out}/result"], "inputs": [], "outputs": ["{out}/result"]}}}))
            options = {"safe_directories": {"one": ["{out}/repo"]}}
            _, first_run, first = build(profile, "", root / "first", root / "cache",
                                         environment=options)
            _, second_run, second = build(profile, "", root / "second", root / "cache",
                                           environment=options)
            self.assertEqual(first_run, ["one"])
            self.assertEqual(second_run, ["one"])
            self.assertNotEqual(first, second)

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
