import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bk.cache import Cache, CacheCorrupt
from bk.key import TreeDigestCache, digest, input_digest, key
from bk.manifest import validate


class PrimitiveTests(unittest.TestCase):
    def test_key_is_canonical_and_input_sensitive(self):
        self.assertEqual(key({"b": 1, "a": [2]}), key({"a": [2], "b": 1}))
        self.assertNotEqual(key({"a": [2]}), key({"a": [3]}))
        with self.assertRaises(ValueError):
            key({"invalid": float("nan")})

    @unittest.skipUnless(os.name == "posix", "metadata cache requires POSIX change time")
    def test_tree_digest_cache_rechecks_nested_metadata_and_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "tree"
            nested = tree / "nested"
            nested.mkdir(parents=True)
            header = nested / "header"
            header.write_text("first")
            other = nested / "other"
            other.write_text("other")
            cache = root / "cache"
            expected = input_digest(tree)
            with mock.patch("bk.key.digest", wraps=digest) as hashed:
                self.assertEqual(TreeDigestCache(cache).digest(tree), expected)
                self.assertEqual(hashed.call_count, 2)
            with mock.patch("bk.key.digest", wraps=digest) as hashed:
                self.assertEqual(TreeDigestCache(cache).digest(tree), expected)
                hashed.assert_not_called()

            info = header.stat()
            os.utime(header, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
            with mock.patch("bk.key.digest", wraps=digest) as hashed:
                self.assertEqual(TreeDigestCache(cache).digest(tree), expected)
                hashed.assert_called_once_with(header)

            info = header.stat()
            header.write_text("other")
            os.utime(header, ns=(info.st_atime_ns, info.st_mtime_ns))
            self.assertNotEqual(header.stat().st_ctime_ns, info.st_ctime_ns)
            changed = input_digest(tree)
            self.assertNotEqual(changed, expected)
            with mock.patch("bk.key.digest", wraps=digest) as hashed:
                self.assertEqual(TreeDigestCache(cache).digest(tree), changed)
                hashed.assert_called_once_with(header)

            extra = nested / "extra"
            extra.write_text("new")
            self.assertEqual(TreeDigestCache(cache).digest(tree), input_digest(tree))
            extra.unlink()
            other.chmod(other.stat().st_mode ^ 0o100)
            self.assertEqual(TreeDigestCache(cache).digest(tree), input_digest(tree))
            link = nested / "link"
            link.symlink_to("header")
            self.assertEqual(TreeDigestCache(cache).digest(tree), input_digest(tree))
            link.unlink()
            link.symlink_to("other")
            self.assertEqual(TreeDigestCache(cache).digest(tree), input_digest(tree))
            for record in cache.glob("*.json"):
                record.write_text("invalid")
            with mock.patch("bk.key.digest", wraps=digest) as hashed:
                restored = TreeDigestCache(cache).digest(tree)
                self.assertEqual(hashed.call_count, 2)
            self.assertEqual(restored, input_digest(tree))

    def test_manifest_requires_five_fields_and_safe_digest_names(self):
        record = {"name": "source/file", "sha256": "a" * 64}
        manifest = {"source_pin": "revision", "patches": [record],
                    "toolchain": {"name": "tool"}, "outputs": [record],
                    "inputs": [record]}
        self.assertEqual(validate(manifest), manifest)
        with self.assertRaises(ValueError):
            validate({**manifest, "inputs": [{"name": "../file", "sha256": "a" * 64}]})
        with self.assertRaises(ValueError):
            validate({**manifest, "outputs": [{"name": "out", "sha256": "bad"}]})

    def test_cache_hit_and_corrupt_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.write_bytes(b"example")
            cache = Cache(root / "cache")
            k = key({"input": digest(source)})
            cache.put(k, source)
            self.assertTrue(cache.get(k, root / "result"))
            self.assertEqual((root / "result").read_bytes(), b"example")
            record = root / "cache" / k / "record.json"
            data = json.loads(record.read_text())
            data["sha256"] = "0" * 64
            record.write_text(json.dumps(data))
            with self.assertRaises(CacheCorrupt):
                cache.get(k, root / "bad")
            self.assertFalse((root / "bad").exists())

    def test_cache_get_files_hardlinks_and_replaces_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = Cache(root / "cache")
            out = root / "out" / "result.bin"
            out.parent.mkdir(parents=True)
            out.write_bytes(b"first")
            cache.put_files("action-1", [out])
            out.write_bytes(b"second")
            cache.put_files("action-2", [out])

            self.assertTrue(cache.get_files("action-1", [out]))
            self.assertEqual(out.read_bytes(), b"first")
            if os.name == "posix":
                cached = root / "cache" / "action-1" / "0"
                self.assertEqual(out.stat().st_ino, cached.stat().st_ino)

            self.assertTrue(cache.get_files("action-2", [out]))
            self.assertEqual(out.read_bytes(), b"second")

            with mock.patch("bk.cache.os.link", side_effect=OSError("EXDEV")):
                self.assertTrue(cache.get_files("action-1", [out]))
            self.assertEqual(out.read_bytes(), b"first")
