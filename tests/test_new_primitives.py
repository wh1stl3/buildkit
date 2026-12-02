import json
import tempfile
import unittest
from pathlib import Path

from bk.cache import Cache, CacheCorrupt
from bk.key import digest, key
from bk.manifest import validate


class PrimitiveTests(unittest.TestCase):
    def test_key_is_canonical_and_input_sensitive(self):
        self.assertEqual(key({"b": 1, "a": [2]}), key({"a": [2], "b": 1}))
        self.assertNotEqual(key({"a": [2]}), key({"a": [3]}))
        with self.assertRaises(ValueError):
            key({"invalid": float("nan")})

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
