"""Maintained-runtime identities do not reuse historical unmodified provenance."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = load("verify_tree", HERE.parent / "verify_tree.py")
source = load("transport_source", HERE.parents[1] / "transport/source.py")


class Identity(unittest.TestCase):
    def test_exact_identity_and_original_lock_are_mandatory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            root.mkdir()
            lock = (HERE.parents[1] / "upstream/bun.lock").read_bytes()
            (root / "bun.lock").write_bytes(lock)
            (root / "package.json").write_text('{"packageManager":"bun@1.4.4"}')
            (root / "module.ts").write_text("synthetic source")
            records = source.source_records(root)
            identity = {
                "schema": "teeport.opencode.qualified-runtime.v1", "base_revision": source.REVISION,
                "revision": "a" * 40, "source_file_count": len(records),
                "source_tree_sha256": source.tree_digest(records),
                "bun_lock_sha256": hashlib.sha256(lock).hexdigest(),
                "runtime_nar_hash": "sha256-" + "a" * 43 + "=",
            }
            manifest = Path(directory) / "identity.json"
            manifest.write_text(json.dumps(identity))
            self.assertEqual(verify.verify_qualified(source, root, manifest), identity)
            for changed in [
                {**identity, "base_revision": "b" * 40},
                {**identity, "source_tree_sha256": "b" * 64},
                {**identity, "source_file_count": True},
                {**identity, "extra": "unapproved"},
            ]:
                manifest.write_text(json.dumps(changed))
                with self.assertRaises(AssertionError):
                    verify.verify_qualified(source, root, manifest)
            manifest.write_text(json.dumps(identity))
            (root / "module.ts").write_text("different source")
            with self.assertRaises(AssertionError):
                verify.verify_qualified(source, root, manifest)


if __name__ == "__main__":
    unittest.main()
