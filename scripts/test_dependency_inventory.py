import copy
import hashlib
from pathlib import Path
import unittest

from dependency_inventory import inventory


LOCK = b'''version = 4
[[package]]
name = "example"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
'''


def metadata():
    root = Path("/synthetic/cache/example-1.2.3")
    return {
        "resolve": {"nodes": [{"id": "private-machine-id", "features": ["std", "alloc"]}]},
        "packages": [{
            "id": "private-machine-id", "name": "example", "version": "1.2.3",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "manifest_path": str(root / "Cargo.toml"),
            "license": None, "license_file": str(root / "LICENSE"),
            "rust_version": "1.88",
            "targets": [{"kind": ["custom-build"], "src_path": str(root / "build.rs")}],
        }],
    }


class InventoryTests(unittest.TestCase):
    def test_exact_lock_and_portable_metadata(self):
        record = inventory(metadata(), LOCK)
        package, = record["packages"]
        self.assertEqual(record["lock_sha256"], hashlib.sha256(LOCK).hexdigest())
        self.assertEqual(package["features"], ["alloc", "std"])
        self.assertEqual(package["declared_license_file"], "LICENSE")
        self.assertIsNone(package["declared_license"])
        self.assertEqual(package["build_scripts"], ["build.rs"])
        self.assertNotIn("synthetic", str(record))
        self.assertNotIn("private-machine-id", str(record))

    def test_unresolved_packages_are_not_reported_as_active(self):
        data = metadata()
        inactive = copy.deepcopy(data["packages"][0])
        inactive["id"] = "unused"
        inactive["name"] = "unused"
        data["packages"].append(inactive)
        self.assertEqual(len(inventory(data, LOCK)["packages"]), 1)

    def test_absent_or_changed_identity_fails(self):
        for field, value in [("name", "other"), ("version", "1.2.4"), ("source", None)]:
            data = metadata()
            data["packages"][0][field] = value
            with self.assertRaises(ValueError):
                inventory(data, LOCK)
        with self.assertRaises(ValueError):
            inventory(metadata(), LOCK.replace(b"checksum = ", b"ignored_checksum = "))

    def test_build_and_license_paths_cannot_escape_package(self):
        for field in ["script", "license"]:
            data = metadata()
            if field == "script":
                data["packages"][0]["targets"][0]["src_path"] = "/outside/build.rs"
            else:
                data["packages"][0]["license_file"] = "/outside/LICENSE"
            with self.assertRaises(ValueError):
                inventory(data, LOCK)


if __name__ == "__main__":
    unittest.main()
