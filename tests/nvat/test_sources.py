import base64
import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "nix/nvat/sources.json"


class SourcePins(unittest.TestCase):
    def test_complete_native_inventory(self):
        entries = json.loads(MANIFEST.read_text())["sources"]
        self.assertEqual(len(entries), 12)
        self.assertEqual({e["name"] for e in entries}, {
            "nvat", "corrosion", "regorus", "jwt-cpp", "json", "zcbor",
            "fmt", "spdlog", "openssl", "libxml2", "xmlsec", "curl",
        })
        for entry in entries:
            with self.subTest(source=entry["name"]):
                self.assertTrue(entry["url"].startswith("https://"))
                digest = base64.b64decode(entry["hash"].removeprefix("sha256-"), validate=True)
                self.assertEqual(len(digest), 32)
                self.assertNotEqual(digest, bytes(32))
                self.assertNotIn("refs/tags", entry["url"])
                self.assertNotIn("refs/heads", entry["url"])
                if "revision" in entry:
                    self.assertRegex(entry["revision"], r"^[0-9a-f]{40}$")
                    self.assertTrue(entry["url"].endswith("/" + entry["revision"]))
                else:
                    self.assertEqual(digest.hex(), entry["upstream_sha256"])
                self.assertTrue(entry["notice"])
                self.assertTrue(entry["license"])

    def test_locked_registry_closure(self):
        lock = (ROOT / "nix/nvat/regorus-ffi.Cargo.lock").read_text()
        # Registry packages must have a complete archive checksum. Path packages
        # are covered by the immutable Regorus source archive.
        registry = 0
        for block in lock.split("[[package]]")[1:]:
            if 'source = "registry+' in block:
                registry += 1
                self.assertRegex(block, r'checksum = "[0-9a-f]{64}"')
            else:
                self.assertRegex(block, r'name = "regorus(?:-ffi)?"')
                self.assertNotIn("source =", block)
        self.assertEqual(registry, 194)
        self.assertNotIn("git+", lock)

    def test_no_dependency_patches_or_crypto_substitution(self):
        native = (ROOT / "nix/nvat/native-deps.nix").read_text()
        self.assertIn("patches = [ ];", native)
        self.assertIn("dontPatchShebangs = true;", native)
        for dependency in ("openssl", "curl", "xmlsec", "libxml2"):
            self.assertIn("src = archives." + dependency, native)
        self.assertNotRegex(native, r"pkgs\.(openssl|curl|xmlsec|libxml2)\b")

    def test_active_rust_inventory_matches_lock(self):
        inventory = json.loads((ROOT / "nix/nvat/regorus-packages.json").read_text())
        lock = (ROOT / "nix/nvat/regorus-ffi.Cargo.lock").read_bytes()
        self.assertEqual(inventory["lock_sha256"], hashlib.sha256(lock).hexdigest())
        self.assertEqual(inventory["target"], "x86_64-unknown-linux-gnu")
        self.assertEqual(len(inventory["packages"]), 163)
        for package in inventory["packages"]:
            version = package["declared_rust_version"]
            if version:
                self.assertLessEqual(tuple(map(int, version.split(".")[:2])), (1, 88))
            if package["source"] != "pinned-regorus-tree":
                self.assertRegex(package["archive_sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
