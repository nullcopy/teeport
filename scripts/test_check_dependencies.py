import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    "check_dependencies", Path(__file__).with_name("check_dependencies.py")
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class DependencyChecks(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "docs/design").mkdir(parents=True)
        (self.root / "crates/example").mkdir(parents=True)
        (self.root / "Cargo.toml").write_text(
            '[workspace]\nmembers=["crates/*"]\n'
            '[workspace.dependencies]\nserde="=1.0.228"\n'
        )
        (self.root / "crates/example/Cargo.toml").write_text(
            '[package]\nname="example"\nversion="0.1.0"\n'
            '[dependencies]\nserde.workspace=true\n'
        )
        (self.root / "Cargo.lock").write_text(
            'version=4\n[[package]]\nname="serde"\nversion="1.0.228"\n'
            'source="registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum="{"a" * 64}"\n'
        )
        (self.root / "docs/design/dependencies.md").write_text(
            f'serde 1.0.228 {"a" * 64}\n'
        )

    def test_valid_pins(self):
        self.assertEqual(checker.check(self.root), [])

    def test_range_is_rejected(self):
        path = self.root / "Cargo.toml"
        path.write_text(path.read_text().replace("=1.0.228", "1.0.228"))
        self.assertTrue(checker.check(self.root))

    def test_archive_mismatch_is_rejected(self):
        path = self.root / "Cargo.lock"
        path.write_text(path.read_text().replace("a" * 64, "b" * 64))
        self.assertTrue(checker.check(self.root))

    def test_patch_is_rejected(self):
        path = self.root / "Cargo.toml"
        path.write_text(path.read_text() + '\n[patch.crates-io]\n')
        self.assertTrue(checker.check(self.root))

    def test_missing_lock_pin_is_rejected(self):
        path = self.root / "Cargo.lock"
        path.write_text(path.read_text().replace('version="1.0.228"', 'version="1.0.227"'))
        self.assertTrue(checker.check(self.root))

    def test_dangerous_feature_is_rejected(self):
        path = self.root / "crates/example/Cargo.toml"
        path.write_text(path.read_text() + 'serde.features=["danger-allow-tcb-override"]\n')
        self.assertTrue(checker.check(self.root))

    def test_escaping_path_is_rejected(self):
        path = self.root / "crates/example/Cargo.toml"
        path.write_text(path.read_text() + 'outside.path="../../../outside"\n')
        self.assertTrue(checker.check(self.root))


if __name__ == "__main__":
    unittest.main()
