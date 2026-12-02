"""Focused verifier CLI tests on synthetic trees, without SDK execution."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

import source


class SourceCLI(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.here = root / "opencode/transport"
        self.here.mkdir(parents=True)
        (self.here.parent / "upstream").mkdir()
        self.script = self.here / "source.py"
        shutil.copyfile(Path(source.__file__), self.script)
        self.tree = root / ("opencode-" + source.REVISION)
        self.tree.mkdir()
        self.lock = b"synthetic frozen lock\n"
        (self.tree / "bun.lock").write_bytes(self.lock)
        (self.here.parent / "upstream/bun.lock").write_bytes(self.lock)
        (self.tree / "package.json").write_text('{"packageManager":"bun@1.4.4"}')
        (self.tree / "lock-link").symlink_to("bun.lock")
        self.archive = root / "source.tar.gz"
        with tarfile.open(self.archive, "w:gz") as archive:
            archive.add(self.tree, arcname=self.tree.name)
        (self.here.parent / "provenance.json").write_text(json.dumps({
            "archive_sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        }))

    def cli(self, *arguments):
        return subprocess.run([sys.executable, "-I", str(self.script), *map(str, arguments)],
                              capture_output=True, check=False)

    def prepare_provenance(self):
        result = self.cli("--archive", self.archive)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout == b"" and result.stderr == b"", "private-verifier-output")
        return (self.here / "provenance.json").read_bytes()

    def test_archive_mode_retains_provenance_behavior(self):
        provenance = json.loads(self.prepare_provenance())
        self.assertEqual(provenance["source_file_count"], 3)
        self.assertEqual(provenance["source_tree_sha256"], source.tree_digest(source.source_records(self.tree)))
        self.assertEqual(provenance["source_archive_sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertEqual(provenance["runtime_nar_hash"], "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=")
        self.assertEqual(provenance["revision"], source.REVISION)

    def test_verify_tree_succeeds_silently_without_writing_provenance(self):
        original = self.prepare_provenance()
        result = self.cli("--verify-tree", self.tree)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout == b"" and result.stderr == b"", "private-verifier-output")
        self.assertTrue((self.here / "provenance.json").read_bytes() == original, "provenance-modified")

    def test_verify_tree_rejects_changed_original_bytes(self):
        original = self.prepare_provenance()
        (self.tree / "bun.lock").write_bytes(b"PRIVATE_SOURCE_CANARY")
        result = self.cli("--verify-tree", self.tree)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stdout == b"", "private-verifier-output")
        self.assertTrue((self.here / "provenance.json").read_bytes() == original, "provenance-modified")

    def test_cli_requires_exactly_one_mode(self):
        for arguments in ((), ("--archive", self.archive, "--verify-tree", self.tree)):
            result = self.cli(*arguments)
            self.assertEqual(result.returncode, 2)
            self.assertFalse((self.here / "provenance.json").exists())


if __name__ == "__main__":
    unittest.main()
