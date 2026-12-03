"""Fresh-driver scheduling tests; no VM or SDK execution."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("fresh", Path(__file__).with_name("fresh.py"))
fresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fresh)


class Fresh(unittest.TestCase):
    def test_each_boot_has_private_runtime_and_preserves_a_failed_outcome(self):
        process = Mock(pid=123)
        process.wait.return_value = 1
        with tempfile.TemporaryDirectory() as root, \
                patch.object(fresh.subprocess, "Popen", return_value=process) as popen:
            first = fresh.run_boot(Path("/synthetic-driver"), Path(root) / "run-1")
            first_env = popen.call_args.kwargs["env"]
            second = fresh.run_boot(Path("/synthetic-driver"), Path(root) / "run-2")
            second_env = popen.call_args.kwargs["env"]
            self.assertEqual(first["exit_code"], 1)
            self.assertEqual(second["exit_code"], 1)
            self.assertNotEqual(first_env["XDG_RUNTIME_DIR"], second_env["XDG_RUNTIME_DIR"])
            self.assertNotEqual(first_env["TMPDIR"], second_env["TMPDIR"])
            self.assertEqual(json.loads((Path(root) / "run-1/result.json").read_text()), first)
            self.assertEqual(popen.call_count, 2)
            self.assertEqual(process.wait.call_args.kwargs["timeout"], 600)
            self.assertTrue(popen.call_args.kwargs["start_new_session"])
            self.assertEqual(first_env["out"], str(Path(root) / "run-1/evidence"))

    def test_existing_attempt_is_never_reused(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(FileExistsError), patch.object(fresh.subprocess, "Popen") as popen:
                fresh.run_boot(Path("/synthetic-driver"), Path(root))
            popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
