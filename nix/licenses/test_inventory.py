"""Local daemon naming does not exempt registry or unrelated workspace packages."""

import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

collector, manifest_path, inventory_path = sys.argv[1:]
sys.argv = sys.argv[:1]
spec = importlib.util.spec_from_file_location("notices", collector)
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)
manifest = json.loads(Path(manifest_path).read_text())
inventory = json.loads(Path(inventory_path).read_text())


class WorkspaceInventory(unittest.TestCase):
    def test_exact_local_daemon_and_components_are_covered(self):
        notices.validate_inventory(manifest, inventory)

    def test_unrelated_and_lookalike_workspace_names_deny(self):
        for name in ["unreviewed", "teeporter", "teeport_other"]:
            changed = copy.deepcopy(inventory)
            changed["packages"].append({"name": name, "source": "workspace"})
            with self.assertRaises(notices.NoticeError):
                notices.validate_inventory(manifest, changed)

    def test_registry_daemon_name_has_no_local_exemption(self):
        changed = copy.deepcopy(inventory)
        changed["packages"].append({
            "name": "teeport", "version": "99.0.0",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
        })
        with self.assertRaises(notices.NoticeError):
            notices.validate_inventory(manifest, changed)


if __name__ == "__main__":
    unittest.main()
