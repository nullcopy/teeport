#!/usr/bin/env python3
"""Strict identities and adversarial controls for maintained-package SDK evidence."""
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from packaged_oracle import validate_report

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKAGE = ROOT / "nix/opencode-client"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class MaintainedPackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((PACKAGE / "manifest.json").read_text())
        cls.report = json.loads((HERE / "evidence/maintained.json").read_text())
        cls.qualification = json.loads((HERE / "evidence/maintained-qualification.json").read_text())

    def test_actual_packaged_sdk_has_one_dispatch_per_fault_and_two_intentional_new_calls(self):
        result = validate_report(self.report)
        self.assertEqual(result, {
            "logical_fault_cases": 46, "fault_dispatches": 46,
            "intentional_new_operations": 2, "intentional_dispatches": 2,
            "credential_cases": 7,
        })
        for field, value in result.items():
            self.assertEqual(self.qualification[field], value)

    def test_package_identity_is_not_historical_unmodified_or_proposal_evidence(self):
        old = json.loads((HERE / "proposal.json").read_text())
        upstream = json.loads((HERE.parent / "transport/provenance.json").read_text())
        self.assertEqual(self.manifest["upstream_revision"], old["base_revision"])
        self.assertEqual(self.manifest["base_source_tree_sha256"], upstream["source_tree_sha256"])
        self.assertIs(self.manifest["maintained_patch"], True)
        self.assertEqual(self.manifest["version"], "2.4.3-teeport.1")
        self.assertEqual(digest(PACKAGE / "maintained.patch"), self.manifest["patch_sha256"])
        self.assertEqual(digest(HERE.parent / "upstream/bun.lock"), self.manifest["bun_lock_sha256"])
        self.assertNotEqual(self.manifest["runtime_nar_hash"], old["baseline_runtime_nar_hash"])
        self.assertNotEqual(self.manifest["runtime_nar_hash"], old["proposal_runtime_nar_hash"])
        with self.assertRaises(ValueError):
            validate_report(json.loads((HERE / "evidence/proposal.json").read_text()))

    def test_evidence_binds_the_actual_package_runtime_executable_config_and_fixture(self):
        qualification = self.qualification
        self.assertEqual(qualification["schema"], "teeport.opencode.packaged-qualification.v1")
        self.assertIs(qualification["maintained_patch"], True)
        self.assertIs(qualification["release_qualified"], False)
        self.assertIs(qualification["config_schema_valid"], True)
        self.assertEqual(qualification["exit_code"], 0)
        self.assertEqual(qualification["source_revision"], self.manifest["upstream_revision"])
        for field in ("source_tree_sha256", "runtime_nar_hash", "bun_nar_hash", "patch_sha256",
                      "executable_sha256", "version"):
            self.assertEqual(qualification[field], self.manifest[field])
        for field, path in (
            ("manifest_sha256", PACKAGE / "manifest.json"),
            ("report_sha256", HERE / "evidence/maintained.json"),
            ("runner_sha256", HERE / "packaged-run.py"),
            ("sdk_fixture_sha256", HERE / "packaged-sdk.ts"),
            ("oracle_sha256", HERE / "packaged_oracle.py"),
            ("config_fixture_sha256", HERE / "verify-config.ts"),
            ("config_example_sha256", PACKAGE / "teeport.json"),
        ):
            self.assertEqual(qualification[field], digest(path))
        self.assertRegex(qualification["package_nar_hash"], r"^sha256-[A-Za-z0-9+/]{43}=$")
        build = json.loads((HERE / "evidence/maintained-build.json").read_text())
        self.assertEqual(qualification["package_nar_hash"], build["package_nar_hash"])
        records = {name: digest(HERE / name) for name in ("run.py", "oracle.py", "../transport/source.py")}
        self.assertEqual(qualification["support_sources_sha256"], hashlib.sha256(
            json.dumps(records, sort_keys=True, separators=(",", ":")).encode()).hexdigest())

    def test_patch_changes_only_audited_source_and_test_files(self):
        headers = re.findall(r"^\+\+\+ b/(.+)$", (PACKAGE / "maintained.patch").read_text(), re.MULTILINE)
        self.assertEqual(set(headers), set(self.manifest["changes"]))
        self.assertEqual(len(headers), 17)
        self.assertFalse(any("node_modules" in path or path.endswith("bun.lock") for path in headers))
        for path in ("packages/core/src/session/execution/restart.ts",
                     "packages/core/src/session/title.ts", "packages/schema/src/config.ts",
                     "packages/client/src/promise/generated/types.ts"):
            self.assertIn(path, headers)

    def test_compilation_refuses_a_stale_cached_source_even_when_its_runtime_pin_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            root.mkdir()
            (root / "bun.lock").write_text("synthetic-lock")
            (root / "example.ts").write_text("synthetic-source")
            records = {name: digest(root / name) for name in ("bun.lock", "example.ts")}
            manifest = Path(directory) / "manifest.json"
            manifest.write_text(json.dumps({
                "source_tree_sha256": hashlib.sha256(
                    json.dumps(records, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "bun_lock_sha256": records["bun.lock"],
            }))
            command = [sys.executable, str(PACKAGE / "verify-source.py"), str(root), str(manifest)]
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            (root / "example.ts").write_text("stale-source")
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)

    def test_oracle_rejects_redispatch_deduplication_observation_sleeps_and_extra_content(self):
        for field, value in (("completed", False), ("release_qualified", True),
                             ("title_barrier", "observation-window"), ("candidate", False)):
            mutated = copy.deepcopy(self.report)
            mutated[field] = value
            with self.assertRaises(ValueError):
                validate_report(mutated)
        for field, value in (("completed", False), ("tool_results", 2), ("step_dispatches", [1, 2, 1, 1])):
            mutated = copy.deepcopy(self.report)
            mutated["tool_continuation"][field] = value
            with self.assertRaises(ValueError):
                validate_report(mutated)
        for value in (0, 2, True):
            mutated = copy.deepcopy(self.report)
            mutated["rows"][0]["dispatches"] = value
            with self.assertRaises(ValueError):
                validate_report(mutated)
        for value in (0, 2):
            mutated = copy.deepcopy(self.report)
            mutated["intentional"][0]["dispatches"] = value
            with self.assertRaises(ValueError):
                validate_report(mutated)
        mutated = copy.deepcopy(self.report)
        mutated["rows"][0] = mutated["rows"][1]
        with self.assertRaises(ValueError):
            validate_report(mutated)
        for destination in ("report", "row", "intentional", "credential"):
            mutated = copy.deepcopy(self.report)
            target = mutated if destination == "report" else mutated[{
                "row": "rows", "intentional": "intentional", "credential": "credentials",
            }[destination]][0]
            target["body"] = "unexpected-content"
            with self.assertRaises(ValueError):
                validate_report(mutated)


if __name__ == "__main__":
    unittest.main()
