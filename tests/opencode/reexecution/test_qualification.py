#!/usr/bin/env python3
"""Offline qualification checks and adversarial controls for retained SDK evidence."""
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest

from oracle import HERE, PATHS, FAULTS, validate_report


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Qualification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = json.loads((HERE / "evidence/baseline.json").read_text())
        cls.proposal = json.loads((HERE / "evidence/proposal.json").read_text())

    def test_actual_sdk_baseline_exposes_reexecution_on_every_path_and_fault(self):
        result = validate_report(self.baseline, False)
        self.assertEqual(result["logical_fault_cases"], 30)
        self.assertEqual(result["fault_dispatches"], 60)

    def test_actual_sdk_proposal_dispatches_once_for_every_logical_operation(self):
        result = validate_report(self.proposal, True)
        self.assertEqual(result["fault_dispatches"], 30)
        self.assertEqual(result["intentional_dispatches"], 2)

    def test_evidence_is_bound_to_the_exact_source_and_fixture(self):
        manifest = json.loads((HERE / "proposal.json").read_text())
        self.assertEqual(digest(HERE / "proposal.patch"), manifest["patch_sha256"])
        for name, candidate in (("baseline", False), ("proposal", True)):
            qualification = json.loads((HERE / f"evidence/{name}-qualification.json").read_text())
            report = self.proposal if candidate else self.baseline
            for field, value in validate_report(report, candidate).items():
                self.assertEqual(qualification[field], value)
            self.assertIs(qualification["modified_proposal"], candidate)
            self.assertIs(qualification["release_qualified"], False)
            self.assertEqual(qualification["exit_code"], 0)
            self.assertEqual(qualification["source_revision"], manifest["base_revision"])
            self.assertEqual(qualification["dependency_tree_sha256"], manifest["dependency_tree_sha256"])
            self.assertEqual(qualification["source_tree_sha256"],
                             manifest["proposal_tree_sha256" if candidate else "base_tree_sha256"])
            self.assertEqual(qualification["report_sha256"], digest(HERE / f"evidence/{name}.json"))
            for field, file in (("sdk_fixture_sha256", "sdk.ts"), ("runner_sha256", "run.py"),
                                ("oracle_sha256", "oracle.py")):
                self.assertEqual(qualification[field], digest(HERE / file))

    def test_patch_changes_only_audited_noncrypto_source(self):
        manifest = json.loads((HERE / "proposal.json").read_text())
        headers = re.findall(r"^\+\+\+ b/(.+)$", (HERE / "proposal.patch").read_text(), re.MULTILINE)
        expected = {
            "packages/core/src/config/normalize.ts", "packages/core/src/generate.ts",
            "packages/core/src/model-reexecution.ts", "packages/core/src/model-retry.ts",
            "packages/core/src/session/compaction.ts", "packages/core/src/session/generate.ts",
            "packages/core/src/session/runner/llm.ts", "packages/core/src/session/runner/retry.ts",
            "packages/core/src/session/title.ts", "packages/schema/src/config.ts",
            "packages/core/test/model-reexecution.test.ts", "services/site/src/docs/content/config.mdx",
        }
        self.assertEqual(set(headers), expected)
        self.assertEqual(set(manifest["changes"]), expected)
        self.assertEqual(len(headers), len(expected))
        for change in manifest["changes"].values():
            self.assertRegex(change["after"], r"^[0-9a-f]{64}$")
            if change["before"] is not None:
                self.assertRegex(change["before"], r"^[0-9a-f]{64}$")

    def test_oracle_rejects_reexecution_missing_coverage_and_forged_completion(self):
        mutations = []
        report = copy.deepcopy(self.proposal)
        report["rows"][0]["dispatches"] = 2
        mutations.append(report)
        report = copy.deepcopy(self.proposal)
        report["rows"][0]["dispatches"] = True
        mutations.append(report)
        report = copy.deepcopy(self.proposal)
        report["rows"][0] = report["rows"][1]
        mutations.append(report)
        report = copy.deepcopy(self.proposal)
        report["rows"].pop()
        mutations.append(report)
        for field, value in (("completed", False), ("release_qualified", True), ("failure", "sdk-operation"),
                             ("candidate", False), ("title_observation_ms", 0)):
            report = copy.deepcopy(self.proposal)
            report[field] = value
            mutations.append(report)
        for report in mutations:
            with self.subTest(report=mutations.index(report)):
                with self.assertRaises(ValueError):
                    validate_report(report, True)

    def test_oracle_rejects_fake_idempotency_and_confidential_extra_fields(self):
        for field, value in (("dispatches", 0), ("identical_body", False)):
            report = copy.deepcopy(self.proposal)
            report["intentional"][0][field] = value
            with self.assertRaises(ValueError):
                validate_report(report, True)
        for target in ("report", "row", "intentional"):
            report = copy.deepcopy(self.proposal)
            destination = report if target == "report" else report["rows" if target == "row" else "intentional"][0]
            destination["body"] = "synthetic-unexpected-content"
            with self.assertRaises(ValueError):
                validate_report(report, True)

    def test_matrix_covers_all_required_paths_and_faults(self):
        self.assertEqual(len(PATHS), 6)
        self.assertEqual(len(FAULTS), 5)
        self.assertIn("background", PATHS)
        self.assertIn("replay-failure", FAULTS)

    def test_available_upstream_review_is_immutable_and_not_release_qualification(self):
        audit = json.loads((HERE / "upstream-audit.json").read_text())
        manifest = json.loads((HERE / "proposal.json").read_text())
        self.assertEqual(audit["base_revision"], manifest["base_revision"])
        self.assertIn("source-review-only", audit["qualification"])
        self.assertEqual({row["revision"] for row in audit["revisions"]}, {
            "5b84793faccfc258d866080ae3d9bdc3586c6ae9", "1a8580d778bd8ebadd12a66ee0c36790b87ebadb",
        })
        for row in audit["revisions"]:
            for path in ("packages/core/src/model-retry.ts", "packages/core/src/session/generate.ts",
                         "packages/core/src/session/runner/retry.ts", "packages/core/src/session/title.ts"):
                self.assertIs(row["files"][path]["identical_to_base"], True)
                self.assertEqual(row["files"][path]["sha256"], manifest["changes"][path]["before"])


if __name__ == "__main__":
    unittest.main()
