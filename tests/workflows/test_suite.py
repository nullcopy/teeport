import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import check_suite
import freeze


class IntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = check_suite.validate_suite()

    def test_exact_coverage_and_slice(self):
        entries = self.manifest["workflows"]
        self.assertEqual(len(entries), 20)
        self.assertEqual({e["id"] for e in entries},
                         {f"S{s:02}-{v}" for s in range(1, 6) for v in "ABCD"})
        self.assertEqual([e["id"] for e in entries if e["slice"]],
                         ["S01-A", "S02-A", "S03-A"])

    def test_literal_specification_anchors(self):
        expected = {
            "S01": [[2, 3, 5], [0, 7, 7], [-4, 9, 5], [1000, -1, 999]],
            "S02": [["Hello World", "hello-world"], [" A__B ", "a-b"],
                    ["---", ""], ["V2.0 Notes", "v2-0-notes"]],
            "S05": [["a\nb\n", ["a", "b"]], ["a", ["a"]], ["\n\n", []],
                    [" a \n\nb\n", [" a ", "b"]]],
        }
        for scenario, anchors in expected.items():
            for variant, anchor in zip("ABCD", anchors):
                self.assertEqual(freeze.fixtures(scenario, variant)["anchor"], anchor)
        sort_anchors = [
            ([(2, "a"), (1, "b")], ["b", "a"]),
            ([(1, "a"), (1, "b")], ["a", "b"]), ([], []),
            ([(0, "a"), (-1, "b"), (0, "c")], ["b", "a", "c"]),
        ]
        merge_anchors = [
            ({"enabled": True}, {"enabled": False}, {"enabled": False}),
            ({"n": 8}, {"n": 0}, {"n": 0}),
            ({"a": 1}, {"b": 2}, {"a": 1, "b": 2}),
            ({"label": "x"}, {"label": ""}, {"label": ""}),
        ]
        for variant, (records, ids), (left, right, merged) in zip(
                "ABCD", sort_anchors, merge_anchors):
            anchor = freeze.fixtures("S03", variant)["anchor"]
            self.assertEqual([(r["k"], r["id"]) for r in anchor["input"]], records)
            self.assertEqual([r["id"] for r in anchor["expected"]], ids)
            self.assertTrue(all(r in anchor["input"] for r in anchor["expected"]))
            self.assertEqual(freeze.fixtures("S04", variant)["anchor"],
                             {"left": left, "right": right, "expected": merged})

    def test_every_empty_anchor_has_nonempty_defect_regression(self):
        for scenario, variant in (("S02", "C"), ("S03", "C"), ("S05", "C")):
            data = freeze.fixtures(scenario, variant)
            self.assertTrue(data["regressions"])
            for case in data["regressions"]:
                if scenario == "S03":
                    self.assertTrue(case["input"])
            self.assertNotEqual(freeze.source(scenario, variant),
                                freeze.source(scenario, variant, True))

    def test_distinct_variant_sources_data_and_prompts(self):
        assets = freeze.render()
        for scenario in freeze.TASKS:
            for suffix in ("project/src/lib.rs", "project/fixtures/input.json", "prompt.txt"):
                values = [assets[f"fixtures/{scenario}-{variant}/{suffix}"] for variant in "ABCD"]
                self.assertEqual(len(set(values)), 4)

    def test_workspace_has_no_oracle_and_only_fixed_paths(self):
        for entry in self.manifest["workflows"]:
            self.assertEqual(set(entry["workspace_files"]), check_suite.PROJECT_PATHS)
            for path, reference in entry["workspace_files"].items():
                self.assertTrue(reference["path"].startswith(f"fixtures/{entry['id']}/project/"))
                self.assertNotIn("oracle", path)
            self.assertTrue(all(r["path"].startswith(f"oracles/{entry['id']}/")
                                for r in entry["oracle"].values()))
            cargo = check_suite.read_asset(check_suite.ROOT,
                                          entry["workspace_files"]["Cargo.toml"]).decode()
            self.assertNotIn("[dependencies]", cargo)

    def test_reference_patch_changes_only_source_and_matches_private_reference(self):
        for entry in self.manifest["workflows"]:
            old = check_suite.read_asset(check_suite.ROOT,
                                        entry["workspace_files"]["src/lib.rs"]).decode()
            patch = check_suite.read_asset(check_suite.ROOT, entry["oracle"]["patch"]).decode()
            new = check_suite.apply_reference_patch(old, patch)
            self.assertNotEqual(old, new)
            self.assertEqual(new.encode(),
                             check_suite.read_asset(check_suite.ROOT, entry["oracle"]["reference"]))
            with self.assertRaises(ValueError):
                check_suite.apply_reference_patch(old, patch.replace("b/src/lib.rs", "b/elsewhere"))
            with self.assertRaises(ValueError):
                check_suite.apply_reference_patch("tampered\n" + old, patch)

    def test_digests_and_symlinks_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "file").write_bytes(b"frozen\n")
            reference = {"path": "file", "sha256": freeze.digest(b"frozen\n")}
            self.assertEqual(check_suite.read_asset(root, reference), b"frozen\n")
            (root / "file").write_bytes(b"changed\n")
            with self.assertRaises(ValueError):
                check_suite.read_asset(root, reference)
            (root / "link").symlink_to("file")
            with self.assertRaises(ValueError):
                check_suite.read_asset(root, {"path": "link", "sha256": reference["sha256"]})

    def test_unsafe_paths_rejected(self):
        for path in ("", "../src/lib.rs", "/etc/passwd", "a/../b", "a//b",
                     "a/./b", "a\\b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                check_suite.safe_relative(path)

    def test_unregistered_coverage_and_source_mutations_rejected(self):
        assets = freeze.render()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path, content in assets.items():
                destination = root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
            changed_manifest = copy.deepcopy(self.manifest)
            changed_manifest["workflows"].pop()
            (root / "manifest.json").write_bytes(freeze.json_bytes(changed_manifest))
            with self.assertRaises(ValueError):
                check_suite.validate_suite(root)
            (root / "manifest.json").write_bytes(assets["manifest.json"])
            source_path = "fixtures/S01-A/project/src/lib.rs"
            (root / source_path).write_bytes(b"unregistered source")
            with self.assertRaises(ValueError):
                check_suite.validate_suite(root)
            (root / source_path).write_bytes(assets[source_path])
            (root / "fixtures/S01-A/project/build.rs").write_bytes(b"")
            with self.assertRaises(ValueError):
                check_suite.validate_suite(root)

    def test_fixed_subprocess_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = check_suite.clean_environment(root)
            with self.assertRaisesRegex(ValueError, "trusted_fixture_timeout"):
                check_suite.run_fixed([sys.executable, "-c", "import time; time.sleep(5)"],
                                      root, env, 0.1)

    def test_environment_does_not_inherit_credentials_or_cargo_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            canaries = {"VENICE_API_KEY": "synthetic-only", "OPENAI_API_KEY": "synthetic-only",
                        "AWS_SECRET_ACCESS_KEY": "synthetic-only", "CARGO_TOKEN": "synthetic-only",
                        "CARGO_HOME": "/untrusted/config", "RUSTC_WRAPPER": "/untrusted/wrapper",
                        "HTTP_PROXY": "synthetic-only", "HTTPS_PROXY": "synthetic-only",
                        "BASH_ENV": "/untrusted/rc", "LD_PRELOAD": "/untrusted/library"}
            with mock.patch.dict(os.environ, {
                **canaries, "NIX_BUILD_TOP": "/build", "RUSTUP_TOOLCHAIN": "nightly"
            }):
                env = check_suite.clean_environment(Path(directory))
            self.assertFalse((set(canaries) - {"CARGO_HOME"}) & env.keys())
            self.assertEqual(env["CARGO_HOME"], str(Path(directory) / "cargo-home"))
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["NIX_BUILD_TOP"], "/build")
            self.assertEqual(env["RUSTUP_TOOLCHAIN"], "1.88.0")

    def test_integration_subchecks_do_not_count_as_workflows(self):
        refs = self.manifest["integration_subchecks"]
        self.assertEqual(len(refs), 4)
        cases = [json.loads(check_suite.read_asset(check_suite.ROOT, r)) for r in refs]
        self.assertEqual({c["id"] for c in cases},
                         {"I01-compaction", "I02-auxiliary", "I03-cancel", "I04-timeout"})
        self.assertEqual(self.manifest["integration_status"], "preregistered_not_executed")
        self.assertEqual(self.manifest["model_evaluation_status"], "not_run")


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.entry = check_suite.validate_suite()["workflows"][0]
        self.events = [
            {"calls": [
                {"id": "read-source", "name": "read_file",
                 "arguments": {"path": "src/lib.rs"}, "result": {"ok": True}},
                {"id": "read-data", "name": "read_file",
                 "arguments": {"path": "fixtures/input.json"}, "result": {"ok": True}},
            ]},
            {"calls": [{"id": "patch", "name": "replace_text",
                        "arguments": {"path": "src/lib.rs", "old_text": "left - right",
                                      "new_text": "left + right"}, "result": {"ok": True}}]},
            {"calls": [{"id": "tests", "name": "run_tests", "arguments": {},
                        "result": {"ok": True, "exit_code": 0, "tests_passed": 2, "tests_failed": 0}}]},
            {"final": "Corrected addition; the regression tests passed."},
        ]

    def test_separate_read_patch_test_rounds(self):
        check_suite.validate_trace(self.entry, self.events)

    def test_batched_calls_are_one_round(self):
        batched = [{"calls": [c for e in self.events[:-1] for c in e["calls"]]},
                   self.events[-1]]
        with self.assertRaises(ValueError):
            check_suite.validate_trace(self.entry, batched)

    def test_missing_read_patch_test_or_final(self):
        for index in range(4):
            events = copy.deepcopy(self.events)
            del events[index]
            with self.subTest(index=index), self.assertRaises(ValueError):
                check_suite.validate_trace(self.entry, events)

    def test_missing_fixture_read(self):
        self.events[0]["calls"].pop()
        with self.assertRaises(ValueError):
            check_suite.validate_trace(self.entry, self.events)

    def test_no_arbitrary_shell_or_tool_arguments(self):
        mutations = [
            ("name", "shell"),
            ("arguments", {"command": "cargo test"}),
            ("arguments", {"path": "../src/lib.rs", "old_text": "x", "new_text": "y"}),
            ("arguments", {"path": "tests/regression.rs", "old_text": "x", "new_text": "y"}),
            ("arguments", {"path": "src/lib.rs", "old_text": "x", "new_text": "x"}),
        ]
        for field, value in mutations:
            events = copy.deepcopy(self.events)
            events[1]["calls"][0][field] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                check_suite.validate_trace(self.entry, events)
        self.events[2]["calls"][0]["arguments"] = {"argv": ["true"]}
        with self.assertRaises(ValueError):
            check_suite.validate_trace(self.entry, self.events)

    def test_test_after_last_edit_and_success_required(self):
        for result in ({"ok": False}, {"ok": True, "exit_code": 101},
                       {"ok": True, "exit_code": 0, "tests_passed": 0, "tests_failed": 0}):
            events = copy.deepcopy(self.events)
            events[2]["calls"][0]["result"] = result
            with self.subTest(result=result), self.assertRaises(ValueError):
                check_suite.validate_trace(self.entry, events)
        events = copy.deepcopy(self.events)
        extra = copy.deepcopy(events[1])
        extra["calls"][0]["id"] = "second-patch"
        events.insert(-1, extra)
        with self.assertRaises(ValueError):
            check_suite.validate_trace(self.entry, events)
        events = copy.deepcopy(self.events)
        extra = copy.deepcopy(events[2])
        extra["calls"][0]["id"] = "failed-later-tests"
        extra["calls"][0]["result"] = {"ok": False, "exit_code": 101}
        events.insert(-1, extra)
        with self.assertRaises(ValueError):
            check_suite.validate_trace(self.entry, events)

    def test_call_ids_are_unique(self):
        self.events[1]["calls"][0]["id"] = "read-source"
        with self.assertRaises(ValueError):
            check_suite.validate_trace(self.entry, self.events)

    def test_fixed_test_output_counts(self):
        self.assertEqual(check_suite.test_counts("test result: FAILED. 1 passed; 2 failed;",
                                                failed=True), [(1, 2)])
        self.assertEqual(check_suite.test_counts("error: could not compile", failed=True), [])


if __name__ == "__main__":
    unittest.main()
