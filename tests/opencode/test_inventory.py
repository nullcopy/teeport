"""Independent assertions about captured schemas and the serial wire subset."""
import copy
import json
from pathlib import Path
import re
import unittest

import extract
import history

HERE = Path(__file__).resolve().parent


def load(name):
    return json.loads((HERE / name).read_text())


def serial(messages):
    """Independent oracle for Teeport's complete serial history, not a codec."""
    used = set()
    pending = None
    for msg in messages:
        if pending is not None:
            if msg["role"] != "tool" or msg.get("tool_call_id") != pending:
                return False
            pending = None
            continue
        if msg["role"] == "tool":
            return False
        calls = msg.get("tool_calls", [])
        if calls:
            if msg["role"] != "assistant" or len(calls) != 1:
                return False
            call = calls[0]
            if call["id"] in used:
                return False
            used.add(call["id"])
            pending = call["id"]
    return pending is None


class Inventory(unittest.TestCase):
    def test_source_hashes_and_version(self):
        self.assertEqual(len(extract.verify()["files"]), 65)
        package = load("upstream/package.json")
        self.assertEqual(package["workspaces"]["catalog"]["effect"], "4.1.0")

    def test_slice_bounds(self):
        for entry in load("slices.json"):
            lines = (HERE / "upstream" / entry["path"]).read_text().splitlines()
            self.assertLessEqual(1, entry["first"])
            self.assertLessEqual(entry["first"], entry["last"])
            self.assertLessEqual(entry["last"], len(lines))

    def test_exact_supported_profile(self):
        schemas = load("schemas.json")
        self.assertEqual(set(schemas) - {"subagent", "opencode_session_interrupt"}, set(load("arguments.json")))
        self.assertEqual(len(schemas), 15)
        profile = load("profile.json")
        included = set(profile["captured_compatible"])
        incompatible = set(profile["captured_incompatible"])
        excluded = set(profile["excluded_unqualified_modules"])
        self.assertFalse(included & incompatible | included & excluded | incompatible & excluded)
        source = (HERE / "upstream/packages/core/src/plugin/internal.ts").read_text()
        registered = set(re.findall(r'from "\.\./tool/plugin/([^"]+)\.js"', source))
        self.assertEqual(len(registered), 25)
        self.assertEqual(registered, included | incompatible | excluded)
        for schema in schemas.values():
            self.assertEqual(schema["type"], "object")
            self.assertIs(schema["additionalProperties"], False)

    def test_constraints_are_preserved(self):
        schemas = load("schemas.json")
        self.assertEqual(schemas["grep"]["properties"]["pattern"]["minLength"], 1)
        self.assertEqual(schemas["glob"]["properties"]["limit"]["exclusiveMinimum"], 0)
        self.assertEqual(schemas["webfetch"]["properties"]["timeout"]["maximum"], 120)
        self.assertEqual(schemas["question"]["properties"]["questions"]["minItems"], 1)
        for name in ("subagent", "opencode_session_interrupt"):
            self.assertEqual(schemas[name]["properties"]["sessionID"]["pattern"], "^ses")

    def test_no_legacy_parameter_aliases(self):
        schemas = load("schemas.json")
        for module, name in load("profile.json")["captured_compatible"].items():
            source = (HERE / f"upstream/packages/core/src/tool/plugin/{module}.ts").read_text()
            self.assertRegex(source, rf'(?:export const name = |name: )"{re.escape(name)}"')
        interrupt = (HERE / "upstream/packages/core/src/tool/plugin/session-interrupt.ts").read_text()
        self.assertIn('name: "interrupt"', interrupt)
        self.assertIn('namespace: "opencode.session"', interrupt)
        for name in ("read", "write", "edit"):
            self.assertIn("path", schemas[name]["properties"])
            self.assertNotIn("filePath", schemas[name]["properties"])
        self.assertEqual(set(schemas["patch"]["properties"]), {"patchText"})
        self.assertEqual(set(schemas["skill"]["properties"]), {"id"})

    def test_synthetic_inputs_regenerate(self):
        self.assertEqual(load("history-inputs.json"), history.render())

    def test_serial_three_round_history_exact(self):
        transport = load("transport.json")
        expected = [{"role": "system", "content": "Synthetic system"},
                    {"role": "user", "content": "Synthetic task"}]
        self.assertEqual(transport["initial"]["messages"], expected)
        for n in range(1, 4):
            identity = f"call_tp_{n:032x}"
            expected += [
                {"role": "assistant", "content": None, "tool_calls": [
                    {"id": identity, "type": "function", "function": {
                        "name": "read", "arguments": f'{{"path":"fixture-{n}.txt"}}'}}]},
                {"role": "tool", "tool_call_id": identity, "content": f"Synthetic result {n}"},
            ]
            self.assertEqual(transport[f"serial_round_{n}"]["messages"], expected)
            self.assertTrue(serial(expected))

    def test_parallel_history_is_not_silently_serialized(self):
        wire = load("transport.json")["parallel"]["messages"]
        self.assertEqual(len(wire[2]["tool_calls"]), 2)
        self.assertFalse(serial(wire))

    def test_incomplete_compaction_histories_remain_incompatible(self):
        transport = load("transport.json")
        for name in ("orphan", "pending", "interposed"):
            with self.subTest(name=name):
                self.assertFalse(serial(transport[name]["messages"]))

    def test_duplicate_ids_reject_in_independent_oracle(self):
        wire = copy.deepcopy(load("transport.json")["serial_round_2"]["messages"])
        wire[4]["tool_calls"][0]["id"] = wire[2]["tool_calls"][0]["id"]
        wire[5]["tool_call_id"] = wire[3]["tool_call_id"]
        self.assertFalse(serial(wire))

    def test_explicit_reasoning_field(self):
        wire = load("transport.json")["reasoning"]["messages"][-1]
        self.assertEqual(wire, {"role": "assistant", "content": "Synthetic answer",
                                "reasoning_content": "Synthetic reasoning"})

    def test_late_system_is_provider_transform_not_teeport_transform(self):
        wire = load("transport.json")["late_system"]["messages"]
        self.assertEqual(wire[-1], {"role": "user", "content":
                         "Synthetic task\n<system-update>\nSynthetic &lt;update&gt;\n</system-update>"})


if __name__ == "__main__":
    unittest.main()
