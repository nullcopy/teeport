"""Synthetic oracle controls only; starts no SDK, daemon or network listener."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("daemon_check", HERE / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def render(frames):
    return "".join("data: " + json.dumps(frame, ensure_ascii=False) + "\n\n" for frame in frames) + "data: [DONE]\n\n"


def fragment_responses(responses, width):
    for response in responses:
        frames = []
        for line in response["wire"].splitlines():
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            value = json.loads(line[6:])
            choices = value.get("choices", [])
            if not choices:
                frames.append(value)
                continue
            delta = choices[0]["delta"]
            if "role" in delta:
                role = copy.deepcopy(value)
                role["choices"][0]["delta"] = {"role": delta.pop("role")}
                frames.append(role)
            calls = delta.get("tool_calls")
            if not calls:
                if delta or choices[0]["finish_reason"]:
                    frames.append(value)
                continue
            arguments = calls[0]["function"]["arguments"]
            calls[0]["function"]["arguments"] = ""
            frames.append(copy.deepcopy(value))
            for offset in range(0, len(arguments), width):
                value["choices"][0]["delta"] = {
                    "tool_calls": [{"index": 0, "function": {"arguments": arguments[offset:offset + width]}}]}
                frames.append(copy.deepcopy(value))
        response["wire"] = render(frames)


class Oracles(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        check.CAPTURE, check.SCENARIO = self.root, "happy"
        fixture = HERE / "../coding-profile/candidate-5/fixtures"
        self.data = {name: json.loads((fixture / name).read_text()) for name in
                     ("requests.json", "responses.json", "cases.json", "summary.json")}
        for index, response in enumerate(self.data["responses.json"]):
            response["request_index"] = index
        self.original_responses = copy.deepcopy(self.data["responses.json"])
        fragment_responses(self.data["responses.json"], 8192)
        self.data["summary.json"].update(completion_source="external-daemon", sdk_fixture_server=False,
                                        deniedOrigins=0, deniedDestinations=[])
        self.data["fixture.json"] = {
            "schema_version": 1, "qualification": "runtime_plumbing_only",
            "inference_posts": 10, "evidence_gets": 10, "released": 10,
            "canary_leaks": 0, "native_tool_fields": 0, "credential_mismatches": 0,
        }
        self.data["execution.json"] = {
            "status": "pass", "sdk_exit": 0, "fixture_exit": 0, "sdk_stdout_bytes": 0, "sdk_stderr_bytes": 0,
        }

    def tearDown(self):
        self.temporary.cleanup()

    def run_oracles(self, data):
        for name, value in data.items():
            (self.root / name).write_text(json.dumps(value))
        suite = unittest.TestSuite([check.Wiring("test_actual_fixture_counters_and_no_daemon_inference_retry")])
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(check.Happy))
        result = unittest.TestResult()
        suite.run(result)
        return result

    def test_explicitly_fabricated_unit_control_passes_six_methods(self):
        result = self.run_oracles(self.data)
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(result.testsRun, 6)

    def test_each_boundary_mutation_is_rejected(self):
        mutations = [
            lambda d: d["fixture.json"].update(inference_posts=11),
            lambda d: d["fixture.json"].update(evidence_gets=9),
            lambda d: d["fixture.json"].update(canary_leaks=1),
            lambda d: d["fixture.json"].update(native_tool_fields=1),
            lambda d: d["fixture.json"].update(credential_mismatches=1),
            lambda d: d["requests.json"][0]["body"].update(parallel_tool_calls=True),
            lambda d: d["requests.json"][0]["body"]["tools"][0]["function"].update(strict=True),
            lambda d: d["cases.json"]["repair-3"]["files"].update({"repair-3/sum.sh": "wrong"}),
            lambda d: d["cases.json"]["repair-3"].update(title="wrong"),
            lambda d: d["responses.json"][0].update(wire="data: [DONE]\n\n"),
            lambda d: d["summary.json"].update(deniedSensitiveRequests=1),
        ]
        for mutate in mutations:
            data = copy.deepcopy(self.data)
            mutate(data)
            self.assertFalse(self.run_oracles(data).wasSuccessful())

    def test_actual_encoder_header_and_argument_fragment_shape_passes(self):
        data = copy.deepcopy(self.data)
        data["responses.json"] = copy.deepcopy(self.original_responses)
        fragment_responses(data["responses.json"], 3)
        self.assertTrue(self.run_oracles(data).wasSuccessful())

    def test_call_fragment_ambiguity_and_incomplete_json_reject(self):
        call_id = "call_tp_" + "0" * 32
        good = [{"tool_calls": [{"index": 0, "id": call_id, "type": "function",
                                "function": {"name": "read", "arguments": ""}}]},
                {"tool_calls": [{"index": 0, "function": {"arguments": '{"path":'}}]},
                {"tool_calls": [{"index": 0, "function": {"arguments": '"synthetic"}'}}]}]
        self.assertEqual(check.assemble_call(good), (call_id, "read", {"path": "synthetic"}))
        mutations = [
            lambda d: d[1]["tool_calls"][0].update(index=1),
            lambda d: d[1]["tool_calls"][0].update(index=False),
            lambda d: d[1]["tool_calls"][0].update(id="second"),
            lambda d: d[1]["tool_calls"][0].update(type="function"),
            lambda d: d[1]["tool_calls"][0]["function"].update(name="shell"),
            lambda d: d[1]["tool_calls"][0].update(extra=True),
            lambda d: d[0]["tool_calls"][0].update(id="call_tp_" + "A" * 32),
            lambda d: d.append({"content": ""}),
            lambda d: d[1]["tool_calls"].append(copy.deepcopy(d[1]["tool_calls"][0])),
            lambda d: d.pop(),
            lambda d: d[2]["tool_calls"][0]["function"].update(arguments='"x","path":"duplicate"}'),
            lambda d: d[2]["tool_calls"][0]["function"].update(arguments='NaN}'),
            lambda d: d[2]["tool_calls"][0]["function"].update(arguments='"x"} trailing'),
        ]
        for mutate in mutations:
            changed = copy.deepcopy(good)
            mutate(changed)
            with self.assertRaises((ValueError, KeyError, TypeError)):
                check.assemble_call(changed)

    def test_unicode_argument_fragments_remain_exact(self):
        call_id = "call_tp_" + "1" * 32
        fragments = [{"tool_calls": [{"index": 0, "id": call_id, "type": "function",
                                     "function": {"name": "read", "arguments": ""}}]}]
        for value in ('{"path":"', "λ", "/", "δ", '"}'):
            fragments.append({"tool_calls": [{"index": 0, "function": {"arguments": value}}]})
        self.assertEqual(check.assemble_call(fragments), (call_id, "read", {"path": "λ/δ"}))

    def test_stream_finish_order_framing_and_mixed_text_reject(self):
        original = [json.loads(line[6:]) for line in self.data["responses.json"][0]["wire"].splitlines()
                    if line.startswith("data: ") and line != "data: [DONE]"]
        mutations = [
            lambda frames: frames.insert(2, frames.pop(3)),
            lambda frames: frames.insert(4, copy.deepcopy(frames[3])),
            lambda frames: frames[1]["choices"][0]["delta"].update(content="mixed"),
            lambda frames: frames[2]["choices"][0].update(index=False),
            lambda frames: frames.pop(2),
        ]
        for mutate in mutations:
            frames = copy.deepcopy(original)
            mutate(frames)
            data = copy.deepcopy(self.data)
            data["responses.json"][0]["wire"] = render(frames)
            self.assertFalse(self.run_oracles(data).wasSuccessful())
        for wire in (render(original).removesuffix("data: [DONE]\n\n"),
                     render(original) + "data: {}\n\n"):
            data = copy.deepcopy(self.data)
            data["responses.json"][0]["wire"] = wire
            self.assertFalse(self.run_oracles(data).wasSuccessful())

    def test_hostile_fixture_must_really_infer_and_release_nothing(self):
        check.SCENARIO = "plaintext"
        fixture = {"schema_version": 1, "qualification": "runtime_plumbing_only",
                   "inference_posts": 1, "evidence_gets": 1, "released": 0,
                   "canary_leaks": 0, "native_tool_fields": 0, "credential_mismatches": 0}
        self.data["fixture.json"] = fixture
        self.data["denial.json"] = {"status": "pass", "released_text": 0, "released_tools": 0, "native_requests": 1}
        for name, value in self.data.items():
            (self.root / name).write_text(json.dumps(value))
        for field, value in (("released", 1), ("inference_posts", 0), ("evidence_gets", 0)):
            changed = {**fixture, field: value}
            (self.root / "fixture.json").write_text(json.dumps(changed))
            result = unittest.TestResult()
            check.Wiring("test_actual_fixture_counters_and_no_daemon_inference_retry").run(result)
            self.assertFalse(result.wasSuccessful())


if __name__ == "__main__":
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Oracles).run(result)
    print(json.dumps({"tests": result.testsRun, "status": "pass" if result.wasSuccessful() else "fail",
                     "failed_methods": [test.id().split(".")[-1] for test, _ in result.errors + result.failures]}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
