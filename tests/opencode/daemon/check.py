"""Independent actual-daemon capture oracles; print method names/counts only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / "../coding-profile/candidate-3/plan.json").read_text())
SCHEMAS = json.loads((HERE / "../schemas.json").read_text())
CAPTURE = None
SCENARIO = None


def load(name):
    return json.loads((CAPTURE / name).read_text())


class Wiring(unittest.TestCase):
    def test_actual_fixture_counters_and_no_daemon_inference_retry(self):
        result = load("fixture.json")
        count = 10 if SCENARIO == "happy" else 1
        self.assertEqual(result, {
            "schema_version": 1, "qualification": "runtime_plumbing_only",
            "inference_posts": count, "evidence_gets": count, "released": 10 if SCENARIO == "happy" else 0,
            "canary_leaks": 0, "native_tool_fields": 0, "credential_mismatches": 0,
        })
        execution = load("execution.json")
        self.assertEqual((execution["status"], execution["sdk_exit"], execution["fixture_exit"]), ("pass", 0, 0))
        self.assertEqual((execution["sdk_stdout_bytes"], execution["sdk_stderr_bytes"]), (0, 0))

    def test_hostile_output_releases_nothing(self):
        if SCENARIO == "happy":
            self.skipTest("happy path")
        result = load("denial.json")
        self.assertEqual(result["status"], "pass")
        self.assertEqual((result["released_text"], result["released_tools"]), (0, 0))
        self.assertGreaterEqual(result["native_requests"], 1)
        self.assertLessEqual(result["native_requests"], 4)


class Happy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.requests, cls.responses, cls.cases = (load(name) for name in
            ("requests.json", "responses.json", "cases.json"))

    def test_exact_original_native_requests_and_unchanged_schemas(self):
        self.assertEqual(len(self.requests), 10)
        self.assertEqual(Counter(r["phase"] for r in self.requests), {case["id"]: 5 for case in PLAN["cases"]})
        self.assertEqual(Counter(r["body"]["model"] for r in self.requests), {"coding-main": 8, "coding-title": 2})
        allowed = {"model", "messages", "tools", "tool_choice", "parallel_tool_calls", "stream",
                   "stream_options", "max_tokens", "temperature", "top_p"}
        for request in self.requests:
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
            self.assertEqual(json.loads(request["body_utf8"]), request["body"])
            self.assertEqual(request["headers"]["authorization"], "Bearer TEEPORT_SYNTHETIC_CODING_KEY")
            self.assertEqual(request["headers"]["content-type"], "application/json")
            body = request["body"]
            self.assertLessEqual(body.keys(), allowed)
            self.assertIs(body["stream"], True)
            self.assertIs(body["parallel_tool_calls"], False)
            if body["model"] == "coding-main":
                self.assertEqual(sorted(tool["function"]["name"] for tool in body["tools"]), ["edit", "read", "shell", "write"])
                for tool in body["tools"]:
                    self.assertEqual(tool["function"]["parameters"], SCHEMAS[tool["function"]["name"]])
                    self.assertIs(tool["function"]["strict"], False)

    def test_complete_serial_histories_and_real_builtin_tool_states(self):
        for item in PLAN["cases"]:
            bodies = [r["body"] for r in self.requests if r["phase"] == item["id"] and r["body"]["model"] == "coding-main"]
            self.assertEqual([sum(m["role"] == "tool" for m in body["messages"]) for body in bodies], [0, 1, 2, 3])
            for body in bodies:
                pending = None
                used = set()
                for message in body["messages"]:
                    if pending:
                        self.assertEqual((message["role"], message["tool_call_id"]), ("tool", pending))
                        pending = None
                    elif message.get("tool_calls"):
                        self.assertEqual(len(message["tool_calls"]), 1)
                        pending = message["tool_calls"][0]["id"]
                        self.assertNotIn(pending, used)
                        used.add(pending)
                    else:
                        self.assertNotEqual(message["role"], "tool")
                self.assertIsNone(pending)
            parts = [part for message in self.cases[item["id"]]["messages"]
                     for part in message.get("content", []) if part.get("type") == "tool"]
            self.assertEqual(len(parts), 3)
            for part, planned in zip(parts, item["rounds"]):
                self.assertEqual(part["name"], planned["name"])
                self.assertEqual(part["state"]["status"], "completed")
                self.assertEqual(part["state"]["input"], planned["arguments"])
                self.assertIn(planned["result_canary"], "\n".join(p.get("text", "") for p in part["state"]["content"]))
                if planned["name"] == "shell":
                    self.assertEqual(part["state"]["metadata"]["exit"], 0)

    def test_exact_artifacts_readonly_inputs_titles_and_final_answers(self):
        for item in PLAN["cases"]:
            case = self.cases[item["id"]]
            self.assertEqual(case["status"], "completed")
            self.assertEqual(case["title"], item["title"])
            self.assertEqual(case["files"], {**item["initial_files"], **item["expected_files"]})
            assistants = [m for m in case["messages"] if m["type"] == "assistant"]
            final = assistants[-1]
            self.assertEqual(final["finish"], "stop")
            self.assertEqual("".join(p["text"] for p in final["content"] if p["type"] == "text"), item["final"])

    def test_original_actual_daemon_sse_and_translated_calls(self):
        self.assertEqual(len(self.responses), 10)
        self.assertEqual(sorted(r["request_index"] for r in self.responses), list(range(10)))
        ids = set()
        for response in self.responses:
            self.assertEqual(response["status"], 200)
            self.assertEqual(response["headers"]["content-type"].split(";")[0], "text/event-stream")
            frames = [line[6:] for line in response["wire"].splitlines() if line.startswith("data: ")]
            self.assertEqual(frames[-1], "[DONE]")
            values = [json.loads(frame) for frame in frames[:-1]]
            choices = [choice for value in values for choice in value.get("choices", [])]
            request = self.requests[response["request_index"]]
            item = next(case for case in PLAN["cases"] if case["id"] == request["phase"])
            round_ = sum(m["role"] == "tool" for m in request["body"]["messages"])
            call = request["body"]["model"] == "coding-main" and round_ < 3
            self.assertEqual([c["finish_reason"] for c in choices if c.get("finish_reason")],
                             ["tool_calls" if call else "stop"])
            deltas = [c.get("delta", {}) for c in choices]
            if call:
                calls = [c for delta in deltas for c in delta.get("tool_calls", [])]
                self.assertEqual(len(calls), 1)
                self.assertNotIn(calls[0]["id"], ids)
                ids.add(calls[0]["id"])
                self.assertEqual(calls[0]["function"]["name"], item["rounds"][round_]["name"])
                self.assertEqual(json.loads(calls[0]["function"]["arguments"]), item["rounds"][round_]["arguments"])
            else:
                expected = item["title"] if request["body"]["model"] == "coding-title" else item["final"]
                self.assertEqual("".join(delta.get("content", "") for delta in deltas), expected)

    def test_nonfixture_destinations_denied_before_sensitive_sends(self):
        summary = load("summary.json")
        self.assertEqual((summary["status"], summary["requests"], summary["deniedSensitiveRequests"]), ("completed", 10, 0))
        self.assertEqual(summary["deniedOrigins"], 0)
        self.assertEqual(summary["deniedDestinations"], [])
        self.assertEqual(summary["completion_source"], "external-daemon")
        self.assertIs(summary["sdk_fixture_server"], False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--scenario", choices=["happy", "plaintext", "malformed-cipher", "invalid-protected"], required=True)
    args = parser.parse_args()
    CAPTURE, SCENARIO = args.capture_dir, args.scenario
    suite = unittest.TestSuite()
    suite.addTest(Wiring("test_actual_fixture_counters_and_no_daemon_inference_retry"))
    if SCENARIO == "happy":
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(Happy))
    else:
        suite.addTest(Wiring("test_hostile_output_releases_nothing"))
    result = unittest.TestResult()
    suite.run(result)
    print(json.dumps({"status": "pass" if result.wasSuccessful() else "fail",
        "scenario": SCENARIO, "tests": result.testsRun,
        "failed_methods": [test.id().split(".")[-1] for test, _ in result.errors + result.failures]}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
