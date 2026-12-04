"""Independent actual-daemon capture oracles; print method names/counts only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import unittest

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / "../coding-profile/candidate-3/plan.json").read_text())
SCHEMAS = json.loads((HERE / "../schemas.json").read_text())
CAPTURE = None
SCENARIO = None


def load(name):
    return json.loads((CAPTURE / name).read_text())


def strict_json(raw):
    def unique_pairs(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("duplicate_json_key")
            result[name] = value
        return result
    def nonfinite(_):
        raise ValueError("nonfinite_json")
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=nonfinite)


def decode_sse(wire):
    frames = wire.split("\n\n")
    if (frames[-1] != "" or len(frames) < 3 or frames[-2] != "data: [DONE]"
            or any(not frame.startswith("data: ") or "\n" in frame for frame in frames[:-2])):
        raise ValueError("invalid_sse_framing")
    values = [strict_json(frame[6:]) for frame in frames[:-2]]
    choices, finished, usage_events = [], False, 0
    identity = None
    for value in values:
        if (not isinstance(value, dict)
                or not {"id", "object", "created", "model", "choices"} <= value.keys()
                or not value.keys() <= {"id", "object", "created", "model", "choices", "usage"}
                or value["object"] != "chat.completion.chunk"
                or not isinstance(value["id"], str) or not value["id"]
                or type(value["created"]) is not int or value["created"] < 0
                or not isinstance(value["model"], str)
                or not isinstance(value["choices"], list) or len(value["choices"]) > 1):
            raise ValueError("invalid_chunk")
        current = (value["id"], value["created"], value["model"])
        if identity is not None and current != identity:
            raise ValueError("changed_chunk_identity")
        identity = current
        if not value["choices"]:
            usage_events += 1
            if not finished or usage_events > 1:
                raise ValueError("misplaced_usage")
            continue
        choice = value["choices"][0]
        if (finished or set(choice) != {"index", "delta", "finish_reason"}
                or type(choice["index"]) is not int or choice["index"] != 0
                or not isinstance(choice["delta"], dict)
                or not choice["delta"].keys() <= {"role", "content", "tool_calls"}):
            raise ValueError("invalid_choice")
        delta = choice["delta"]
        if not choices and delta != {"role": "assistant"}:
            raise ValueError("missing_assistant_role")
        if choices and "role" in delta:
            raise ValueError("repeated_assistant_role")
        if "content" in delta and not isinstance(delta["content"], str):
            raise ValueError("invalid_text_delta")
        if choice["finish_reason"] is not None:
            if choice["finish_reason"] not in ("stop", "tool_calls") or delta:
                raise ValueError("invalid_terminal_delta")
            finished = True
        choices.append(choice)
    if not finished:
        raise ValueError("missing_finish")
    return values, choices


def assemble_call(deltas):
    """Decode Teeport's one-call SSE header plus argument-only fragments."""
    fragments = []
    for delta in deltas:
        if not delta.keys() <= {"role", "tool_calls"}:
            raise ValueError("mixed_call_content")
        calls = delta.get("tool_calls", [])
        if not isinstance(calls, list) or len(calls) > 1:
            raise ValueError("ambiguous_call_delta")
        fragments.extend(calls)
    if not fragments:
        raise ValueError("missing_call")
    first = fragments[0]
    if (set(first) != {"index", "id", "type", "function"}
            or type(first["index"]) is not int or first["index"] != 0
            or first["type"] != "function" or not isinstance(first["id"], str)
            or re.fullmatch(r"call_tp_[0-9a-f]{32}", first["id"]) is None
            or set(first["function"]) != {"name", "arguments"}
            or first["function"]["arguments"] != ""
            or not isinstance(first["function"]["name"], str) or not first["function"]["name"]):
        raise ValueError("invalid_call_header")
    arguments = []
    for index, fragment in enumerate(fragments):
        if index and (set(fragment) != {"index", "function"}
                      or set(fragment["function"]) != {"arguments"}):
            raise ValueError("invalid_call_continuation")
        if (type(fragment["index"]) is not int or fragment["index"] != 0
                or not isinstance(fragment["function"]["arguments"], str)):
            raise ValueError("invalid_call_fragment")
        arguments.append(fragment["function"]["arguments"])
    raw = "".join(arguments)
    if len(raw.encode()) > 1048576:
        raise ValueError("call_arguments_limit")
    parsed = strict_json(raw)
    return first["id"], first["function"]["name"], parsed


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
            values, choices = decode_sse(response["wire"])
            request = self.requests[response["request_index"]]
            item = next(case for case in PLAN["cases"] if case["id"] == request["phase"])
            self.assertTrue(all(value["model"] == request["body"]["model"] for value in values))
            round_ = sum(m["role"] == "tool" for m in request["body"]["messages"])
            call = request["body"]["model"] == "coding-main" and round_ < 3
            self.assertEqual([c["finish_reason"] for c in choices if c.get("finish_reason")],
                             ["tool_calls" if call else "stop"])
            self.assertEqual(choices[-1]["finish_reason"], "tool_calls" if call else "stop")
            self.assertTrue(all(c["index"] == 0 for c in choices))
            deltas = [c.get("delta", {}) for c in choices]
            if call:
                call_id, name, arguments = assemble_call(deltas)
                self.assertNotIn(call_id, ids)
                ids.add(call_id)
                self.assertEqual(name, item["rounds"][round_]["name"])
                self.assertEqual(arguments, item["rounds"][round_]["arguments"])
            else:
                self.assertFalse(any(delta.get("tool_calls") for delta in deltas))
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
