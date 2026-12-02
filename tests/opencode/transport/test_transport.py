"""Independent oracles for real SDK traffic to a synthetic loopback API."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
CAPTURE = HERE / "fixtures"
PHASES = frozenset({
    "serial", "reasoning", "reasoning-replay", "account-b", "account-a-again",
    "profile-restart", "compaction", "post-compaction", "auto-seed", "auto-compaction",
    "missing-done", "length", "invalid-tool-input", "retry-once", "unretryable",
    "ambiguous-noretry", "cancel", "summary-agent", "header-timeout", "chunk-timeout",
    "invalid-credential", "missing-credential", "choice-auto", "choice-none",
    "choice-required", "choice-named", "bad-max-alias", "bad-reasoning",
    "bad-parallel", "bad-stop", "bad-pattern",
})


def load(name):
    return json.loads((CAPTURE / name).read_text())


def serial(messages):
    used, pending = set(), None
    for message in messages:
        if pending is not None:
            if message["role"] != "tool" or message.get("tool_call_id") != pending:
                return False
            pending = None
            continue
        if message["role"] == "tool":
            return False
        calls = message.get("tool_calls", [])
        if calls:
            if len(calls) != 1 or calls[0]["id"] in used:
                return False
            pending = calls[0]["id"]
            used.add(pending)
    return pending is None


def tool_parts(messages):
    return [part for message in messages for part in message.get("content", [])
            if isinstance(part, dict) and part.get("type") == "tool"]


class Transport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.requests = load("requests.json")
        cls.messages = load("messages.json")
        cls.responses = load("responses.json")
        cls.summary = load("summary.json")
        cls.counts = Counter(r["phase"] for r in cls.requests)

    def phase(self, phase):
        return [r for r in self.requests if r["phase"] == phase]

    def test_fixture_integrity(self):
        config = load("configuration.json")
        automatic = load("automatic-configuration.json")
        self.assertTrue(automatic == {**config, "compaction": {**config["compaction"], "auto": True}},
                        "automatic-profile-drift")
        self.assertEqual(config["permissions"], [
            {"action": "*", "resource": "*", "effect": "deny"},
            *({"action": "read", "resource": f"fixture-{n}.txt", "effect": "allow"} for n in (1, 2, 3)),
        ])
        for model in config["providers"]["teeport"]["models"].values():
            self.assertEqual(model["capabilities"]["reasoning"], {"supported": False})
        if CAPTURE == HERE / "fixtures":
            manifest = load("manifest.json")
            for name, digest in manifest["sha256"].items():
                self.assertEqual(hashlib.sha256((CAPTURE / name).read_bytes()).hexdigest(), digest)
            self.assertEqual(manifest["source_revision"], "81e5d488bcc24575cf27c8fd5754b70f598ff27b")
            self.assertEqual(manifest["runtime_nar_hash"], "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=")
            diagnostic = json.loads((HERE / "codec-evidence.json").read_text())
            self.assertEqual(diagnostic["sha256"]["requests"], manifest["sha256"]["requests.json"])
            self.assertIsNone(diagnostic["candidate_revision"])
            self.assertEqual(diagnostic["sha256"]["probe_source"],
                             hashlib.sha256((HERE / "codec_probe.rs").read_bytes()).hexdigest())

    def test_complete_case_inventory(self):
        expected = {
            "serial": 5, "reasoning": 1, "reasoning-replay": 1, "account-b": 1,
            "account-a-again": 1, "profile-restart": 1, "compaction": 1, "post-compaction": 1,
            "missing-done": 1, "length": 3, "invalid-tool-input": 2, "retry-once": 2,
            "unretryable": 1, "cancel": 1, "summary-agent": 2, "header-timeout": 4,
            "chunk-timeout": 4, "invalid-credential": 1, "missing-credential": 1,
            "choice-auto": 1, "choice-none": 1, "choice-required": 1, "choice-named": 1,
            "bad-max-alias": 1, "bad-reasoning": 1, "bad-parallel": 1, "bad-stop": 1, "bad-pattern": 1,
            "auto-seed": 1, "auto-compaction": 2, "ambiguous-noretry": 1,
        }
        self.assertEqual(self.counts, expected)
        self.assertEqual(len(self.requests), 47)

    def test_actual_http_and_original_json_bytes(self):
        for request in self.requests:
            headers = request["headers"]
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
            self.assertEqual(headers["host"], "127.0.0.1:8787")
            self.assertEqual(headers["content-type"], "application/json")
            self.assertNotIn("content-encoding", headers)
            self.assertTrue(json.loads(request["body_utf8"]) == request["body"], "json-body-mismatch")
            self.assertEqual(int(headers["content-length"]), len(request["body_utf8"].encode()))

    def test_supported_fields_are_not_filtered(self):
        fields = {"model", "messages", "tools", "tool_choice", "parallel_tool_calls", "stream",
                  "stream_options", "max_tokens", "temperature", "top_p", "n"}
        for request in self.requests:
            if request["phase"].startswith("bad-"):
                continue
            body = request["body"]
            self.assertLessEqual(set(body), fields)
            self.assertIs(body["stream"], True)
            self.assertEqual(body["stream_options"], {"include_usage": True})
            self.assertIs(body["parallel_tool_calls"], False)

    def test_real_builtin_read_schema_is_unchanged(self):
        original = json.loads((HERE.parent / "schemas.json").read_text())
        for request in self.requests:
            for tool in request["body"].get("tools", []):
                self.assertEqual(tool["type"], "function")
                name = tool["function"]["name"]
                self.assertTrue(name in ("read", "subagent"), "unqualified-tool")
                self.assertTrue(tool["function"]["parameters"] == original[name], "schema-drift")
                if name == "subagent":
                    self.assertEqual(request["phase"], "bad-pattern")

    def test_three_actual_serial_tool_rounds(self):
        calls = [r["body"] for r in self.phase("serial") if r["body"]["model"] == "fixture-main"]
        self.assertEqual([len(body["messages"]) for body in calls], [2, 4, 6, 8])
        for round_number, body in enumerate(calls):
            self.assertTrue(serial(body["messages"]))
            results = [m for m in body["messages"] if m["role"] == "tool"]
            self.assertEqual(len(results), round_number)
            for index, result in enumerate(results, 1):
                self.assertTrue(f"TEEPORT_RESULT_CANARY_{index}" in result["content"], "result-canary")

    def test_builtin_execution_and_unicode_answer(self):
        parts = tool_parts(self.messages["serial"])
        self.assertEqual(len(parts), 3)
        self.assertTrue(all(p["name"] == "read" and p["state"]["status"] == "completed" for p in parts))
        text = json.dumps(self.messages["serial"], ensure_ascii=False)
        self.assertTrue("TEEPORT_FINAL_CANARY π" in text, "final-canary")

    def test_hidden_title_and_manual_compaction_route(self):
        self.assertEqual([r["body"]["model"] for r in self.phase("compaction")], ["fixture-compaction"])
        titles = [r for r in self.requests if r["body"]["model"] == "fixture-title"]
        self.assertEqual(len(titles), 2)
        for request in titles + self.phase("compaction"):
            self.assertTrue("reasoning_effort" not in request["body"], "reasoning-control")
            self.assertTrue("max_completion_tokens" not in request["body"], "token-alias")
        self.assertTrue("<summary>" in json.dumps(self.phase("post-compaction")[0]["body"]), "summary-wrapper")
        self.assertEqual([r["body"]["model"] for r in self.phase("auto-compaction")],
                         ["fixture-compaction", "fixture-main"])
        self.assertTrue(any(m["type"] == "compaction" for m in self.messages["automatic"]), "automatic-compaction")

    def test_explicit_summary_agent_route(self):
        self.assertEqual(Counter(r["body"]["model"] for r in self.phase("summary-agent")),
                         {"fixture-summary": 1, "fixture-title": 1})

    def test_reasoning_replay_is_explicit_scalar(self):
        body = self.phase("reasoning-replay")[0]["body"]
        messages = [m for m in body["messages"] if m.get("reasoning_content") == "TEEPORT_REASONING_CANARY"]
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["role"], "assistant")
        self.assertTrue(messages[0]["content"] == "TEEPORT_FINAL_CANARY π", "reasoning-text-preservation")
        for message in body["messages"]:
            self.assertTrue("reasoning" not in message, "reasoning-alias")
            self.assertTrue("reasoning_details" not in message, "structured-reasoning")

    def test_sequential_account_switch_and_restart(self):
        for phase, key in [("serial", "A"), ("account-b", "B"), ("account-a-again", "A"),
                           ("profile-restart", "A")]:
            for request in self.phase(phase):
                self.assertTrue(request["headers"]["authorization"] == "Bearer TEEPORT_SYNTHETIC_BEARER_" + key,
                                "credential-mismatch")
        self.assertEqual(self.messages["persistedSyntheticCredentials"], 2)
        self.assertEqual(self.messages["separateProfileCredentials"], 0)

    def test_invalid_and_missing_credentials_reach_only_local_denial(self):
        self.assertTrue(self.phase("invalid-credential")[0]["headers"]["authorization"] ==
                        "Bearer TEEPORT_SYNTHETIC_INVALID", "invalid-credential-mismatch")
        self.assertTrue("authorization" not in self.phase("missing-credential")[0]["headers"], "missing-auth-header")
        self.assertEqual(self.messages["missingCredentialSends"], 1)
        for phase in ("invalid-credential", "missing-credential"):
            self.assertEqual([r["status"] for r in self.responses if r["phase"] == phase], [401])

    def test_actual_function_choice_wire_forms(self):
        for choice in ("auto", "none", "required"):
            self.assertEqual(self.phase("choice-" + choice)[0]["body"]["tool_choice"], choice)
        self.assertTrue(self.phase("choice-named")[0]["body"]["tool_choice"] ==
                        {"type": "function", "function": {"name": "read"}}, "named-choice")

    def test_unmodified_incompatible_profiles_remain_negative(self):
        self.assertTrue("max_completion_tokens" in self.phase("bad-max-alias")[0]["body"], "missing-negative-alias")
        self.assertEqual(self.phase("bad-reasoning")[0]["body"]["reasoning_effort"], "low")
        self.assertIs(self.phase("bad-parallel")[0]["body"]["parallel_tool_calls"], True)
        self.assertEqual(self.phase("bad-stop")[0]["body"]["stop"], ["TEEPORT_STOP_CANARY"])
        schema = self.phase("bad-pattern")[0]["body"]["tools"][0]["function"]["parameters"]
        self.assertEqual(schema["properties"]["sessionID"]["pattern"], "^ses")

    def test_finish_marker_and_length_are_observations_not_teeport_acceptance(self):
        wire = next(r["wire"] for r in self.responses if r["phase"] == "missing-done")
        self.assertTrue("[DONE]" not in wire, "unexpected-terminal-marker")
        self.assertTrue("TEEPORT_FINAL_CANARY" in json.dumps(self.messages["missing-done"]), "missing-done-behavior")
        continuation = self.phase("length")
        self.assertEqual(len(continuation), 3)
        self.assertLess(len(continuation[0]["body"]["messages"]), len(continuation[-1]["body"]["messages"]))
        self.assertEqual(self.messages["length"][-1]["outcome"], "failed")

    def test_malformed_tool_argument_is_not_a_completed_tool_execution(self):
        invalid = [part for part in tool_parts(self.messages["invalid-tool-input"]) if part["id"] == "call_tp_invalid"]
        self.assertEqual(len(invalid), 1)
        self.assertEqual(invalid[0]["state"]["status"], "error")
        self.assertTrue(invalid[0]["state"]["input"] == {"path": 1}, "negative-input-drift")
        self.assertTrue("output" not in invalid[0]["state"], "malformed-tool-output")

    def test_retry_and_nonretryable_status_counts(self):
        self.assertEqual([r["status"] for r in self.responses if r["phase"] == "retry-once"], [503, 200])
        self.assertEqual([r["status"] for r in self.responses if r["phase"] == "unretryable"], [400])
        self.assertEqual([r["status"] for r in self.responses if r["phase"] == "ambiguous-noretry"], [503])
        self.assertEqual(self.counts["ambiguous-noretry"], 1)
        self.assertEqual(next(r["headers"]["x-should-retry"] for r in self.responses if r["phase"] == "ambiguous-noretry"),
                         "false")
        for response in self.responses:
            if response["status"] >= 400:
                self.assertEqual(response["headers"]["content-type"], "application/json;charset=utf-8")
                self.assertTrue("error" in json.loads(response["wire"]), "synthetic-error-shape")

    def test_actual_retry_policy_caps_huge_retry_after_without_waiting(self):
        decisions = self.messages["retryPolicy"]
        self.assertEqual(len(decisions), 11)
        for attempt, decision in enumerate(decisions[:10], 2):
            self.assertEqual(decision, {"attempt": attempt, "delay": 900000, "retry": True})
        self.assertIsNone(decisions[10])

    def test_cancel_suppresses_new_content(self):
        messages = self.messages["cancel"]
        start = max(index for index, m in enumerate(messages) if m.get("text") == "TEEPORT_CANCEL_CANARY")
        for message in messages[start + 1:]:
            self.assertTrue(not message.get("content"), "cancel-content-release")
        self.assertEqual(self.counts["cancel"], 1)

    def test_native_header_and_chunk_timeout_caps(self):
        for phase in ("header-timeout", "chunk-timeout"):
            self.assertEqual(self.counts[phase], 4)
            self.assertEqual(self.messages[phase][-1]["outcome"], "failed")
            for message in self.messages[phase]:
                self.assertTrue(not message.get("content"), "timeout-content-release")
            self.assertGreaterEqual(self.messages[phase + "-elapsed-ms"], 1000)
            self.assertLess(self.messages[phase + "-elapsed-ms"], 30000)

    def test_nonfixture_probes_are_denied_before_socket_send(self):
        self.assertEqual(set(self.summary["deniedDestinations"]), {
            "http://127.0.0.1:1234/api/v1/models",
            "http://127.0.0.1:11434/api/tags",
            "http://127.0.0.1:8000/health",
        })
        self.assertEqual(self.summary["deniedSensitiveRequests"], 0)
        self.assertEqual(self.summary["requests"], 47)
        self.assertGreaterEqual(self.summary["deniedOrigins"], 3)


def summary_only():
    """Report fixed oracle identifiers and numeric aggregates, never assertion text."""
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Transport).run(result)
    known = frozenset(unittest.defaultTestLoader.getTestCaseNames(Transport))
    failed = []
    for test, _detail in result.failures + result.errors:
        name = getattr(test, "_testMethodName", "")
        failed.append(name if name in known else "oracle_setup_error")
    counts = Counter()
    elapsed = {}
    try:
        requests = load("requests.json")
        for request in requests:
            phase = request.get("phase")
            counts[phase if isinstance(phase, str) and phase in PHASES else "unknown_phase"] += 1
        messages = load("messages.json")
        for name in ("header-timeout-elapsed-ms", "chunk-timeout-elapsed-ms"):
            value = messages.get(name)
            if type(value) is int and 0 <= value <= 180000:
                elapsed[name] = value
    except Exception:
        # Malformed or partial captures fail the oracles; their payload stays private.
        pass
    print(json.dumps({
        "oracle_tests": result.testsRun,
        "failed_methods": sorted(set(failed)),
        "phase_counts": dict(sorted(counts.items())),
        "elapsed_ms": elapsed,
    }, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", type=Path, default=CAPTURE)
    parser.add_argument("--summary-only", action="store_true")
    args, remaining = parser.parse_known_args()
    CAPTURE = args.capture_dir.resolve()
    if args.summary_only:
        raise SystemExit(summary_only())
    unittest.main(argv=[sys.argv[0], *remaining])
