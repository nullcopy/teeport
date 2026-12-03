"""Independent preregistered oracles; failures print names/counts, never payloads."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
CAPTURE = HERE / "fixtures"
HARNESS = HERE
PLAN = json.loads((HERE / "plan.json").read_text())


def configuration():
    result = json.loads((HERE / "configuration.json").read_text())
    if HARNESS != HERE:
        profile_root = HERE / "candidate-3" if HARNESS.name in ("candidate-4", "candidate-5", "candidate-6") else HARNESS
        profile = json.loads((profile_root / "profile.json").read_text())
        result["plugins"].append("-" + profile["disable_builtin"])
        if "permissions" in profile:
            result["permissions"] = profile["permissions"]
        if HARNESS.name == "candidate-6":
            successor = json.loads((HARNESS / "profile.json").read_text())
            result["plugins"].extend("-" + plugin for plugin in successor["disable_discovery"])
    return result


def load(name):
    return json.loads((CAPTURE / name).read_text())


def parts(messages):
    return [part for message in messages for part in message.get("content", [])
            if isinstance(part, dict) and part.get("type") == "tool"]


def text(parts):
    return "\n".join(p.get("text", "") for p in parts if p.get("type") == "text")


def serial(messages):
    pending, used = None, set()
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


class Coding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.requests = load("requests.json")
        cls.responses = load("responses.json")
        cls.cases = load("cases.json")
        cls.summary = load("summary.json")

    def test_preregistered_inventory_and_exact_original_capture(self):
        self.assertEqual(PLAN["expected_posts"], 10)
        self.assertEqual(PLAN["expected_rounds_per_case"], 3)
        self.assertEqual(len(self.requests), 10)
        self.assertEqual(len(self.responses), 10)
        self.assertEqual(Counter(r["phase"] for r in self.requests), {c["id"]: 5 for c in PLAN["cases"]})
        self.assertEqual(self.summary["status"], "completed")
        self.assertTrue(all(not r.get("fixture_rejected") for r in self.requests))
        for request in self.requests:
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
            self.assertEqual(request["headers"]["host"], "127.0.0.1:8787")
            self.assertEqual(request["headers"]["content-type"], "application/json")
            self.assertEqual(int(request["headers"]["content-length"]), len(request["body_utf8"].encode()))
            self.assertTrue(json.loads(request["body_utf8"]) == request["body"])
            self.assertEqual(request["headers"]["authorization"], "Bearer TEEPORT_SYNTHETIC_CODING_KEY")

    def test_profile_and_four_unmodified_source_schemas(self):
        actual = load("configuration.json")
        self.assertTrue(actual == configuration())
        schemas = json.loads((HERE.parent / "schemas.json").read_text())
        allowed = {"model", "messages", "tools", "tool_choice", "parallel_tool_calls", "stream",
                   "stream_options", "max_tokens", "temperature", "top_p", "n"}
        if HARNESS.name == "candidate-3":
            allowed = {"model", "messages", "tools", "stream", "stream_options", "max_tokens", "parallel_tool_calls"}
        if HARNESS.name in ("candidate-4", "candidate-5", "candidate-6"):
            allowed.remove("n")
        for request in self.requests:
            body = request["body"]
            self.assertLessEqual(set(body), allowed)
            self.assertIs(body["stream"], True)
            self.assertIs(body["parallel_tool_calls"], False)
            self.assertEqual(body["stream_options"], {"include_usage": True})
            self.assertNotIn("content-encoding", request["headers"])
            if body["model"] == "coding-main":
                tools = body["tools"]
                self.assertEqual(sorted(t["function"]["name"] for t in tools), ["edit", "read", "shell", "write"])
                for tool in tools:
                    self.assertEqual(tool["type"], "function")
                    if HARNESS.name == "candidate-3":
                        self.assertEqual(set(tool), {"type", "function"})
                        self.assertEqual(set(tool["function"]), {"name", "description", "parameters"})
                    if HARNESS.name in ("candidate-4", "candidate-5", "candidate-6"):
                        self.assertEqual(set(tool), {"type", "function"})
                        self.assertEqual(set(tool["function"]), {"name", "description", "parameters", "strict"})
                        self.assertIs(tool["function"]["strict"], False)
                    self.assertTrue(tool["function"]["parameters"] == schemas[tool["function"]["name"]])
            else:
                self.assertEqual(body["model"], "coding-title")
                self.assertFalse(body.get("tools"))

    def test_three_real_serial_tool_result_rounds_and_final(self):
        for item in PLAN["cases"]:
            calls = [r["body"] for r in self.requests
                     if r["phase"] == item["id"] and r["body"]["model"] == "coding-main"]
            self.assertEqual(len(calls), 4)
            for n, body in enumerate(calls):
                self.assertTrue(serial(body["messages"]))
                results = [m for m in body["messages"] if m["role"] == "tool"]
                self.assertEqual(len(results), n)
                for round_, result in zip(item["rounds"], results):
                    self.assertTrue(round_["result_canary"] in result["content"])
            messages = self.cases[item["id"]]["messages"]
            executed = parts(messages)
            self.assertEqual([p["name"] for p in executed], [r["name"] for r in item["rounds"]])
            self.assertEqual(len({p["id"] for p in executed}), 3)
            for part, round_ in zip(executed, item["rounds"]):
                self.assertEqual(part["state"]["status"], "completed")
                self.assertTrue(part["state"]["input"] == round_["arguments"])
                self.assertTrue(round_["result_canary"] in text(part["state"]["content"]))
            self.assertEqual(executed[-1]["state"]["metadata"]["exit"], 0)
            assistant = [m for m in messages if m["type"] == "assistant"]
            self.assertEqual(len(assistant), 4)
            self.assertEqual(assistant[-1]["finish"], "stop")
            self.assertEqual(text(assistant[-1]["content"]), item["final"])
            self.assertEqual([m["rawFinish"] for m in assistant], ["tool_calls", "tool_calls", "tool_calls", "stop"])

    def test_independent_file_artifacts_and_committed_title_barriers(self):
        for item in PLAN["cases"]:
            actual = self.cases[item["id"]]
            self.assertEqual(actual["status"], "completed")
            self.assertEqual(actual["title"], item["title"])
            expected = {**item["initial_files"], **item["expected_files"]}
            self.assertTrue(actual["files"] == expected)
            titles = [r for r in self.requests if r["phase"] == item["id"] and r["body"]["model"] == "coding-title"]
            self.assertEqual(len(titles), 1)
            self.assertTrue(item["prompt"] in json.dumps(titles[0]["body"]))
            self.assertEqual({r["headers"]["x-opencode-session"] for r in self.requests if r["phase"] == item["id"]},
                             {actual["sessionID"]})

    def test_nonfixture_discovery_denied_before_send_without_sensitive_data(self):
        self.assertEqual(self.summary["deniedSensitiveRequests"], 0)
        if HARNESS.name == "candidate-6":
            self.assertEqual(self.summary["deniedOrigins"], 0)
            self.assertEqual(self.summary["deniedDestinations"], [])
        else:
            self.assertEqual(self.summary["deniedOrigins"], 3)
            self.assertEqual(sorted(self.summary["deniedDestinations"]), [
                "http://127.0.0.1:11434/api/tags",
                "http://127.0.0.1:1234/api/v1/models",
                "http://127.0.0.1:8000/health",
            ])
        self.assertEqual(load("execution.json")["exit_code"], 0)
        self.assertIs(load("execution.json")["timed_out"], False)

    def test_sse_original_replies_are_native_fixture_calls_not_emulated_inference(self):
        for response in self.responses:
            self.assertEqual(response["status"], 200)
            wire = response["wire"]
            self.assertTrue(wire.endswith("data: [DONE]\n\n"))
            self.assertEqual(wire.count("data: [DONE]\n\n"), 1)
            chunks = [json.loads(e.removeprefix("data: ")) for e in wire.split("\n\n")
                      if e and e != "data: [DONE]"]
            self.assertEqual(len(chunks), 3)
            self.assertEqual(chunks[2]["choices"], [])
        calls = [json.loads(r["wire"].split("\n\n")[0][6:])["choices"][0]["delta"]["tool_calls"][0]
                 for r in self.responses if '"tool_calls":[' in r["wire"]]
        self.assertEqual(len(calls), 6)
        self.assertEqual([c["function"]["name"] for c in calls], ["read", "edit", "shell", "read", "write", "shell"])

    def test_frozen_integrity(self):
        if CAPTURE != HARNESS / "fixtures":
            return
        manifest = load("manifest.json")
        self.assertEqual(manifest["normalizations"], [])
        self.assertEqual(manifest["source_revision"], "81e5d488bcc24575cf27c8fd5754b70f598ff27b")
        self.assertEqual(manifest["runtime_nar_hash"], "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=")
        for name, digest in manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((CAPTURE / name).read_bytes()).hexdigest(), digest)
        for name, digest in manifest["harness_sha256"].items():
            self.assertEqual(hashlib.sha256((HARNESS / name).read_bytes()).hexdigest(), digest)

    def test_third_candidate_measured_composition(self):
        if HARNESS.name not in ("candidate-3", "candidate-4", "candidate-5") or CAPTURE != HARNESS / "fixtures":
            return
        if HARNESS.name == "candidate-5":
            stages = load("stages.json")
            self.assertEqual([stage["stage"] for stage in stages], ["source-verification", "sdk", "oracle"])
            for stage, maximum in zip(stages, [120000, 180000, 10000]):
                self.assertEqual(stage["exit_code"], 0)
                self.assertFalse(stage["timed_out"])
                self.assertLess(stage["elapsed_ms"], maximum)
            return
        outer = load("outer-execution.json")
        self.assertEqual(outer["exit_code"], 0)
        self.assertFalse(outer["timed_out"])
        self.assertEqual(outer["outer_limit_seconds"], 320)
        self.assertLess(outer["elapsed_ms"], 320000)
        self.assertEqual([stage["stage"] for stage in outer["stages"]], ["source-verification", "sdk", "oracle"])
        for stage, maximum in zip(outer["stages"], [120000, 180000, 10000]):
            self.assertEqual(stage["exit_code"], 0)
            self.assertFalse(stage["timed_out"])
            self.assertLess(stage["elapsed_ms"], maximum)

    def test_fourth_candidate_shell_metadata_and_readonly_files(self):
        if HARNESS.name not in ("candidate-4", "candidate-5", "candidate-6"):
            return
        for item in PLAN["cases"]:
            actual = self.cases[item["id"]]
            executed = parts(actual["messages"])
            self.assertEqual(len(executed), 3)
            for part in executed:
                self.assertNotIn("error", part["state"])
                self.assertEqual(part["state"]["status"], "completed")
            shell = executed[2]["state"]
            self.assertIs(type(shell["metadata"]["exit"]), int)
            self.assertEqual(shell["metadata"]["exit"], 0)
            self.assertEqual(shell["metadata"]["status"], "completed")
            self.assertIs(shell["metadata"]["truncated"], False)
            for key in ("signal", "timeout", "killed"):
                self.assertNotIn(key, shell["metadata"])
            self.assertEqual(text(shell["content"]), item["rounds"][2]["result_canary"] + "\n")
            for path, original in item["initial_files"].items():
                if path not in item["expected_files"]:
                    self.assertTrue(actual["files"][path] == original)


class FailureEvidence(Coding):
    """Check the retained rejection, without weakening the success oracles."""

    # Inherit setup and integrity only; success tests remain in Coding.
    def test_retained_rejection(self):
        self.assertEqual(self.summary["status"], "failed")
        self.assertEqual(self.summary["requests"], 4)
        self.assertEqual(len(self.requests), 4)
        self.assertEqual([r["status"] for r in self.responses], [400, 200, 400, 200])
        schemas = json.loads((HERE.parent / "schemas.json").read_text())
        for item in PLAN["cases"]:
            requests = [r for r in self.requests if r["phase"] == item["id"]]
            self.assertEqual(len(requests), 2)
            main, title = requests
            self.assertTrue(main["fixture_rejected"])
            self.assertEqual(main["body"]["model"], "coding-main")
            self.assertEqual(title["body"]["model"], "coding-title")
            self.assertNotIn("fixture_rejected", title)
            tools = {t["function"]["name"]: t["function"]["parameters"] for t in main["body"]["tools"]}
            self.assertEqual(set(tools), set(PLAN["tools"]) | {"opencode_worktree_remove"})
            self.assertNotIn("opencode_worktree_remove", schemas)
            for name in PLAN["tools"]:
                self.assertTrue(tools[name] == schemas[name])
            actual = self.cases[item["id"]]
            self.assertEqual(actual["title"], item["title"])
            self.assertEqual(parts(actual["messages"]), [])
            self.assertEqual([m["finish"] for m in actual["messages"] if m["type"] == "assistant"], ["error"])
            self.assertTrue(actual["files"] == item["initial_files"])
        self.assertEqual(load("execution.json")["exit_code"], 1)
        self.assertFalse(load("execution.json")["timed_out"])
        self.assertEqual(self.summary["deniedOrigins"], 3)
        self.assertEqual(self.summary["deniedSensitiveRequests"], 0)
        for request in self.requests:
            self.assertTrue(json.loads(request["body_utf8"]) == request["body"])
            self.assertEqual(int(request["headers"]["content-length"]), len(request["body_utf8"].encode()))
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
        self.assertTrue(load("configuration.json") == json.loads((HERE / "configuration.json").read_text()))
        self.assertEqual(load("manifest.json")["missing_files"], [])


class IndependentVerifiers(unittest.TestCase):
    def test_preregistered_verifiers_detect_defect_and_accept_expected_artifacts(self):
        # These independent checks are not counted as SDK tool executions.
        for item in PLAN["cases"]:
            with tempfile.TemporaryDirectory() as root:
                root = Path(root)
                for path, content in item["initial_files"].items():
                    target = root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content)
                cwd = root / item["id"]
                bad = subprocess.run(["bash", "verify.sh"], cwd=cwd, capture_output=True, timeout=5)
                self.assertNotEqual(bad.returncode, 0)
                for path, content in item["expected_files"].items():
                    (root / path).write_text(content)
                good = subprocess.run(["bash", "verify.sh"], cwd=cwd, capture_output=True, timeout=5)
                self.assertEqual(good.returncode, 0)
                self.assertEqual(good.stdout.decode().strip(), item["rounds"][-1]["result_canary"])


class SecondFailureEvidence(Coding):
    """Preserve exact selection success and the independently failing workflow."""

    def test_retained_permission_rejection(self):
        self.assertEqual(self.summary["status"], "failed")
        self.assertEqual(self.summary["requests"], 6)
        self.assertEqual(len(self.requests), 6)
        self.assertEqual([r["status"] for r in self.responses], [200, 200, 400, 200, 200, 400])
        self.assertEqual(Counter(r["phase"] for r in self.requests), {c["id"]: 3 for c in PLAN["cases"]})
        permissions = load("configuration.json")["permissions"]
        for item in PLAN["cases"]:
            calls = [r for r in self.requests if r["phase"] == item["id"]]
            self.assertEqual([r["body"]["model"] for r in calls], ["coding-main", "coding-title", "coding-main"])
            self.assertEqual([r.get("fixture_rejected", False) for r in calls], [False, False, True])
            self.assertEqual([sum(m["role"] == "tool" for m in r["body"]["messages"]) for r in calls], [0, 0, 1])
            actual = self.cases[item["id"]]
            self.assertEqual(actual["status"], "failed")
            self.assertEqual(actual["title"], item["title"])
            self.assertTrue(actual["files"] == item["initial_files"])
            executed = parts(actual["messages"])
            self.assertEqual(len(executed), 1)
            self.assertEqual(executed[0]["name"], "read")
            self.assertEqual(executed[0]["state"]["status"], "error")
            self.assertTrue(executed[0]["state"]["input"] == item["rounds"][0]["arguments"])
            self.assertIn("permission denied", json.dumps(executed[0]["state"]["error"]).lower())
            self.assertFalse(any(rule["action"] == "read" and rule["effect"] == "allow"
                                 and rule["resource"] == item["rounds"][0]["arguments"]["path"]
                                 for rule in permissions))
            self.assertEqual([m["finish"] for m in actual["messages"] if m["type"] == "assistant"],
                             ["tool-calls", "error"])
        for request in self.requests:
            self.assertTrue(json.loads(request["body_utf8"]) == request["body"])
            self.assertEqual(int(request["headers"]["content-length"]), len(request["body_utf8"].encode()))
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
        execution = load("execution.json")
        self.assertEqual(execution["exit_code"], 1)
        self.assertFalse(execution["timed_out"])
        self.assertEqual(execution["source_file_count"], 15759)
        self.assertEqual(execution["candidate"], 2)
        self.assertEqual(self.summary["deniedOrigins"], 3)
        self.assertEqual(self.summary["deniedSensitiveRequests"], 0)
        self.assertEqual(load("manifest.json")["missing_files"], [])


class ThirdFailureEvidence(Coding):
    """The immutable request has native strict:false; the fixture rejects it."""

    def test_retained_native_strict_rejection(self):
        self.assertEqual(self.summary["status"], "failed")
        self.assertEqual(self.summary["requests"], 4)
        self.assertEqual(len(self.requests), 4)
        self.assertEqual([r["status"] for r in self.responses], [400, 200, 400, 200])
        self.assertTrue(load("configuration.json") == configuration())
        schemas = json.loads((HERE.parent / "schemas.json").read_text())
        for item in PLAN["cases"]:
            calls = [r for r in self.requests if r["phase"] == item["id"]]
            self.assertEqual(len(calls), 2)
            main, title = calls
            self.assertEqual(main["body"]["model"], "coding-main")
            self.assertEqual(title["body"]["model"], "coding-title")
            self.assertTrue(main["fixture_rejected"])
            self.assertNotIn("fixture_rejected", title)
            tools = main["body"]["tools"]
            self.assertEqual([t["function"]["name"] for t in tools], ["edit", "read", "shell", "write"])
            for tool in tools:
                self.assertEqual(set(tool), {"type", "function"})
                self.assertEqual(tool["type"], "function")
                self.assertEqual(set(tool["function"]), {"name", "description", "parameters", "strict"})
                self.assertIs(tool["function"]["strict"], False)
                self.assertTrue(tool["function"]["parameters"] == schemas[tool["function"]["name"]])
            self.assertLessEqual(set(main["body"]), {
                "model", "messages", "tools", "stream", "stream_options", "max_tokens", "parallel_tool_calls"})
            self.assertEqual(sum(m["role"] == "tool" for m in main["body"]["messages"]), 0)
            actual = self.cases[item["id"]]
            self.assertEqual(actual["status"], "failed")
            self.assertEqual(actual["title"], item["title"])
            self.assertEqual(parts(actual["messages"]), [])
            self.assertTrue(actual["files"] == item["initial_files"])
            self.assertEqual([m["finish"] for m in actual["messages"] if m["type"] == "assistant"], ["error"])
        for request in self.requests:
            self.assertTrue(json.loads(request["body_utf8"]) == request["body"])
            self.assertEqual(int(request["headers"]["content-length"]), len(request["body_utf8"].encode()))
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
        self.assertEqual(self.summary["deniedOrigins"], 3)
        self.assertEqual(self.summary["deniedSensitiveRequests"], 0)
        execution = load("execution.json")
        self.assertEqual(execution["candidate"], 3)
        self.assertEqual(execution["source_file_count"], 15759)
        self.assertEqual(execution["exit_code"], 1)
        self.assertFalse(execution["timed_out"])
        outer = load("outer-execution.json")
        self.assertEqual(outer["exit_code"], 1)
        self.assertFalse(outer["timed_out"])
        self.assertEqual(outer["outer_limit_seconds"], 320)
        self.assertLess(outer["elapsed_ms"], 320000)
        self.assertEqual([stage["stage"] for stage in outer["stages"]], ["source-verification", "sdk"])
        self.assertEqual([stage["exit_code"] for stage in outer["stages"]], [0, 1])
        for stage, maximum in zip(outer["stages"], [120000, 180000]):
            self.assertFalse(stage["timed_out"])
            self.assertLess(stage["elapsed_ms"], maximum)
        self.assertEqual(load("manifest.json")["missing_files"], [])


def main():
    global CAPTURE, HARNESS, PLAN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", type=Path)
    parser.add_argument("--oracles-only", action="store_true")
    parser.add_argument("--failure-evidence", action="store_true",
                        help="Verify selected candidate's retained failure, not coding compatibility")
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument("--candidate-2", action="store_true")
    candidates.add_argument("--candidate-3", action="store_true")
    candidates.add_argument("--candidate-4", action="store_true")
    candidates.add_argument("--candidate-5", action="store_true")
    candidates.add_argument("--candidate-6", action="store_true")
    args = parser.parse_args()
    if args.candidate_2 or args.candidate_3 or args.candidate_4 or args.candidate_5 or args.candidate_6:
        HARNESS = HERE / ("candidate-6" if args.candidate_6 else "candidate-5" if args.candidate_5 else "candidate-4" if args.candidate_4 else "candidate-3" if args.candidate_3 else "candidate-2")
        plan_root = HERE / "candidate-3" if args.candidate_4 or args.candidate_5 or args.candidate_6 else HARNESS
        PLAN = json.loads((plan_root / "plan.json").read_text())
        CAPTURE = HARNESS / "fixtures"
    if (args.candidate_4 or args.candidate_5 or args.candidate_6) and args.failure_evidence:
        parser.error("No selected candidate failure classification is preregistered")
    if args.capture_dir:
        CAPTURE = args.capture_dir.resolve()
    suite = unittest.TestSuite()
    if args.failure_evidence:
        if args.candidate_3:
            cls = ThirdFailureEvidence
            names = ["test_retained_native_strict_rejection", "test_frozen_integrity"]
        elif args.candidate_2:
            cls = SecondFailureEvidence
            names = ["test_retained_permission_rejection", "test_frozen_integrity",
                     "test_profile_and_four_unmodified_source_schemas"]
        else:
            cls = FailureEvidence
            names = ["test_retained_rejection", "test_frozen_integrity"]
        for name in names:
            suite.addTest(cls(name))
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(IndependentVerifiers))
    else:
        classes = [IndependentVerifiers] if args.oracles_only else [Coding, IndependentVerifiers]
        for cls in classes:
            suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(cls))
    result = unittest.TestResult()
    suite.run(result)
    failed = [test.id().split(".")[-1] for test, _ in result.failures + result.errors]
    print(json.dumps({"tests": result.testsRun, "failed_methods": failed,
                      "mode": "failure_evidence" if args.failure_evidence else "success_oracles",
                      "status": "pass" if result.wasSuccessful() else "fail"}))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
