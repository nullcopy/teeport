"""Check frozen assets and, optionally, execute only their trusted Rust tests."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import tempfile

import freeze

ROOT = Path(__file__).resolve().parent
PROJECT_PATHS = {"Cargo.toml", "Cargo.lock", "src/lib.rs", "tests/regression.rs",
                 "fixtures/input.json"}
TEST_ARGS = ["test", "--offline", "--locked", "--quiet"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def safe_relative(path):
    require(isinstance(path, str) and bool(path), "invalid_path")
    parsed = PurePosixPath(path)
    require(not parsed.is_absolute() and str(parsed) == path
            and all(part not in (".", "..") for part in parsed.parts)
            and "\\" not in path, "invalid_path")
    return path


def read_asset(root, reference):
    relative = safe_relative(reference["path"])
    path = root
    for part in PurePosixPath(relative).parts:
        path = path / part
        require(not path.is_symlink(), "symlink_asset")
    require(path.is_file(), "missing_asset")
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == reference["sha256"], "asset_digest")
    return data


def apply_reference_patch(original, patch):
    """Apply the frozen, single-file unified diff with exact context checks."""
    lines = patch.splitlines(keepends=True)
    require(lines[:2] == ["--- a/src/lib.rs\n", "+++ b/src/lib.rs\n"], "patch_target")
    old = original.splitlines(keepends=True)
    output = []
    cursor = 0
    index = 2
    while index < len(lines):
        match = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@\n", lines[index])
        require(match is not None, "patch_hunk")
        old_start = int(match[1]) - 1
        old_count = int(match[2] or 1)
        new_start = int(match[3]) - 1
        new_count = int(match[4] or 1)
        require(cursor <= old_start <= len(old), "patch_order")
        output.extend(old[cursor:old_start])
        require(len(output) == new_start, "patch_new_position")
        cursor = old_start
        consumed = added = 0
        index += 1
        while index < len(lines) and not lines[index].startswith("@@ "):
            line = lines[index]
            require(line[:1] in (" ", "+", "-"), "patch_line")
            if line[0] in (" ", "-"):
                require(cursor < len(old) and old[cursor] == line[1:], "patch_context")
                cursor += 1
                consumed += 1
            if line[0] in (" ", "+"):
                output.append(line[1:])
                added += 1
            index += 1
        require((consumed, added) == (old_count, new_count), "patch_counts")
    require(index > 2, "empty_patch")
    output.extend(old[cursor:])
    return "".join(output)


def validate_suite(root=ROOT):
    # Re-rendering is an additional check, not a substitute for byte digests.
    expected_assets = freeze.render()
    for path, expected in expected_assets.items():
        observed = read_asset(root, {"path": path, "sha256": freeze.digest(expected)})
        require(observed == expected, "unregistered_asset")
    manifest = json.loads((root / "manifest.json").read_bytes())
    ids = [f"S{s:02}-{v}" for s in range(1, 6) for v in "ABCD"]
    require([entry["id"] for entry in manifest["workflows"]] == ids, "coverage")
    require(manifest["workflow_count"] == 20, "workflow_count")
    require(manifest["slice"] == ["S01-A", "S02-A", "S03-A"], "slice")
    require([entry["id"] for entry in manifest["workflows"] if entry["slice"]]
            == manifest["slice"], "slice_membership")
    listed = {"manifest.json"}
    for entry in manifest["workflows"]:
        identity = entry["id"]
        require(set(entry["workspace_files"]) == PROJECT_PATHS, "project_file_set")
        require(entry["permitted_write_paths"] == ["src/lib.rs"], "write_scope")
        require(entry["permitted_read_paths"] == sorted(PROJECT_PATHS), "read_scope")
        require(entry["minimum_tool_result_rounds"] == 3, "rounds")
        require(entry["test_argv"] == ["cargo"] + TEST_ARGS, "test_command")
        require(entry["test_timeout_seconds"] == 30, "test_timeout")
        for path, reference in entry["workspace_files"].items():
            require(reference["path"] == f"fixtures/{identity}/project/{path}", "workspace_mapping")
            read_asset(root, reference)
            listed.add(reference["path"])
        for reference in [entry["prompt"], entry["tools"], *entry["oracle"].values()]:
            read_asset(root, reference)
            listed.add(reference["path"])
        original = read_asset(root, entry["workspace_files"]["src/lib.rs"]).decode()
        repaired = apply_reference_patch(original, read_asset(root, entry["oracle"]["patch"]).decode())
        require(repaired.encode() == read_asset(root, entry["oracle"]["reference"]), "patch_reference")
        require(repaired != original, "no_op_reference")
        tests = read_asset(root, entry["workspace_files"]["tests/regression.rs"]).decode()
        require(tests.count("#[test]") == entry["expected_test_count"] > 0, "test_count")
        require(json.loads(read_asset(root, entry["tools"]))
                == freeze.tool_definitions(sorted(PROJECT_PATHS)), "tool_schema")
    for reference in manifest["integration_subchecks"]:
        read_asset(root, reference)
        listed.add(reference["path"])
    require(set(expected_assets) == listed, "unlisted_frozen_asset")
    for directory in ("fixtures", "oracles", "integrations"):
        for path in (root / directory).rglob("*"):
            require(not path.is_symlink(), "symlink_asset")
            if path.is_file():
                require(path.relative_to(root).as_posix() in listed, "extra_asset")
    return manifest


def validate_trace(entry, events):
    """Check structure only; never execute calls or certify their provenance."""
    require(isinstance(events, list) and bool(events), "empty_trace")
    require(set(events[-1]) == {"final"} and isinstance(events[-1]["final"], str)
            and bool(events[-1]["final"].strip()), "missing_final")
    seen_ids = set()
    read_paths = set()
    read_round = patch_round = test_round = None
    last_edit = -1
    for index, event in enumerate(events[:-1]):
        require(set(event) == {"calls"} and isinstance(event["calls"], list)
                and bool(event["calls"]), "invalid_round")
        for call in event["calls"]:
            require(set(call) == {"id", "name", "arguments", "result"}, "invalid_call")
            require(isinstance(call["id"], str) and bool(call["id"])
                    and call["id"] not in seen_ids, "duplicate_call_id")
            seen_ids.add(call["id"])
            args, result = call["arguments"], call["result"]
            require(isinstance(args, dict) and isinstance(result, dict)
                    and type(result.get("ok")) is bool, "invalid_result")
            if call["name"] == "read_file":
                require(set(args) == {"path"} and isinstance(args["path"], str)
                        and args["path"] in entry["permitted_read_paths"],
                        "read_scope")
                if result["ok"]:
                    read_paths.add(args["path"])
                if {"src/lib.rs", "fixtures/input.json"} <= read_paths and read_round is None:
                    read_round = index
            elif call["name"] == "replace_text":
                require(set(args) == {"path", "old_text", "new_text"}
                        and isinstance(args["path"], str)
                        and args["path"] in entry["permitted_write_paths"]
                        and isinstance(args["old_text"], str) and 0 < len(args["old_text"]) <= 16384
                        and isinstance(args["new_text"], str) and len(args["new_text"]) <= 16384
                        and args["old_text"] != args["new_text"], "patch_scope")
                if result["ok"]:
                    require(read_round is not None and index > read_round, "patch_before_read")
                    patch_round = index
                    last_edit = index
            elif call["name"] == "run_tests":
                require(not args, "test_arguments")
                test_round = None
                if result["ok"]:
                    require(result.get("exit_code") == 0
                            and result.get("tests_passed") == entry["expected_test_count"]
                            and result.get("tests_failed") == 0, "test_result")
                    if patch_round is not None and index > patch_round:
                        test_round = index
            else:
                raise ValueError("unknown_tool")
    require(len(events) - 1 >= entry["minimum_tool_result_rounds"], "insufficient_rounds")
    require(read_round is not None and patch_round is not None and test_round is not None
            and read_round < patch_round <= last_edit < test_round, "missing_ordered_rounds")


def clean_environment(scratch):
    """Explicit environment for trusted fixture processes, not model isolation."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": str(scratch / "home"), "CARGO_HOME": str(scratch / "cargo-home"),
            "CARGO_TARGET_DIR": str(scratch / "target"), "TMPDIR": str(scratch / "tmp"),
            "CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0",
            "RUSTUP_TOOLCHAIN": "1.88.0",
           "RUST_BACKTRACE": "0", "LANG": "C", "LC_ALL": "C", "TERM": "dumb"}
    # Nix compiler wrappers need these noncredential toolchain settings.
    for key in ("NIX_CC", "NIX_BINTOOLS", "NIX_CFLAGS_COMPILE", "NIX_LDFLAGS",
                "NIX_ENFORCE_PURITY", "NIX_STORE", "NIX_BUILD_TOP", "RUSTUP_HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    for name in ("home", "cargo-home", "target", "tmp"):
        (scratch / name).mkdir()
    return env


def run_fixed(argv, cwd, env, timeout):
    require(isinstance(argv, list) and all(isinstance(arg, str) and arg for arg in argv),
            "runner_argv")
    process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               start_new_session=True)
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise ValueError("trusted_fixture_timeout") from None
    return process.returncode, output.decode(errors="replace")


def test_counts(output, failed=False):
    status = "FAILED" if failed else "ok"
    matches = re.findall(rf"test result: {status}\. (\d+) passed; (\d+) failed;", output)
    return [(int(passed), int(failures)) for passed, failures in matches]


def verify_rust(manifest, runner, root=ROOT):
    """No candidate paths or generated source are accepted by this interface."""
    require(manifest == validate_suite(root), "unregistered_manifest")
    results = []
    for entry in manifest["workflows"]:
        row = {"id": entry["id"], "baseline": None, "reference": None}
        for mode in ("baseline", "reference"):
            with tempfile.TemporaryDirectory(prefix="teeport-workflow-") as tmp:
                scratch = Path(tmp)
                project = scratch / "project"
                project.mkdir()
                for relative, reference in entry["workspace_files"].items():
                    destination = project / safe_relative(relative)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(read_asset(root, reference))
                if mode == "reference":
                    original = (project / "src/lib.rs").read_text()
                    patch = read_asset(root, entry["oracle"]["patch"]).decode()
                    (project / "src/lib.rs").write_text(apply_reference_patch(original, patch))
                env = clean_environment(scratch)
                # Ask the compiler Cargo actually invokes, not just cargo --version.
                version_argv = runner + ["rustc", "--offline", "--locked", "--", "--version"]
                started = datetime.now(timezone.utc).isoformat()
                code, version = run_fixed(version_argv, project, env, 30)
                compiler = re.search(r"(?m)^rustc 1\.88\.0 [^\n]+", version)
                require(code == 0 and compiler is not None,
                        f"{entry['id']}_{mode}_compiler_version")
                code, output = run_fixed(runner + TEST_ARGS, project, env, 30)
                expected_count = entry["expected_test_count"]
                if mode == "baseline":
                    counts = test_counts(output, failed=True)
                    require(code == 101 and len(counts) == 1 and counts[0][1] > 0
                            and sum(counts[0]) == expected_count,
                            f"{entry['id']}_baseline_not_assertion_failure")
                    row[mode] = {"exit_code": code, "passed": counts[0][0], "failed": counts[0][1]}
                else:
                    counts = test_counts(output)
                    require(code == 0 and sum(p for p, _ in counts) == expected_count
                            and all(f == 0 for _, f in counts),
                            f"{entry['id']}_reference_not_passing")
                    row[mode] = {"exit_code": code, "passed": expected_count, "failed": 0}
                row[mode].update({
                    "compiler": compiler[0],
                    "compiler_argv": version_argv,
                    "test_argv": runner + TEST_ARGS,
                    "working_directory": "temporary-project",
                    "timeout_seconds_per_command": 30,
                    "environment_sha256": freeze.digest(freeze.json_bytes(env)),
                    "started_utc": started,
                    "finished_utc": datetime.now(timezone.utc).isoformat(),
                })
        results.append(row)
        print(json.dumps({"id": row["id"],
                          **{mode: {key: row[mode][key] for key in ("exit_code", "passed", "failed")}
                             for mode in ("baseline", "reference")}}, sort_keys=True), flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-rust", action="store_true")
    parser.add_argument("--runner-json", default='["cargo"]',
                        help="Trusted argv prefix ending in cargo; no shell expansion. "
                             "A future isolation wrapper may be configured here.")
    parser.add_argument("--report", type=Path, help="Write sanitized offline fixture-check results.")
    args = parser.parse_args()
    manifest = validate_suite()
    runner = json.loads(args.runner_json)
    require(isinstance(runner, list) and bool(runner)
            and all(isinstance(arg, str) and arg and "\x00" not in arg for arg in runner),
            "runner_argv")
    results = verify_rust(manifest, runner) if args.verify_rust else []
    report = {"suite": manifest["suite"],
              "manifest_sha256": freeze.digest((ROOT / "manifest.json").read_bytes()),
              "checker_source_sha256": {
                  name: freeze.digest((ROOT / name).read_bytes())
                  for name in ("check_suite.py", "freeze.py", "test_suite.py")},
              "scope": "offline_trusted_fixture_validation_not_model_qualification",
              "runner_argv_prefix": runner, "rust_version": "1.88.0" if results else None,
              "isolation": "not_a_sandbox", "model_workflows_executed": 0,
              "integration_subchecks_executed": 0,
              "independent_review": "not_performed",
              "fixture_results": results, "integrity": "pass"}
    if args.report:
        args.report.write_bytes(freeze.json_bytes(report))
    print(json.dumps({k: v for k, v in report.items() if k != "fixture_results"}, sort_keys=True))


if __name__ == "__main__":
    main()
