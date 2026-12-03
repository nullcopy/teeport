#!/usr/bin/env python3
"""Five sequential fresh full VM executions; never reuse an attempt directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import signal


def driver_environment(root):
    runtime = root / "runtime"
    runtime.mkdir(mode=0o700)
    return dict(os.environ, out=str(root), XDG_RUNTIME_DIR=str(runtime), TMPDIR=str(runtime))


def bounded_driver(driver, root, timeout=600):
    timed_out = False
    environment = driver_environment(root)
    with (root / "driver.log").open("wb") as log:
        process = subprocess.Popen([str(driver), "-o", str(root)], cwd=root,
                                   env=environment, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
    return process.returncode, timed_out


def validate(result):
    assert not result["driver_timed_out"] and result["driver_exit"] == 0
    assert result["status"] == "completed"
    assert result["requests"] == 10 and result["completed_tool_rounds"] == 6
    assert result["deniedSensitiveRequests"] == 0
    assert result["deniedOrigins"] == 0
    assert result["setup"]["checkpoint"] == "ready" and result["setup"]["failure"] is None
    assert result["oracle"]["tests"] == 10 and result["oracle"]["failed_methods"] == []
    assert result["codec"] == {
        "status": "pass", "prepared": 10, "synthetic_calls": 6, "synthetic_texts": 4, "isolated": True}
    assert [stage["stage"] for stage in result["stages"]] == ["source-verification", "sdk", "oracle"]
    assert all(stage["exit_code"] == 0 and not stage["timed_out"] for stage in result["stages"])


def report(root):
    capture = root / "capture/capture"
    summary = json.loads((capture / "summary.json").read_text())
    stages = json.loads((root / "stages.json").read_text())
    oracle = json.loads((capture / "oracle-report.json").read_text()) if (capture / "oracle-report.json").exists() else None
    cases = json.loads((capture / "cases.json").read_text())
    codec = json.loads((root / "codec.json").read_text()) if (root / "codec.json").exists() else None
    rounds = sum(part.get("type") == "tool" and part.get("state", {}).get("status") == "completed"
                 for case in cases.values() for message in case.get("messages", [])
                 for part in message.get("content", []) if isinstance(part, dict))
    return {
        "status": summary["status"], "setup": summary["setup"], "requests": summary["requests"],
        "deniedSensitiveRequests": summary["deniedSensitiveRequests"],
        "deniedOrigins": summary["deniedOrigins"],
        "completed_tool_rounds": rounds, "stages": stages, "oracle": oracle, "codec": codec,
        "capture_sha256": {name: hashlib.sha256((capture / name).read_bytes()).hexdigest()
                           for name in ("requests.json", "responses.json", "cases.json",
                                        "summary.json", "execution.json", "configuration.json")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    driver = args.driver.resolve()
    assert str(driver).startswith("/nix/store/") and driver.is_file()
    args.output.mkdir(parents=True, exist_ok=False)
    results = []
    for number in range(1, 6):
        root = (args.output / str(number)).resolve()
        root.mkdir()
        # No -K: each driver owns an empty VM state directory and fresh disk.
        exit_code, timed_out = bounded_driver(driver, root)
        try:
            result = report(root)
        except (OSError, ValueError, KeyError):
            result = {"status": "incomplete"}
        result.update(attempt=number, driver_exit=exit_code, driver_timed_out=timed_out)
        results.append(result)
        (args.output / "results.json").write_text(json.dumps({
            "driver": str(driver), "fresh_disks": True, "cache_result_substitution": False,
            "results": results,
        }, indent=2) + "\n")
        validate(result)
        print(json.dumps({"attempt": number, "status": "pass", "requests": 10, "rounds": 6}), flush=True)


if __name__ == "__main__":
    main()
