#!/usr/bin/env python3
"""Execute a fixed number of serial fresh VM boots, retaining every outcome."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time


def run_boot(driver, output):
    output.mkdir(mode=0o700)
    runtime = output / "runtime"
    runtime.mkdir(mode=0o700)
    scratch = output / "scratch"
    scratch.mkdir(mode=0o700)
    evidence = output / "evidence"
    evidence.mkdir(mode=0o700)
    environment = {
        **os.environ, "XDG_RUNTIME_DIR": str(runtime), "TMPDIR": str(scratch),
        "out": str(evidence),
    }
    command = [str(driver / "bin/nixos-test-driver"), "-o", str(evidence)]
    started = time.monotonic()
    with (output / "driver.log").open("wb") as log:
        process = subprocess.Popen(command, env=environment, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        timed_out = False
        try:
            code = process.wait(timeout=600)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            code = process.wait()
    result = {
        "command": command, "exit_code": code, "timed_out": timed_out,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "isolated_runtime_directory": True,
    }
    boot = evidence / "boot.json"
    result["boot_id"] = json.loads(boot.read_text())["boot_id"] if boot.exists() else None
    result["codec_pass"] = (evidence / "codec.json").exists()
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runs", type=int, choices=range(1, 6), default=5)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--source-diff-sha256", required=True)
    args = parser.parse_args()
    revision = subprocess.run(
        ["git", "rev-parse", "--verify", args.source_revision + "^{commit}"],
        check=True, capture_output=True, text=True, timeout=10,
    ).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", args.source_diff_sha256):
        parser.error("--source-diff-sha256 must be a SHA-256 digest")
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    driver = args.driver.resolve()
    nar = subprocess.run(["nix", "hash", "path", str(driver)], check=True,
                         capture_output=True, text=True, timeout=30).stdout.strip()
    manifest = {
        "source_revision": revision, "source_diff_sha256": args.source_diff_sha256,
        "driver": str(driver), "driver_nar_hash": nar, "planned_runs": args.runs,
        "retry_policy": "none; execute every preregistered boot exactly once",
        "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "runs": [],
    }
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    for number in range(1, args.runs + 1):
        result = run_boot(driver, output / f"run-{number}")
        manifest["runs"].append(result)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        print(json.dumps({"run": number, **result}), flush=True)
    boot_ids = [run["boot_id"] for run in manifest["runs"]]
    passed = (len(set(boot_ids)) == args.runs and None not in boot_ids
              and all(run["exit_code"] == 0 and run["codec_pass"] for run in manifest["runs"]))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
