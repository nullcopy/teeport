#!/usr/bin/env python3
"""Single bounded SDK capture in a private user/mount/network namespace."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
SOURCE_VERIFICATION_TIMEOUT_SECONDS = 120
SDK_TIMEOUT_SECONDS = 180
ORACLE_TIMEOUT_SECONDS = 10


def oracle_environment(output, tools_path):
    return {"TMPDIR": str(output.resolve()), "PATH": tools_path, "PYTHONUTF8": "1"}


def oracle_report(stdout):
    from test_coding import Coding, IndependentVerifiers
    allowed = {name for cls in (Coding, IndependentVerifiers)
               for name in vars(cls) if name.startswith("test_")}
    try:
        if len(stdout) > 8192:
            return None
        report = json.loads(stdout)
        if (set(report) != {"tests", "failed_methods", "mode", "status"}
                or type(report["tests"]) is not int or not 1 <= report["tests"] <= 32
                or report["mode"] != "success_oracles"
                or report["status"] not in ("pass", "fail")
                or not isinstance(report["failed_methods"], list)
                or len(report["failed_methods"]) > 32
                or any(type(name) is not str or name not in allowed for name in report["failed_methods"])):
            return None
        return report
    except (ValueError, TypeError):
        return None


def bounded(command, *, timeout, stage, **kwargs):
    started = time.monotonic()
    print(json.dumps({"stage": stage, "event": "start"}), flush=True)
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True, **kwargs)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
    result = {"exit_code": process.returncode, "timed_out": timed_out,
              "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
              "elapsed_ms": round((time.monotonic() - started) * 1000)}
    print(json.dumps({"stage": stage, "event": "end", **result}), flush=True)
    return result, stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--qualified-manifest", type=Path)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--bash", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument("--candidate-2", action="store_true")
    candidates.add_argument("--candidate-3", action="store_true")
    candidates.add_argument("--candidate-4", action="store_true")
    candidates.add_argument("--candidate-5", action="store_true")
    candidates.add_argument("--candidate-6", action="store_true")
    args = parser.parse_args()
    try:
        verify_command = [sys.executable, "-I", str(HERE / "verify_tree.py"), "--source", str(args.source.resolve())]
        if args.qualified_manifest:
            verify_command.extend(["--qualified-manifest", str(args.qualified_manifest.resolve())])
        verification, identity_bytes = bounded(
            verify_command,
            timeout=SOURCE_VERIFICATION_TIMEOUT_SECONDS, stage="source-verification", cwd="/")
        if verification["exit_code"] != 0:
            return 1
        identity = json.loads(identity_bytes)
        if args.candidate_4 or args.candidate_5 or args.candidate_6:
            from check_contract_evidence import verify
            verify()
        # Refuse reuse: every run keeps its original attempt, including failures.
        args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    except Exception:
        print('{"status":"preflight_failed"}')
        return 1
    environment = {
        "PATH": args.tools_path, "HOME": "/tmp/teeport-test/home",
        "XDG_CONFIG_HOME": "/tmp/teeport-test/config", "XDG_DATA_HOME": "/tmp/teeport-test/data",
        "XDG_CACHE_HOME": "/tmp/teeport-test/cache", "XDG_STATE_HOME": "/tmp/teeport-test/state",
        "TMPDIR": "/tmp/teeport-test", "OPENCODE_HOST_SOURCE": str(args.source.resolve()),
        "OPENCODE_HOST_OUTPUT": str(args.output.resolve()), "OPENCODE_HOST_BASH": str(args.bash.resolve()),
        "OPENCODE_TEST_SOURCE": "/run/teeport-source", "OPENCODE_TEST_OUTPUT": "/run/teeport-output",
        "OPENCODE_TEST_PROJECT": "/tmp/teeport-test/project", "DO_NOT_TRACK": "1", "NO_COLOR": "1",
    }
    # Same boundary as transport/run.py; only a fixture Bash symlink is added.
    setup = """
set -eu
umask 077
mount -t tmpfs tmpfs /run
mkdir -p /run/teeport-source /run/teeport-output /run/teeport-etc /run/teeport-bin
mount --bind "$OPENCODE_HOST_SOURCE" /run/teeport-source
mount --bind "$OPENCODE_HOST_OUTPUT" /run/teeport-output
ln -s "$OPENCODE_HOST_BASH" /run/teeport-bin/bash
mount --bind /run/teeport-etc /etc
touch /run/teeport-etc/empty
mkdir -p /run/teeport-etc/empty-directory
for file in /AGENTS.md /CLAUDE.md /opencode.json /opencode.jsonc; do
  if [ -f "$file" ]; then mount --bind /run/teeport-etc/empty "$file"; fi
done
for directory in /.opencode /.claude; do
  if [ -d "$directory" ]; then mount --bind /run/teeport-etc/empty-directory "$directory"; fi
done
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/teeport-test/home /tmp/teeport-test/config /tmp/teeport-test/data
mkdir -p /tmp/teeport-test/cache /tmp/teeport-test/state /tmp/teeport-test/project
unset OPENCODE_HOST_SOURCE OPENCODE_HOST_OUTPUT OPENCODE_HOST_BASH
ip link set lo up
cd /tmp/teeport-test/project
exec "$@"
"""
    candidate = 6 if args.candidate_6 else 5 if args.candidate_5 else 4 if args.candidate_4 else 3 if args.candidate_3 else 2 if args.candidate_2 else 1
    harness = HERE / f"candidate-{candidate}" if candidate != 1 else HERE
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
               "sh", "-c", setup, "opencode-coding", str(args.bun.resolve()), str(harness / "sdk.ts")]
    result, _ = bounded(command, cwd="/", env=environment, timeout=SDK_TIMEOUT_SECONDS, stage="sdk")
    result.update(source_file_count=identity["source_file_count"], source_identity=identity,
                  source_verification_elapsed_ms=verification["elapsed_ms"],
                  candidate=candidate)
    (args.output / "execution.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    if result["exit_code"]:
        return 1
    command = [sys.executable, str(HERE / "test_coding.py"), "--capture-dir", str(args.output)]
    if args.candidate_2:
        command.append("--candidate-2")
    if args.candidate_3:
        command.append("--candidate-3")
    if args.candidate_4:
        command.append("--candidate-4")
    if args.candidate_5:
        command.append("--candidate-5")
    if args.candidate_6:
        command.append("--candidate-6")
    # The oracle's scratch files stay inside the service's sole writable tree.
    # SDK /tmp belongs to the child mount namespace, not this parent process.
    oracle_env = oracle_environment(args.output, args.tools_path)
    checked, stdout = bounded(command, timeout=ORACLE_TIMEOUT_SECONDS, stage="oracle", env=oracle_env)
    report = oracle_report(stdout)
    if report is not None:
        (args.output / "oracle-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report), flush=True)
    print(json.dumps({"status": "oracle_pass" if checked["exit_code"] == 0 else "oracle_failed"}))
    return 0 if checked["exit_code"] == 0 else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        print('{"status":"runner_failed"}')
        code = 1
    raise SystemExit(code)
