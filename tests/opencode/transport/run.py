#!/usr/bin/env python3
"""Run the exact source SDK in a fresh user/network namespace and HOME."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
from test_transport import PHASES, Transport
from failure_diagnostics import failure_report

HERE = Path(__file__).resolve().parent
SOURCE_VERIFICATION_TIMEOUT_SECONDS = 120
SDK_TIMEOUT_SECONDS = 180
ORACLE_TIMEOUT_SECONDS = 10


def emit(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def stage_event(phase, event, started=None, status=None):
    if phase not in ("source-verification", "sdk", "oracle") or event not in ("start", "end"):
        raise ValueError("invalid-stage-event")
    value = {"phase": phase, "event": event}
    if event == "end":
        if started is None or status not in ("success", "failed", "timeout"):
            raise ValueError("invalid-stage-end")
        value.update(elapsed_ms=round((time.monotonic() - started) * 1000), status=status)
    emit(value)


def safe_oracle_summary(value):
    if not isinstance(value, dict) or set(value) != {"oracle_tests", "failed_methods", "phase_counts", "elapsed_ms"}:
        raise ValueError("invalid-oracle-report")
    known = {name for name in vars(Transport) if name.startswith("test_")} | {"oracle_setup_error"}
    if type(value["oracle_tests"]) is not int or not 0 <= value["oracle_tests"] <= len(known) - 1:
        raise ValueError("invalid-oracle-count")
    failed = value["failed_methods"]
    if not isinstance(failed, list) or any(not isinstance(name, str) or name not in known for name in failed):
        raise ValueError("invalid-oracle-method")
    for key, allowed, maximum in (
        ("phase_counts", PHASES | {"unknown_phase"}, 128),
        ("elapsed_ms", {"header-timeout-elapsed-ms", "chunk-timeout-elapsed-ms"}, 180000),
    ):
        entries = value[key]
        if not isinstance(entries, dict) or any(
            name not in allowed or type(count) is not int or not 0 <= count <= maximum
            for name, count in entries.items()
        ):
            raise ValueError("invalid-oracle-aggregates")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--title-scheduling-regression", choices=("barrier", "unbarriered"))
    args = parser.parse_args()
    verification_started = time.monotonic()
    stage_event("source-verification", "start")
    try:
        verification = subprocess.run(
            [sys.executable, "-I", str(HERE / "source.py"), "--verify-tree", str(args.source.resolve())],
            cwd="/", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=SOURCE_VERIFICATION_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        stage_event("source-verification", "end", verification_started, "timeout")
        emit({"exit_code": 124, "error_code": "source_verification_timeout"})
        raise SystemExit(124) from None
    except OSError:
        stage_event("source-verification", "end", verification_started, "failed")
        raise SystemExit(1) from None
    if verification.returncode != 0:
        stage_event("source-verification", "end", verification_started, "failed")
        raise SystemExit(1)
    stage_event("source-verification", "end", verification_started, "success")
    verification_elapsed_ms = round((time.monotonic() - verification_started) * 1000)
    args.output.mkdir(parents=True, exist_ok=True)
    environment = {
        "PATH": args.tools_path,
        "HOME": "/tmp/teeport-test/home",
        "XDG_CONFIG_HOME": "/tmp/teeport-test/config",
        "XDG_DATA_HOME": "/tmp/teeport-test/data",
        "XDG_CACHE_HOME": "/tmp/teeport-test/cache",
        "XDG_STATE_HOME": "/tmp/teeport-test/state",
        "TMPDIR": "/tmp/teeport-test",
        "OPENCODE_HOST_SOURCE": str(args.source.resolve()),
        "OPENCODE_HOST_OUTPUT": str(args.output.resolve()),
        "OPENCODE_TEST_SOURCE": "/run/teeport-source",
        "OPENCODE_TEST_PROJECT": "/tmp/teeport-test/project",
        "OPENCODE_TEST_OUTPUT": "/run/teeport-output",
        "DO_NOT_TRACK": "1",
        "NO_COLOR": "1",
    }
    if args.title_scheduling_regression:
        environment["OPENCODE_TEST_TITLE_SCHEDULING"] = args.title_scheduling_regression
    setup = """
set -eu
mount -t tmpfs tmpfs /run
mkdir -p /run/teeport-source /run/teeport-output /run/teeport-etc
mount --bind "$OPENCODE_HOST_SOURCE" /run/teeport-source
mount --bind "$OPENCODE_HOST_OUTPUT" /run/teeport-output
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
unset OPENCODE_HOST_SOURCE OPENCODE_HOST_OUTPUT
ip link set lo up
cd /tmp/teeport-test/project
exec "$@"
"""
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount",
               "--propagation", "private", "sh", "-c", setup, "opencode-loopback",
               str(args.bun.resolve()), str(HERE / "sdk.ts")]
    sdk_started = time.monotonic()
    sdk_started_wall_ns = time.time_ns()
    stage_event("sdk", "start")
    try:
        result = subprocess.run(command, cwd="/", env=environment,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=SDK_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        stage_event("sdk", "end", sdk_started, "timeout")
        emit(failure_report(error.stdout, args.output, sdk_started_wall_ns))
        emit({"exit_code": 124, "error_code": "sdk_timeout"})
        raise SystemExit(124) from None
    stage_event("sdk", "end", sdk_started, "success" if result.returncode == 0 else "failed")
    # Dependencies can report native startup errors. Never persist their raw output.
    emit({"exit_code": result.returncode,
                      "stdout_bytes": len(result.stdout), "stderr_bytes": len(result.stderr),
                      "source_verification_elapsed_ms": verification_elapsed_ms,
                      "sdk_elapsed_ms": round((time.monotonic() - sdk_started) * 1000)})
    if result.returncode:
        emit(failure_report(result.stdout, args.output, sdk_started_wall_ns))
        raise SystemExit(1)
    oracle_started = time.monotonic()
    stage_event("oracle", "start")
    try:
        checked = subprocess.run([sys.executable, str(HERE / "test_transport.py"), "--capture-dir", str(args.output),
                                  "--summary-only"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=ORACLE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        stage_event("oracle", "end", oracle_started, "timeout")
        emit({"oracle_exit_code": 124, "error_code": "oracle_timeout"})
        raise SystemExit(124) from None
    stage_event("oracle", "end", oracle_started, "success" if checked.returncode == 0 else "failed")
    emit({"oracle_exit_code": checked.returncode,
          "oracle_elapsed_ms": round((time.monotonic() - oracle_started) * 1000)})
    try:
        summary = safe_oracle_summary(json.loads(checked.stdout))
    except (ValueError, UnicodeError):
        summary = {"failed_methods": ["oracle_report_error"]}
        emit(summary)
        raise SystemExit(1)
    emit(summary)
    if checked.returncode:
        raise SystemExit("transport oracle failed")


if __name__ == "__main__":
    main()
