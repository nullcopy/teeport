#!/usr/bin/env python3
"""Run the exact source SDK in a fresh user/network namespace and HOME."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
import source

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--title-scheduling-regression", choices=("barrier", "unbarriered"))
    args = parser.parse_args()
    verification_started = time.monotonic()
    source.verify(args.source)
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
    result = subprocess.run(command, cwd="/", env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    # Dependencies can report native startup errors. Never persist their raw output.
    print(json.dumps({"exit_code": result.returncode,
                      "stdout_bytes": len(result.stdout), "stderr_bytes": len(result.stderr),
                      "source_verification_elapsed_ms": verification_elapsed_ms,
                      "sdk_elapsed_ms": round((time.monotonic() - sdk_started) * 1000)}))
    if result.returncode:
        raise SystemExit(1)
    oracle_started = time.monotonic()
    checked = subprocess.run([sys.executable, str(HERE / "test_transport.py"), "--capture-dir", str(args.output),
                              "--summary-only"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    print(json.dumps({"oracle_exit_code": checked.returncode,
                      "oracle_elapsed_ms": round((time.monotonic() - oracle_started) * 1000)}))
    try:
        summary = json.loads(checked.stdout)
    except (ValueError, UnicodeError):
        summary = {"failed_methods": ["oracle_report_error"]}
        print(json.dumps(summary))
        raise SystemExit(1)
    print(json.dumps(summary, sort_keys=True))
    if checked.returncode:
        raise SystemExit("transport oracle failed")


if __name__ == "__main__":
    main()
