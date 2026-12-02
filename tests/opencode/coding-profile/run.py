#!/usr/bin/env python3
"""Single bounded SDK capture in a private user/mount/network namespace."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("transport_source", HERE.parent / "transport/source.py")
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--bash", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        source.verify(args.source)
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
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
               "sh", "-c", setup, "opencode-coding", str(args.bun.resolve()), str(HERE / "sdk.ts")]
    process = subprocess.Popen(command, cwd="/", env=environment, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=150)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
    result = {"exit_code": process.returncode, "timed_out": timed_out,
              "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
              "source_file_count": 15759}
    (args.output / "execution.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    if process.returncode:
        return 1
    checked = subprocess.run([sys.executable, str(HERE / "test_coding.py"), "--capture-dir", str(args.output)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    print(checked.stdout.decode() if checked.returncode == 0 else '{"status":"oracle_failed"}')
    return checked.returncode


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        print('{"status":"runner_failed"}')
        code = 1
    raise SystemExit(code)
