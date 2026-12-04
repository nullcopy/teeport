#!/usr/bin/env python3
"""Bounded, isolated actual-daemon SDK scenarios with no production bypass."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("coding_runner", HERE / "../coding-profile/run.py")
coding = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coding)

SETUP = r"""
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
cd /tmp/teeport-test/project
exec "$@"
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "bun", "fixture", "launcher", "worker", "bash", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--scenario", choices=["happy", "plaintext", "malformed-cipher", "invalid-protected"],
                        help="Run one targeted diagnostic, not the full four-scenario check.")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    checked, _ = coding.bounded(
        [sys.executable, "-I", str(HERE / "../coding-profile/verify_tree.py"), "--source", str(args.source)],
        timeout=120, stage="source-verification", cwd="/")
    (args.output / "results.json").write_text(json.dumps({
        "source_verification": checked, "synthetic_admission": True,
        "qualification": "actual-sdk-daemon-encrypted-http-runtime-plumbing", "scenarios": [],
    }, indent=2) + "\n")
    assert checked["exit_code"] == 0 and not checked["timed_out"]
    results = []
    for scenario in ([args.scenario] if args.scenario else
                     ("happy", "plaintext", "malformed-cipher", "invalid-protected")):
        output = args.output / scenario
        output.mkdir(mode=0o700)
        environment = {
            "PATH": args.tools_path, "HOME": "/tmp/teeport-test/home",
            "XDG_CONFIG_HOME": "/tmp/teeport-test/config", "XDG_DATA_HOME": "/tmp/teeport-test/data",
            "XDG_CACHE_HOME": "/tmp/teeport-test/cache", "XDG_STATE_HOME": "/tmp/teeport-test/state",
            "TMPDIR": "/tmp/teeport-test", "DO_NOT_TRACK": "1", "NO_COLOR": "1",
            "OPENCODE_HOST_SOURCE": str(args.source), "OPENCODE_HOST_OUTPUT": str(output),
            "OPENCODE_HOST_BASH": str(args.bash), "OPENCODE_TEST_SOURCE": "/run/teeport-source",
            "OPENCODE_TEST_OUTPUT": "/run/teeport-output", "OPENCODE_TEST_PROJECT": "/tmp/teeport-test/project",
            "OPENCODE_TEST_BUN": str(args.bun), "TEEPORT_TEST_FIXTURE_EXECUTABLE": str(args.fixture),
            "TEEPORT_TEST_SCHEMA_LAUNCHER": str(args.launcher), "TEEPORT_TEST_SCHEMA_WORKER": str(args.worker),
            "TEEPORT_TEST_FIXTURE_PLAN": str(HERE / "../coding-profile/candidate-3/plan.json"),
            "TEEPORT_TEST_SCENARIO": scenario, "TEEPORT_SDK_RESULT_PATH": str(output / "fixture.json"),
        }
        command = [sys.executable, str(HERE / "inside.py")]
        execution, _ = coding.bounded(command, cwd="/", env=environment, timeout=180, stage=scenario)
        oracle, stdout = coding.bounded(
            [sys.executable, str(HERE / "check.py"), "--capture-dir", str(output), "--scenario", scenario],
            timeout=10, stage=scenario + "-oracle",
            env=coding.oracle_environment(output, args.tools_path))
        report = json.loads(stdout) if stdout else {"status": "incomplete"}
        results.append({"scenario": scenario, "execution": execution, "oracle": oracle, "report": report})
        (args.output / "results.json").write_text(json.dumps({
            "source_verification": checked, "synthetic_admission": True,
            "qualification": "actual-sdk-daemon-encrypted-http-runtime-plumbing", "scenarios": results,
        }, indent=2) + "\n")
    return 0 if all(r["execution"]["exit_code"] == 0 and r["oracle"]["exit_code"] == 0
                    and r["report"]["status"] == "pass" for r in results) else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        print('{"status":"daemon_harness_failed"}')
        code = 1
    raise SystemExit(code)
