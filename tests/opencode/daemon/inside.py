"""Execute one actual daemon+encrypted-upstream fixture with an actual SDK client."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request
from run import SETUP


def main():
    output = Path(os.environ["OPENCODE_HOST_OUTPUT"])
    fixture = subprocess.Popen([
        os.environ["TEEPORT_TEST_FIXTURE_EXECUTABLE"], "--exact", "socket_fixture::sdk_server",
        "--ignored", "--nocapture", "--test-threads=1",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    result = {"status": "failed", "checkpoint": "fixture-start", "fixture_exit": None, "sdk_exit": None}
    result.update(classification="unclassified", sdk_stdout_bytes=0, sdk_stderr_bytes=0,
                  fixture_stdout_bytes=None, fixture_stderr_bytes=None, fixture_output_collected=False)
    try:
        deadline = time.monotonic() + 10
        while True:
            if fixture.poll() is not None:
                result["classification"] = "fixture-exited-before-ready"
                raise RuntimeError
            try:
                with urllib.request.urlopen("http://127.0.0.1:8787/readyz", timeout=0.5) as response:
                    if response.status == 200:
                        break
            except (OSError, urllib.error.URLError):
                pass
            if time.monotonic() >= deadline:
                result["classification"] = "fixture-ready-deadline"
                raise RuntimeError
            time.sleep(0.02)
        client = "sdk.ts" if os.environ["TEEPORT_TEST_SCENARIO"] == "happy" else "denial.ts"
        result["checkpoint"] = "sdk"
        # Keep the daemon outside the SDK's user namespace: immutable helper
        # ownership must remain real uid 0. Both share the unit's private network.
        command = ["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private",
                   "sh", "-c", SETUP, "opencode-daemon-sdk",
                   os.environ["OPENCODE_TEST_BUN"], str(Path(__file__).with_name(client))]
        try:
            sdk = subprocess.run(command,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=160)
        except subprocess.TimeoutExpired as error:
            result.update(classification="sdk-process-timeout",
                          sdk_stdout_bytes=len(error.stdout or b""), sdk_stderr_bytes=len(error.stderr or b""))
            raise
        result.update(sdk_exit=sdk.returncode, sdk_stdout_bytes=len(sdk.stdout), sdk_stderr_bytes=len(sdk.stderr))
        result["checkpoint"] = "fixture-join"
        try:
            stdout, stderr = fixture.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            result["classification"] = "fixture-join-timeout"
            raise
        result.update(fixture_exit=fixture.returncode, fixture_stdout_bytes=len(stdout), fixture_stderr_bytes=len(stderr),
                      fixture_output_collected=True)
        result["classification"] = ("sdk-nonzero-exit" if sdk.returncode else
                                    "fixture-nonzero-exit" if fixture.returncode else "completed")
        assert sdk.returncode == 0 and fixture.returncode == 0
        assert len(sdk.stdout) == 0 and len(sdk.stderr) == 0
        result["status"] = "pass"
        result["checkpoint"] = "completed"
    finally:
        if fixture.poll() is None:
            fixture.terminate()
            try:
                stdout, stderr = fixture.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                fixture.kill()
                stdout, stderr = fixture.communicate()
            result.update(fixture_stdout_bytes=len(stdout), fixture_stderr_bytes=len(stderr), fixture_output_collected=True)
        if result["fixture_exit"] is None:
            result["fixture_exit"] = fixture.returncode
        (output / "execution.json").write_text(json.dumps(result, indent=2) + "\n")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        code = 1
    raise SystemExit(code)
