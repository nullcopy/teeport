#!/usr/bin/env python3
"""Exercise the native negative probe through the unmodified helper launcher."""
import argparse
import json
import struct
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--worker", required=True)
    parser.add_argument("--config", required=True)
    args = parser.parse_args()

    def invoke(frame):
        return subprocess.run(
            [args.launcher, args.worker, args.config], input=frame,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            env={"LANG": "C", "TZ": "UTC", "HTTP_PROXY": "must-not-inherit",
                 "RUST_LOG": "must-not-inherit", "SYNTHETIC_SECRET": "must-not-inherit"},
        )

    request = b'{"probe":"nvat-native-v1"}'
    frame = struct.pack(">I", len(request)) + request
    result = invoke(frame)
    assert result.returncode == 0 and not result.stderr, "native_launch_failed"
    assert len(result.stdout) >= 4, "native_reply_missing"
    size, = struct.unpack(">I", result.stdout[:4])
    assert size <= 1024 and len(result.stdout) == 4 + size, "native_reply_framing"
    payload = json.loads(result.stdout[4:])
    assert payload == {
        "status": "negative_probe_passed", "checks": 65, "admission": False,
    }, "native_reply_invalid"
    for malformed in (b"", frame[:-1], struct.pack(">I", 8388609), frame + b"x"):
        result = invoke(malformed)
        assert result.returncode != 0 and not result.stdout and not result.stderr, "malformed_request_accepted"
    print("native SDK supplied-evidence compatibility passed; checks=65 admission=false")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAIL native_containment_" + type(error).__name__)
        sys.exit(1)
