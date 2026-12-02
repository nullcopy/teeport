#!/usr/bin/env python3
"""Test-only measured 320-second composition; does not authorize a capture."""
import argparse
import json
from pathlib import Path
import run

OUTER_TIMEOUT_SECONDS = 320


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or args.output.exists():
        print('{"status":"outer_preflight_failed"}')
        return 1
    result, stdout = run.bounded(command + ["--output", str(args.output)], timeout=OUTER_TIMEOUT_SECONDS,
                                 stage="parent-outer")
    # Only bounded, well-formed stage numbers are retained, not child raw logs.
    stages = []
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if event.get("stage") not in ("source-verification", "sdk", "oracle"):
            continue
        if event.get("event") != "end":
            continue
        keys = {"exit_code", "stdout_bytes", "stderr_bytes", "elapsed_ms"}
        if any(type(event.get(key)) is not int for key in keys):
            continue
        if type(event.get("timed_out")) is not bool:
            continue
        stages.append({key: event[key] for key in keys | {"stage", "timed_out"}})
    result.update(outer_limit_seconds=OUTER_TIMEOUT_SECONDS, stages=stages)
    if args.output.is_dir():
        (args.output / "outer-execution.json").write_text(json.dumps(result, indent=2) + "\n")
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        print('{"status":"outer_failed"}')
        code = 1
    raise SystemExit(code)
