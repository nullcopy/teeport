#!/usr/bin/env python3
"""Bounded real-SDK title scheduling regression, with an unbarriered control."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
RUNNER_TIMEOUT_SECONDS = 320


def select_reports(output):
    reports = [json.loads(line) for line in output.splitlines() if line.startswith(b"{")]
    markers = {"exit_code", "oracle_exit_code", "oracle_tests"}
    if any(isinstance(report, dict) and len(markers & set(report)) > 1 for report in reports):
        raise ValueError("mixed-runner-report")
    selected = []
    for key in ("exit_code", "oracle_exit_code", "oracle_tests"):
        matches = [report for report in reports if isinstance(report, dict) and key in report]
        if len(matches) != 1:
            raise ValueError("nonunique-runner-report")
        selected.append(matches[0])
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, choices=(1, 2, 3), default=3)
    args = parser.parse_args()
    reference = json.loads((HERE / "fixtures/requests.json").read_text())
    expected = {}
    for request in reference:
        phase = request["phase"]
        expected[phase] = expected.get(phase, 0) + 1
    for repetition in range(args.repetitions):
        for mode in ("unbarriered", "barrier"):
            output = args.output / f"{repetition + 1}-{mode}"
            result = subprocess.run(
                [sys.executable, str(HERE / "run.py"), "--source", str(args.source),
                 "--bun", str(args.bun), "--tools-path", args.tools_path,
                 "--output", str(output), "--title-scheduling-regression", mode],
                capture_output=True, timeout=RUNNER_TIMEOUT_SECONDS, check=False,
            )
            # Never echo subprocess output or assertion payloads.
            try:
                process, oracle, summary = select_reports(result.stdout)
                counts = expected.copy()
                if mode == "unbarriered":
                    counts["serial"] -= 1
                    counts["reasoning"] += 1
                assert process["exit_code"] == 0
                assert result.returncode == (1 if mode == "unbarriered" else 0)
                assert oracle["oracle_exit_code"] == result.returncode
                assert summary["oracle_tests"] == 21
                assert summary["failed_methods"] == (["test_complete_case_inventory"] if mode == "unbarriered" else [])
                assert summary["phase_counts"] == counts
                assert sum(counts.values()) == 47
            except Exception:
                raise SystemExit("title scheduling regression failed") from None
            print(json.dumps({"repetition": repetition + 1, "unbarriered": mode == "unbarriered",
                              "failed_methods": summary["failed_methods"],
                              "phase_counts": summary["phase_counts"],
                              "elapsed_ms": summary["elapsed_ms"]}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
