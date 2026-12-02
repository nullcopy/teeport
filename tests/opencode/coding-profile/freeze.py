#!/usr/bin/env python3
"""Preserve the first explicitly synthetic capture byte-for-byte, including failures."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = ["configuration.json", "requests.json", "responses.json", "cases.json", "summary.json", "execution.json"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    candidates = parser.add_mutually_exclusive_group()
    candidates.add_argument("--candidate-2", action="store_true")
    candidates.add_argument("--candidate-3", action="store_true")
    candidates.add_argument("--candidate-4", action="store_true")
    args = parser.parse_args()
    harness = HERE / "candidate-4" if args.candidate_4 else HERE / "candidate-3" if args.candidate_3 else HERE / "candidate-2" if args.candidate_2 else HERE
    target = harness / "fixtures"
    target.mkdir(exist_ok=False)
    digests = {}
    missing = []
    files = FILES + (["outer-execution.json"] if args.candidate_3 or args.candidate_4 else [])
    for name in files:
        if not (args.capture / name).is_file():
            missing.append(name)
            continue
        data = (args.capture / name).read_bytes()
        (target / name).write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    harness_files = ["plan.json", "configuration.json", "sdk.ts"]
    if args.candidate_2 or args.candidate_3:
        harness_files = ["plan.json", "profile.json", "sdk.ts", "../configuration.json"]
    if args.candidate_3:
        harness_files += ["config.ts", "dry-policy.ts", "dry-policy-evidence.json"]
    if args.candidate_4:
        harness_files = ["profile.json", "sdk.ts", "contract.ts", "offline.ts", "offline-evidence.json",
                         "verify-capture.ts",
                         "../candidate-3/config.ts", "../candidate-3/plan.json", "../candidate-3/profile.json",
                         "../candidate-3/dry-policy-evidence.json", "../configuration.json"]
    manifest = {
        "synthetic": True, "normalizations": [],
        "source_revision": "81e5d488bcc24575cf27c8fd5754b70f598ff27b", "source_version": "2.4.3",
        "bun_version": "1.4.4", "runtime_nar_hash": "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=",
        "sha256": digests, "missing_files": missing,
        "harness_sha256": {name: hashlib.sha256((harness / name).read_bytes()).hexdigest()
                           for name in harness_files},
    }
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
