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
    candidates.add_argument("--candidate-5", action="store_true")
    parser.add_argument("--attempt", help="Retain a separate fifth-candidate diagnostic attempt")
    parser.add_argument("--harness-root", type=Path, help="Immutable fifth-candidate harness used by a VM")
    parser.add_argument("--stages", type=Path, help="Fifth-candidate fresh VM stage report")
    args = parser.parse_args()
    if (args.attempt or args.harness_root or args.stages) and not args.candidate_5:
        parser.error("Diagnostic retention options require candidate 5")
    if args.attempt and (Path(args.attempt).name != args.attempt or args.attempt in (".", "..")):
        parser.error("Attempt must be a single directory name")
    harness = HERE / "candidate-5" if args.candidate_5 else HERE / "candidate-4" if args.candidate_4 else HERE / "candidate-3" if args.candidate_3 else HERE / "candidate-2" if args.candidate_2 else HERE
    target = harness / "attempts" / args.attempt if args.attempt else harness / "fixtures"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir(exist_ok=False)
    digests = {}
    missing = []
    files = FILES + (["outer-execution.json"] if args.candidate_3 or args.candidate_4 else [])
    if args.candidate_5 and (args.capture / "oracle-report.json").is_file():
        files.append("oracle-report.json")
    for name in files:
        if not (args.capture / name).is_file():
            missing.append(name)
            continue
        data = (args.capture / name).read_bytes()
        (target / name).write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    if args.stages:
        data = args.stages.read_bytes()
        (target / "stages.json").write_bytes(data)
        digests["stages.json"] = hashlib.sha256(data).hexdigest()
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
    if args.candidate_5:
        harness_files = ["profile.json", "sdk.ts", "setup.ts",
                         "../candidate-4/contract.ts",
                         "../candidate-3/config.ts", "../candidate-3/plan.json", "../candidate-3/profile.json",
                         "../configuration.json"]
        if args.harness_root:
            harness = args.harness_root
        if args.attempt:
            # An attempt keeps its own historical harness, not hashes of mutable files.
            archive = target / "harness"
            archive.mkdir()
            for name in ("profile.json", "sdk.ts", "setup.ts"):
                (archive / name).write_bytes((harness / name).read_bytes())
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
