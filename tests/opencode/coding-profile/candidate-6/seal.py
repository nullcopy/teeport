#!/usr/bin/env python3
"""Digest-bind an original synthetic capture and its immutable harness source."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempt", type=Path, required=True)
    parser.add_argument("--source-store", type=Path, required=True)
    parser.add_argument("--candidate", choices=("5", "6"), required=True)
    args = parser.parse_args()
    attempt, source = args.attempt.resolve(), args.source_store.resolve()
    assert str(source).startswith("/nix/store/")
    manifest = attempt / "manifest.json"
    assert not manifest.exists()
    harness = attempt / "harness"
    harness.mkdir(mode=0o700, exist_ok=False)
    coding = "tests/opencode/coding-profile/"
    paths = [
        "nix/check-opencode-coding-profile.nix", "nix/check-opencode-coding-profile-codec.nix",
        coding + "run.py", coding + "verify_tree.py", coding + "test_coding.py",
        coding + f"candidate-{args.candidate}/sdk.ts",
        coding + f"candidate-{args.candidate}/setup.ts",
        coding + "candidate-3/config.ts", coding + "candidate-3/plan.json",
        coding + "candidate-3/profile.json", coding + "candidate-4/contract.ts",
        coding + "candidate-5/profile.json", coding + "candidate-5/verify-capture.ts",
        "tests/opencode/schemas.json", "tests/opencode/transport/provenance.json",
    ]
    if args.candidate == "6":
        for name in ("activation.ts", "budget.ts", "audit.ts", "config.ts", "profile.json"):
            relative = coding + "candidate-6/" + name
            if (source / relative).exists():
                paths.append(relative)
    for relative in paths:
        target = harness / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / relative, target)
    digests = {
        path.relative_to(attempt).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(attempt.rglob("*")) if path.is_file()
    }
    nar = subprocess.run(["nix", "hash", "path", str(source)], check=True,
                         capture_output=True, text=True, timeout=30).stdout.strip()
    result = {
        "synthetic": True, "normalizations": [], "harness_source_store": str(source),
        "harness_source_nar_hash": nar,
        "opencode_revision": "81e5d488bcc24575cf27c8fd5754b70f598ff27b",
        "runtime_nar_hash": "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=",
        "bun_version": "1.4.4", "sha256": digests,
    }
    execution = json.loads((attempt / "execution.json").read_text())
    if "source_identity" in execution:
        result["runtime_identity"] = execution["source_identity"]
        # Original provenance remains a base, not the identity of modified code.
        result["runtime_nar_hash"] = execution["source_identity"]["runtime_nar_hash"]
        result["opencode_revision"] = execution["source_identity"]["revision"]
    manifest.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
