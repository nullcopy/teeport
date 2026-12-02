#!/usr/bin/env python3
"""Freeze an explicitly synthetic SDK run without changing captured fields."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = ("configuration.json", "automatic-configuration.json", "requests.json", "responses.json", "messages.json", "summary.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    output = HERE / "fixtures"
    output.mkdir(exist_ok=True)
    digests = {}
    for name in FILES:
        data = (args.capture / name).read_bytes()
        assert b"/home/" not in data and b"/nix/store/" not in data, "nonfixture path"
        (output / name).write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    manifest = {
        "source_revision": "81e5d488bcc24575cf27c8fd5754b70f598ff27b",
        "source_version": "2.4.3",
        "bun_version": "1.4.4",
        "runtime_nar_hash": "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=",
        "synthetic": True,
        "normalizations": [],
        "sha256": digests,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
