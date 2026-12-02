#!/usr/bin/env python3
"""Prefetch immutable public source archives and verify their Nix flat hashes."""
import argparse
import concurrent.futures
import json
from pathlib import Path
import subprocess


def fetch(entry):
    result = json.loads(subprocess.check_output([
        "nix", "store", "prefetch-file", "--json",
        "--hash-type", "sha256", "--expected-hash", entry["hash"],
        "--name", entry["filename"], entry["url"],
    ], text=True))
    return entry["name"], result["storePath"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(Path(__file__).with_name("sources.json").read_text())
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        paths = dict(pool.map(fetch, manifest["sources"]))
    args.output.write_text(json.dumps(paths, indent=2) + "\n")


if __name__ == "__main__":
    main()
