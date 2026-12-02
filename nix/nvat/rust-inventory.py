#!/usr/bin/env python3
"""Record the locked Regorus native FFI build graph without evidence content."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    lock_bytes = args.manifest.with_name("Cargo.lock").read_bytes()
    lock = tomllib.loads(lock_bytes.decode())
    checksums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--format-version", "1", "--locked", "--offline",
        "--manifest-path", str(args.manifest), "--features", "regorus/semver",
        "--filter-platform", "x86_64-unknown-linux-gnu",
    ], text=True))
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    selected = set()

    def visit(package_id):
        if package_id in selected:
            return
        selected.add(package_id)
        for dependency in nodes[package_id]["deps"]:
            visit(dependency["pkg"])

    visit(metadata["resolve"]["root"])
    packages = []
    for package in metadata["packages"]:
        if package["id"] not in selected:
            continue
        packages.append({
            "name": package["name"],
            "version": package["version"],
            "source": package["source"] or "pinned-regorus-tree",
            "archive_sha256": checksums[(package["name"], package["version"])],
            "license": package["license"],
            "license_file": bool(package["license_file"]),
            "declared_rust_version": package["rust_version"],
            "build_script": any(t["kind"] == ["custom-build"] for t in package["targets"]),
            "features": sorted(nodes[package["id"]]["features"]),
        })
    result = {
        "schema": 1,
        "target": "x86_64-unknown-linux-gnu",
        "lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
        "packages": sorted(packages, key=lambda p: (p["name"], p["version"])),
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
