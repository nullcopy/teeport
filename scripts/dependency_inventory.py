#!/usr/bin/env python3
"""Inventory a locked Linux Rust closure without executing build scripts."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

TARGET = "x86_64-unknown-linux-gnu"


def inventory(metadata, lock_bytes):
    lock = tomllib.loads(lock_bytes.decode())
    identities = {
        (p["name"], p["version"], p.get("source")): p for p in lock["package"]
    }
    active = {node["id"]: node["features"] for node in metadata["resolve"]["nodes"]}
    packages = []
    for package in metadata["packages"]:
        if package["id"] not in active:
            continue
        source = package.get("source")
        identity = (package["name"], package["version"], source)
        locked = identities.get(identity)
        if locked is None:
            raise ValueError("metadata_not_in_lock")
        checksum = locked.get("checksum")
        if source and source.startswith("registry+") and (
            not isinstance(checksum, str)
            or len(checksum) != 64
            or any(c not in "0123456789abcdef" for c in checksum)
        ):
            raise ValueError("registry_checksum_missing")
        root = Path(package["manifest_path"]).parent
        scripts = []
        for target in package["targets"]:
            if "custom-build" in target["kind"]:
                # Never retain machine-specific Cargo cache or checkout paths.
                script = Path(target["src_path"]).relative_to(root)
                scripts.append(script.as_posix())
        license_file = package.get("license_file")
        if license_file and Path(license_file).is_absolute():
            license_file = Path(license_file).relative_to(root).as_posix()
        packages.append({
            "name": package["name"],
            "version": package["version"],
            "source": source or "workspace",
            "archive_sha256": checksum,
            "features": sorted(active[package["id"]]),
            "declared_rust_version": package.get("rust_version"),
            "declared_license": package.get("license"),
            "declared_license_file": license_file,
            "build_scripts": sorted(scripts),
        })
    packages.sort(key=lambda p: (p["name"], p["version"], p["source"]))
    return {
        "schema": "teeport.dependency-inventory/1",
        "target": TARGET,
        "features": "workspace-all-features",
        "lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
        "packages": packages,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([
        "cargo", "metadata", "--format-version=1", "--all-features",
        "--filter-platform", TARGET, "--locked", "--offline",
    ], cwd=root, capture_output=True, check=False)
    if result.returncode:
        raise SystemExit("locked_offline_metadata_failed")
    record = inventory(json.loads(result.stdout), (root / "Cargo.lock").read_bytes())
    args.output.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"Inventoried {len(record['packages'])} active packages; no license or advisory clearance implied.")


if __name__ == "__main__":
    main()
