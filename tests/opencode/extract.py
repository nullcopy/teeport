#!/usr/bin/env python3
"""Reproduce source slices from a locally supplied immutable OpenCode archive."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

HERE = Path(__file__).resolve().parent
REVISION = "81e5d488bcc24575cf27c8fd5754b70f598ff27b"
PREFIX = f"opencode-{REVISION}/"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify():
    manifest = json.loads((HERE / "provenance.json").read_text())
    assert manifest["revision"] == REVISION
    actual = {str(p.relative_to(HERE / "upstream")) for p in (HERE / "upstream").rglob("*") if p.is_file()}
    assert actual == set(manifest["files"])
    for name, sha in manifest["files"].items():
        assert digest((HERE / "upstream" / name).read_bytes()) == sha, name
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    manifest = verify()
    if args.archive:
        assert digest(args.archive.read_bytes()) == manifest["archive_sha256"]
        with tarfile.open(args.archive) as archive:
            for name, sha in manifest["files"].items():
                data = archive.extractfile(PREFIX + name).read()
                assert digest(data) == sha
                assert data == (HERE / "upstream" / name).read_bytes(), name
    print(f"verified {len(manifest['files'])} immutable source files")


if __name__ == "__main__":
    main()
