#!/usr/bin/env python3
"""Reject a stale fixed-output runtime before compiling or installing a package."""
import hashlib
import json
import os
from pathlib import Path
import sys


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    root = Path(sys.argv[1])
    manifest = json.loads(Path(sys.argv[2]).read_text())
    records = {}
    for directory, directories, files in os.walk(root):
        directories[:] = [name for name in directories if name not in ("node_modules", ".git")]
        for name in directories[:]:
            path = Path(directory) / name
            if path.is_symlink():
                records[path.relative_to(root).as_posix()] = "symlink:" + os.readlink(path)
                directories.remove(name)
        for name in files:
            path = Path(directory) / name
            records[path.relative_to(root).as_posix()] = (
                "symlink:" + os.readlink(path) if path.is_symlink() else digest(path.read_bytes()))
    actual = digest(json.dumps(records, sort_keys=True, separators=(",", ":")).encode())
    if actual != manifest["source_tree_sha256"]:
        raise SystemExit("The runtime source does not match the maintained manifest.")
    if digest((root / "bun.lock").read_bytes()) != manifest["bun_lock_sha256"]:
        raise SystemExit("The runtime lockfile does not match the maintained manifest.")


if __name__ == "__main__":
    main()
