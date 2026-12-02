"""Check every original source file; dependency installations are separate."""
import hashlib
import json
import os
from pathlib import Path
import tarfile

HERE = Path(__file__).resolve().parent
REVISION = "81e5d488bcc24575cf27c8fd5754b70f598ff27b"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source_records(root):
    records = {}
    for directory, directories, files in os.walk(root):
        directories[:] = [name for name in directories if name not in ("node_modules", ".git")]
        for name in list(directories):
            path = Path(directory) / name
            if path.is_symlink():
                records[path.relative_to(root).as_posix()] = "symlink:" + os.readlink(path)
                directories.remove(name)
        for name in files:
            path = Path(directory) / name
            relative = path.relative_to(root)
            if path.is_symlink():
                records[relative.as_posix()] = "symlink:" + os.readlink(path)
            else:
                assert path.is_file(), "unexpected source entry"
                records[relative.as_posix()] = sha(path.read_bytes())
    return records


def tree_digest(records):
    return sha(json.dumps(records, sort_keys=True, separators=(",", ":")).encode())


def verify(root):
    provenance = json.loads((HERE / "provenance.json").read_text())
    records = source_records(root)
    assert len(records) == provenance["source_file_count"], "source file count"
    assert tree_digest(records) == provenance["source_tree_sha256"], "source tree digest"
    assert (root / "bun.lock").read_bytes() == (HERE.parent / "upstream/bun.lock").read_bytes()
    assert json.loads((root / "package.json").read_text())["packageManager"] == "bun@1.4.4"
    return provenance


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--archive", type=Path)
    mode.add_argument("--verify-tree", type=Path)
    args = parser.parse_args()
    if args.verify_tree is not None:
        verify(args.verify_tree)
        parser.exit(0)
    upstream = json.loads((HERE.parent / "provenance.json").read_text())
    assert sha(args.archive.read_bytes()) == upstream["archive_sha256"]
    with tarfile.open(args.archive) as archive:
        records = {}
        for entry in archive:
            path = Path(entry.name).relative_to("opencode-" + REVISION)
            if "node_modules" in path.parts or ".git" in path.parts:
                continue
            if entry.issym():
                records[path.as_posix()] = "symlink:" + entry.linkname
            elif entry.isfile():
                records[path.as_posix()] = sha(archive.extractfile(entry).read())
            else:
                assert entry.isdir(), "unexpected archive member"
    result = {
        "revision": REVISION,
        "version": "2.4.3",
        "source_archive_sha256": upstream["archive_sha256"],
        "source_file_count": len(records),
        "source_tree_sha256": tree_digest(records),
        "bun_version": "1.4.4",
        "bun_archive_url": "https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip",
        "bun_archive_nix_hash": "sha256-v4zL+ysLgBWeD5ptFcVTF63YB3U028YTCj7bUvzLOVw=",
        "runtime_nar_hash": "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=",
        "install": ["bun", "install", "--production", "--frozen-lockfile", "--ignore-scripts", "--filter", "@opencode/sdk"],
        "opencode_source_license": "MIT; see ../upstream/LICENSE",
        "dependency_licenses": "Retained in the locked package closure; no aggregate license/advisory qualification is claimed.",
    }
    (HERE / "provenance.json").write_text(json.dumps(result, indent=2) + "\n")
