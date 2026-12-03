#!/usr/bin/env python3
"""Reuse the transport verifier in a separately bounded, isolated process."""
import argparse
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent


def verify_qualified(source, root, manifest):
    identity = json.loads(manifest.read_text())
    assert set(identity) == {
        "schema", "base_revision", "revision", "source_file_count", "source_tree_sha256",
        "bun_lock_sha256", "runtime_nar_hash",
    }
    assert identity["schema"] == "teeport.opencode.qualified-runtime.v1"
    assert identity["base_revision"] == source.REVISION
    assert re.fullmatch(r"[0-9a-f]{40}", identity["revision"])
    assert type(identity["source_file_count"]) is int and identity["source_file_count"] > 0
    assert re.fullmatch(r"[0-9a-f]{64}", identity["source_tree_sha256"])
    assert re.fullmatch(r"[0-9a-f]{64}", identity["bun_lock_sha256"])
    assert re.fullmatch(r"sha256-[A-Za-z0-9+/]{43}=", identity["runtime_nar_hash"])
    records = source.source_records(root)
    assert len(records) == identity["source_file_count"]
    assert source.tree_digest(records) == identity["source_tree_sha256"]
    lock = (root / "bun.lock").read_bytes()
    assert source.sha(lock) == identity["bun_lock_sha256"]
    # A maintained runtime changes source, not the frozen dependency resolution.
    assert lock == (HERE.parent / "upstream/bun.lock").read_bytes()
    assert json.loads((root / "package.json").read_text())["packageManager"] == "bun@1.4.4"
    return identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--qualified-manifest", type=Path)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("transport_source", HERE.parent / "transport/source.py")
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    if args.qualified_manifest:
        identity = verify_qualified(source, args.source, args.qualified_manifest)
    else:
        provenance = source.verify(args.source)
        identity = {
            "schema": "teeport.opencode.original-runtime.v1", "revision": provenance["revision"],
            "source_file_count": provenance["source_file_count"],
            "source_tree_sha256": provenance["source_tree_sha256"],
            "runtime_nar_hash": provenance["runtime_nar_hash"],
        }
    print(json.dumps(identity))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
