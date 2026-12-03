#!/usr/bin/env python3
"""Generate the maintained patch from an exact base and an edited source tree."""
import argparse
import difflib
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PROPOSAL = ROOT / "tests/opencode/reexecution/proposal.json"
sys.path.insert(0, str(ROOT / "tests/opencode/transport"))
from source import source_records, tree_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    records = source_records(args.base)
    upstream = json.loads((ROOT / "tests/opencode/transport/provenance.json").read_text())
    assert tree_digest(records) == upstream["source_tree_sha256"], "exact upstream base required"
    paths = set(json.loads(PROPOSAL.read_text())["changes"]) | {
        "packages/core/src/session/execution/restart.ts",
        "packages/core/test/generate.test.ts",
        "packages/core/test/session-generate.test.ts",
        "packages/core/test/session-execution.test.ts",
        "packages/client/src/promise/generated/types.ts",
    }
    changes = {}
    patch = []
    for name in sorted(paths):
        old = args.base / name
        new = args.source / name
        before = old.read_bytes() if old.exists() else b""
        after = new.read_bytes()
        if before == after:
            continue
        changes[name] = {
            "before": hashlib.sha256(before).hexdigest() if old.exists() else None,
            "after": hashlib.sha256(after).hexdigest(),
        }
        patch.extend(difflib.unified_diff(
            before.decode().splitlines(True), after.decode().splitlines(True),
            fromfile="a/" + name if old.exists() else "/dev/null", tofile="b/" + name,
        ))
    data = "".join(patch).encode()
    (HERE / "maintained.patch").write_bytes(data)
    manifest = json.loads((HERE / "manifest.json").read_text())
    manifest.update(patch_sha256=hashlib.sha256(data).hexdigest(), changes=changes)
    manifest["base_source_tree_sha256"] = tree_digest(records)
    for name, change in changes.items():
        assert records.get(name) == change["before"], "base file mismatch"
        records[name] = change["after"]
    manifest["source_tree_sha256"] = tree_digest(records)
    manifest["bun_lock_sha256"] = hashlib.sha256((args.base / "bun.lock").read_bytes()).hexdigest()
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
