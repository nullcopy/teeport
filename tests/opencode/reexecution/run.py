#!/usr/bin/env python3
"""Qualify an unmodified pin or the exact isolated upstream proposal; never patch a runtime."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "transport"))
from source import REVISION, sha, source_records, tree_digest, verify
from oracle import load_and_validate


def dependency_records(root):
    records = {}
    for directory, directories, files in os.walk(root):
        if "node_modules" not in Path(directory).relative_to(root).parts:
            continue
        for name in directories[:]:
            path = Path(directory) / name
            if path.is_symlink():
                records[path.relative_to(root).as_posix()] = "symlink:" + os.readlink(path)
                directories.remove(name)
        for name in files:
            path = Path(directory) / name
            records[path.relative_to(root).as_posix()] = (
                "symlink:" + os.readlink(path) if path.is_symlink() else sha(path.read_bytes()))
    return records


def verify_proposal(root):
    proposal = json.loads((HERE / "proposal.json").read_text())
    assert proposal["base_revision"] == REVISION
    assert sha((HERE / "proposal.patch").read_bytes()) == proposal["patch_sha256"]
    records = source_records(root)
    assert tree_digest(records) == proposal["proposal_tree_sha256"], "proposal source tree"
    for path, change in proposal["changes"].items():
        assert records.get(path) == change["after"], "proposal file"
    assert (root / "bun.lock").read_bytes() == (HERE.parent / "upstream/bun.lock").read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--proposal", action="store_true")
    args = parser.parse_args()
    root = args.source.resolve()
    proposal = json.loads((HERE / "proposal.json").read_text())
    dependency_digest = tree_digest(dependency_records(root))
    assert dependency_digest == proposal["dependency_tree_sha256"], "locked SDK dependency tree"
    if args.proposal:
        verify_proposal(root)
    else:
        verify(root)
    args.output.mkdir(parents=True, exist_ok=False)
    environment = {
        "PATH": args.tools_path, "HOME": "/tmp/fixture/home",
        **{f"XDG_{key}_HOME": f"/tmp/fixture/{key.lower()}" for key in ("CONFIG", "DATA", "CACHE", "STATE")},
        "TMPDIR": "/tmp/fixture", "DO_NOT_TRACK": "1", "NO_COLOR": "1",
        "HOST_SOURCE": str(root), "HOST_OUTPUT": str(args.output.resolve()),
        "HOST_FIXTURE": str(HERE),
        "OPENCODE_TEST_SOURCE": "/run/source", "OPENCODE_TEST_PROJECT": "/tmp/fixture/project",
        "OPENCODE_TEST_OUTPUT": "/run/output", "OPENCODE_REEXECUTION_CANDIDATE": str(int(args.proposal)),
    }
    setup = """
set -eu
mount -t tmpfs tmpfs /run
mkdir -p /run/source /run/output /run/etc /run/fixture
mount --bind "$HOST_SOURCE" /run/source
mount -o remount,bind,ro /run/source
mount --bind "$HOST_OUTPUT" /run/output
mount --bind "$HOST_FIXTURE" /run/fixture
mount -o remount,bind,ro /run/fixture
mount --bind /run/etc /etc
touch /run/etc/empty
mkdir -p /run/etc/directory
for file in /AGENTS.md /CLAUDE.md /opencode.json /opencode.jsonc; do
  if [ -f "$file" ]; then mount --bind /run/etc/empty "$file"; fi
done
for directory in /.opencode /.claude; do
  if [ -d "$directory" ]; then mount --bind /run/etc/directory "$directory"; fi
done
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/fixture/home /tmp/fixture/config /tmp/fixture/data /tmp/fixture/cache /tmp/fixture/state /tmp/fixture/project
unset HOST_SOURCE HOST_OUTPUT HOST_FIXTURE
ip link set lo up
cd /tmp/fixture/project
exec "$@"
"""
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
               "sh", "-c", setup, "reexecution-fixture", str(args.bun.resolve()), "/run/fixture/sdk.ts"]
    try:
        result = subprocess.run(command, cwd="/", env=environment, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=300)
        code = result.returncode
        # Never reproduce SDK exceptions, logs, credentials or provider response bodies.
        summary = {"exit_code": code, "stdout_bytes": len(result.stdout), "stderr_bytes": len(result.stderr)}
        if code:
            summary["failure_kinds"] = [name for name, marker in {
                "namespace": b"unshare:", "mount": b"mount:", "missing-command": b"not found",
                "missing-file": b"No such file", "module-resolution": b"Cannot find",
                "syntax": b"SyntaxError", "permission": b"Permission denied",
                "resolution": b"resolve", "read-only": b"EROFS", "native-library": b"shared object",
                "not-directory": b"ENOTDIR", "json": b"JSON", "export": b"export",
            }.items() if marker in result.stderr]
    except subprocess.TimeoutExpired:
        code = 124
        summary = {"exit_code": code, "error": "fixture-deadline"}
    print(json.dumps(summary, sort_keys=True))
    if code == 0:
        try:
            qualified = load_and_validate(args.output / "reexecution.json", args.proposal)
            qualified.update({
                "source_revision": REVISION, "modified_proposal": args.proposal,
                "source_tree_sha256": tree_digest(source_records(root)),
                "dependency_tree_sha256": dependency_digest,
                "sdk_fixture_sha256": sha((HERE / "sdk.ts").read_bytes()),
                "runner_sha256": sha(Path(__file__).read_bytes()),
                "oracle_sha256": sha((HERE / "oracle.py").read_bytes()),
                "report_sha256": sha((args.output / "reexecution.json").read_bytes()),
                "release_qualified": False, **summary,
            })
            (args.output / "qualification.json").write_text(json.dumps(qualified, indent=2) + "\n")
            print(json.dumps(qualified, sort_keys=True))
        except (ValueError, OSError):
            print(json.dumps({"exit_code": 1, "error": "qualification-oracle"}))
            code = 1
    raise SystemExit(0 if code == 0 else 1)


if __name__ == "__main__":
    main()
