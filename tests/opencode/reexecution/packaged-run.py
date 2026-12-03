#!/usr/bin/env python3
"""Exercise only the SDK runtime shipped alongside the maintained release executable."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from run import dependency_records

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "transport"))
from source import REVISION, sha, source_records, tree_digest
from packaged_oracle import validate_report


def verify_package(package):
    metadata = package / "share/teeport-opencode"
    expected = ROOT / "nix/opencode-client/manifest.json"
    assert (metadata / "manifest.json").read_bytes() == expected.read_bytes(), "package manifest"
    manifest = json.loads(expected.read_text())
    assert manifest["maintained_patch"] is True and manifest["upstream_revision"] == REVISION
    assert sha((expected.parent / "maintained.patch").read_bytes()) == manifest["patch_sha256"], "patch hash"
    source = (metadata / "runtime").resolve()
    assert tree_digest(source_records(source)) == manifest["source_tree_sha256"], "shipped SDK source"
    assert sha((source / "bun.lock").read_bytes()) == manifest["bun_lock_sha256"], "locked dependencies"
    assert nar(source) == manifest["runtime_nar_hash"], "shipped runtime closure"
    assert sha((package / "libexec/opencode").read_bytes()) == manifest["executable_sha256"], "release executable"
    build = json.loads((HERE / "evidence/maintained-build.json").read_text())
    assert nar(package) == build["package_nar_hash"], "shipped package output"
    for path, change in manifest["changes"].items():
        assert sha((source / path).read_bytes()) == change["after"], "patched file"
    return source, manifest


def nar(path):
    return subprocess.check_output(["nix", "hash", "path", str(path)], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--bun", type=Path, required=True)
    parser.add_argument("--tools-path", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    package = args.package.resolve()
    source, manifest = verify_package(package)
    assert nar(args.bun.resolve().parent.parent) == manifest["bun_nar_hash"], "Bun runtime"
    args.output.mkdir(parents=True, exist_ok=False)
    environment = {
        "PATH": args.tools_path, "HOME": "/tmp/fixture/home",
        **{f"XDG_{key}_HOME": f"/tmp/fixture/{key.lower()}" for key in ("CONFIG", "DATA", "CACHE", "STATE")},
        "TMPDIR": "/tmp/fixture", "DO_NOT_TRACK": "1", "NO_COLOR": "1",
        "OPENCODE_CONFIG_DIR": "/tmp/fixture/config",
        "HOST_SOURCE": str(source), "HOST_OUTPUT": str(args.output.resolve()),
        "HOST_CONFIG": str(ROOT / "nix/opencode-client/teeport.json"),
        "HOST_FIXTURE": str(HERE), "OPENCODE_TEST_SOURCE": "/run/source",
        "OPENCODE_TEST_PROJECT": "/tmp/fixture/project", "OPENCODE_TEST_OUTPUT": "/run/output",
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
touch /run/teeport.json
mount --bind "$HOST_CONFIG" /run/teeport.json
mount -o remount,bind,ro /run/teeport.json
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
unset HOST_SOURCE HOST_OUTPUT HOST_FIXTURE HOST_CONFIG
ip link set lo up
cd /tmp/fixture/project
"$1" /run/fixture/verify-config.ts /run/source /run/teeport.json >/dev/null
exec "$@"
"""
    command = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
               "sh", "-c", setup, "maintained-fixture", str(args.bun.resolve()), "/run/fixture/packaged-sdk.ts"]
    try:
        result = subprocess.run(command, cwd="/", env=environment, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=300)
        code = result.returncode
        summary = {"exit_code": code, "stdout_bytes": len(result.stdout), "stderr_bytes": len(result.stderr)}
    except subprocess.TimeoutExpired:
        code = 124
        summary = {"exit_code": code, "error": "fixture-deadline"}
    print(json.dumps(summary, sort_keys=True))
    if code == 0:
        try:
            report = args.output / "reexecution.json"
            qualification = validate_report(json.loads(report.read_text()))
            qualification.update({
                "schema": "teeport.opencode.packaged-qualification.v1",
                "maintained_patch": True, "release_qualified": False,
                "version": manifest["version"], "source_revision": REVISION,
                "source_tree_sha256": manifest["source_tree_sha256"],
                "dependency_tree_sha256": tree_digest(dependency_records(source)),
                "patch_sha256": manifest["patch_sha256"], "package_nar_hash": nar(package),
                "runtime_nar_hash": nar(source), "bun_nar_hash": nar(args.bun.resolve().parent.parent),
                "executable_sha256": sha((package / "libexec/opencode").read_bytes()),
                "manifest_sha256": sha((ROOT / "nix/opencode-client/manifest.json").read_bytes()),
                "sdk_fixture_sha256": sha((HERE / "packaged-sdk.ts").read_bytes()),
                "runner_sha256": sha(Path(__file__).read_bytes()),
                "oracle_sha256": sha((HERE / "packaged_oracle.py").read_bytes()),
                "support_sources_sha256": tree_digest({
                    name: sha((HERE / name).read_bytes())
                    for name in ("run.py", "oracle.py", "../transport/source.py")
                }),
                "config_schema_valid": True,
                "config_fixture_sha256": sha((HERE / "verify-config.ts").read_bytes()),
                "config_example_sha256": sha((ROOT / "nix/opencode-client/teeport.json").read_bytes()),
                "report_sha256": sha(report.read_bytes()), **summary,
            })
            (args.output / "qualification.json").write_text(json.dumps(qualification, indent=2) + "\n")
            print(json.dumps(qualification, sort_keys=True))
        except (ValueError, OSError):
            print(json.dumps({"exit_code": 1, "error": "qualification-oracle"}))
            code = 1
    raise SystemExit(0 if code == 0 else 1)


if __name__ == "__main__":
    main()
