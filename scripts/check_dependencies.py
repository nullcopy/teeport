#!/usr/bin/env python3
"""Check direct Cargo pins and lock identities without executing dependencies."""

from pathlib import Path
import re
import sys
import tomllib


def check(root: Path) -> list[str]:
    errors: list[str] = []
    workspace = tomllib.loads((root / "Cargo.toml").read_text())
    shared = workspace.get("workspace", {}).get("dependencies", {})
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    locked = {(p["name"], p["version"]): p for p in lock["package"]}
    manifest_paths = [root / "Cargo.toml", *sorted((root / "crates").glob("*/Cargo.toml"))]
    forbidden = {"danger-allow-tcb-override", "legacy_compatibility", "unbounded_depth"}
    known_checksums = dict(
        ((name, version), checksum)
        for name, version, checksum in re.findall(
            r"^([\w-]+) ([\w.+-]+) ([0-9a-f]{64})$",
            (root / "docs/design/dependencies.md").read_text(),
            re.MULTILINE,
        )
    )
    for package in lock["package"]:
        source = package.get("source")
        if source is None:
            continue
        if source == "registry+https://github.com/rust-lang/crates.io-index":
            checksum = package.get("checksum", "")
            if not re.fullmatch(r"[0-9a-f]{64}", checksum):
                errors.append(f"{package['name']}: invalid registry checksum")
            expected = known_checksums.get((package["name"], package["version"]))
            if expected is not None and checksum != expected:
                errors.append(f"{package['name']}: checksum differs from selected archive")
        elif source.startswith("git+"):
            if not re.search(r"\?rev=[0-9a-f]{40}#[0-9a-f]{40}$", source):
                errors.append(f"{package['name']}: git source lacks immutable revision")
        else:
            errors.append(f"{package['name']}: unapproved package source")
    for path in manifest_paths:
        manifest = tomllib.loads(path.read_text())
        location = str(path.relative_to(root))
        if "patch" in manifest or "replace" in manifest:
            errors.append(f"{location}: dependency replacement is forbidden")
        sections = [manifest, *manifest.get("target", {}).values()]
        if path == root / "Cargo.toml":
            sections.append(manifest.get("workspace", {}))
        for section in sections:
            for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, original in section.get(kind, {}).items():
                    spec = {"version": original} if isinstance(original, str) else original
                    if spec.get("workspace"):
                        original = shared.get(name)
                        if original is None:
                            errors.append(f"{location}: missing workspace dependency {name}")
                            continue
                        inherited = {"version": original} if isinstance(original, str) else original
                        spec = {
                            **inherited,
                            **{k: v for k, v in spec.items() if k != "workspace"},
                            "features": [
                                *inherited.get("features", []),
                                *spec.get("features", []),
                            ],
                        }
                    if forbidden.intersection(spec.get("features", [])):
                        errors.append(f"{location}: forbidden feature for {name}")
                    if "path" in spec:
                        destination = (path.parent / spec["path"]).resolve()
                        if not destination.is_relative_to(root.resolve()):
                            errors.append(f"{location}: dependency path escapes repository")
                        elif not (destination / "Cargo.toml").is_file():
                            errors.append(f"{location}: dependency path is missing")
                    elif "git" in spec:
                        if not re.fullmatch(r"[0-9a-f]{40}", spec.get("rev", "")):
                            errors.append(f"{location}: unpinned git dependency {name}")
                    else:
                        version = spec.get("version", "")
                        if not re.fullmatch(r"=[0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.+-]+)?", version):
                            errors.append(f"{location}: dependency {name} needs an exact version")
                            continue
                        identity = (spec.get("package", name), version[1:])
                        # Unused workspace declarations need not appear in Cargo.lock.
                        if path != root / "Cargo.toml" and identity not in locked:
                            errors.append(f"{location}: direct pin {name} absent from lock")
    return errors


def main() -> int:
    errors = check(Path(__file__).resolve().parents[1])
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Direct Cargo pins and lock source/checksum identities pass.")
    print("This does not establish MSRV compatibility, advisory clearance or verifier correctness.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
