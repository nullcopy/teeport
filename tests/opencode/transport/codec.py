#!/usr/bin/env python3
"""Compile the fixture probe against a caller-selected Teeport codec workspace."""
import argparse
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--launcher")
    parser.add_argument("--worker")
    args = parser.parse_args()
    assert bool(args.launcher) == bool(args.worker)
    version = subprocess.check_output(["rustc", "--version"], text=True)
    assert version.startswith("rustc 1.88.0 "), "Rust 1.88.0 is required"
    target = args.target.resolve()
    subprocess.run(["cargo", "build", "--manifest-path", str(args.workspace / "Cargo.toml"),
                    "--locked", "--offline", "-p", "teeport-codec", "-p", "teeport-schema",
                    "--target-dir", str(target)], check=True)
    dependencies = target / "debug/deps"
    serde = list(dependencies.glob("libserde_json-*.rlib"))
    assert len(serde) == 1, "use a clean dedicated target"
    with tempfile.TemporaryDirectory(prefix="teeport-transport-codec-") as temporary:
        binary = Path(temporary) / "codec-probe"
        subprocess.run(["rustc", "--edition=2021", str(HERE / "codec_probe.rs"),
                        "-L", "dependency=" + str(dependencies),
                        "--extern", "teeport_codec=" + str(target / "debug/libteeport_codec.rlib"),
                        "--extern", "teeport_schema=" + str(target / "debug/libteeport_schema.rlib"),
                        "--extern", "serde_json=" + str(serde[0]), "-o", str(binary)], check=True)
        command = [str(binary), str(args.requests)]
        if args.launcher:
            command += [args.launcher, args.worker]
        subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
