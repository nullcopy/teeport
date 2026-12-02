#!/usr/bin/env python3
"""Run immutable-source checks and the actual Teeport preflight/worker probe."""
import argparse
import glob
import os
from pathlib import Path
import subprocess
import tempfile

import extract

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def run_probe(launcher=None, worker=None):
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "teeport-schema",
                    "--target-dir", str(target)], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="opencode-probe-") as temp:
        binary = Path(temp) / "probe"
        deps = target / "debug/deps"
        serde = glob.glob(str(deps / "libserde_json-*.rlib"))
        # Multiple feature variants are ambiguous; the caller uses a dedicated target.
        assert len(serde) == 1, "use a clean dedicated CARGO_TARGET_DIR"
        subprocess.run(["rustc", "--edition=2021", str(HERE / "probe.rs"),
                        "-L", "dependency=" + str(deps),
                        "--extern", "teeport_schema=" + str(target / "debug/libteeport_schema.rlib"),
                        "--extern", "serde_json=" + serde[0], "-o", str(binary)], check=True)
        command = [str(binary), str(HERE)]
        if launcher:
            command += [launcher, worker]
        subprocess.run(command, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", action="store_true")
    parser.add_argument("--launcher")
    parser.add_argument("--worker")
    args = parser.parse_args()
    assert bool(args.launcher) == bool(args.worker)
    extract.verify()
    if args.rust or args.launcher:
        run_probe(args.launcher, args.worker)
