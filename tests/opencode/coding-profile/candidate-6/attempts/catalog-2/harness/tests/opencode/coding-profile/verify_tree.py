#!/usr/bin/env python3
"""Reuse the transport verifier in a separately bounded, isolated process."""
import argparse
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("transport_source", HERE.parent / "transport/source.py")
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    source.verify(args.source)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
