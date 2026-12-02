#!/usr/bin/env python3
"""Build unmodified prefetched NVAT sources; no service requests or GPU access."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2, choices=range(1, 9))
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    entries = json.loads((here / "sources.json").read_text())["sources"]
    archives = json.loads(args.archives.read_text())
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    sources = work / "sources"
    sources.mkdir(exist_ok=True)
    build = work / "build"
    if build.exists():
        parser.error("--work must not contain a previous build directory")
    for entry in entries:
        archive = Path(archives[entry["name"]])
        digest = hashlib.sha256(archive.read_bytes()).digest()
        if "sha256-" + base64.b64encode(digest).decode() != entry["hash"]:
            raise ValueError("source_hash_mismatch")
        destination = sources / entry["name"]
        # Never reuse an unchecked writable source/cache tree.
        if destination.exists():
            parser.error("--work must not contain extracted source directories")
        destination.mkdir()
        with tarfile.open(archive) as tar:
            for member in tar:
                parts = member.name.split("/", 1)
                if len(parts) != 2 or not parts[1]:
                    continue
                member.name = parts[1]
                tar.extract(member, destination, filter="data")
        notice = destination / entry["notice"]
        if not notice.is_file():
            raise ValueError("source_notice_missing")
        if "notice_sha256" in entry:
            if hashlib.sha256(notice.read_bytes()).hexdigest() != entry["notice_sha256"]:
                raise ValueError("source_notice_mismatch")
        if entry["name"] in ("openssl", "libxml2", "xmlsec", "curl"):
            # ExternalProject's documented default download cache is <prefix>/src.
            cache = build / (entry["name"] + "_external-prefix") / "src"
            cache.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(archive, cache / entry["filename"])
    lock = here / "regorus-ffi.Cargo.lock"
    if not lock.is_file():
        raise ValueError("regorus_lock_missing")
    shutil.copyfile(lock, sources / "regorus/bindings/ffi/Cargo.lock")
    command = [
        "cmake", "-S", str(sources / "nvat/nv-attestation-sdk-cpp"),
        "-B", str(build), "-DCMAKE_BUILD_TYPE=Release",
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
        "-DCMAKE_POLICY_DEFAULT_CMP0169=OLD",
        "-DCMAKE_INSTALL_PREFIX=" + str(work / "install"),
        "-DBUILD_TESTING=OFF", "-DBUILD_EXAMPLES=OFF",
        "-DREGENERATE_ZCBOR=OFF", "-DUSE_SYSTEM_DEPS=OFF",
        "-DFETCHCONTENT_FULLY_DISCONNECTED=ON",
        "-DCMAKE_BUILD_PARALLEL_LEVEL=" + str(args.jobs),
    ]
    for name in ("corrosion", "regorus", "jwt-cpp", "json", "zcbor", "fmt", "spdlog"):
        command.append("-DFETCHCONTENT_SOURCE_DIR_" + name.upper() + "=" + str(sources / name))
    env = os.environ.copy()
    # Registry acquisition is a separate source-only prefetch operation.
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_BUILD_JOBS"] = str(args.jobs)
    subprocess.run(command, env=env, check=True)
    if lock.read_bytes() != (sources / "regorus/bindings/ffi/Cargo.lock").read_bytes():
        raise ValueError("regorus_lock_changed")
    subprocess.run(["cmake", "--build", str(build), "--target", "nvat",
                    "--parallel", str(args.jobs)], env=env, check=True)
    if lock.read_bytes() != (sources / "regorus/bindings/ffi/Cargo.lock").read_bytes():
        raise ValueError("regorus_lock_changed")
    subprocess.run(["cmake", "--install", str(build)], env=env, check=True)


if __name__ == "__main__":
    main()
