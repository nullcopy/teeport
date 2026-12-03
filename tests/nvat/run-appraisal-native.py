#!/usr/bin/env python3
"""Build regression tests against an explicit prebuilt, unmodified pinned SDK."""
import argparse
from pathlib import Path
import subprocess
import shutil
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--native-build", type=Path, required=True)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--vbios-xml", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--challenge-nonce-file", type=Path)
    parser.add_argument("--driver-rim-response", type=Path)
    parser.add_argument("--vbios-rim-response", type=Path)
    parser.add_argument("--build-provisioner", action="store_true")
    parser.add_argument("--ocsp-manifest", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    assets = args.assets.resolve()
    if args.vbios_xml:
        copied = Path(tempfile.mkdtemp(prefix="assets-", dir=output))
        shutil.copytree(assets, copied, dirs_exist_ok=True)
        assets = copied
        assets.chmod(0o700)
        if (assets / "vbios.xml").exists():
            (assets / "vbios.xml").chmod(0o600)
        shutil.copyfile(args.vbios_xml, assets / "vbios.xml")
    sources, native = args.sources.resolve(), args.native_build.resolve()
    subprocess.run([
        "python3", str(root / "nix/nvat/ocsp-production-roots.py"),
        str(sources / "nvat/nv-attestation-sdk-cpp/src/internal/certs.h"),
        str(output / "ocsp_production_roots.hpp"),
    ], check=True)
    flags = ["c++", "-std=c++14", "-Wall", "-Wextra", "-Werror",
             "-DSPDLOG_FMT_EXTERNAL", "-DFMT_HEADER_ONLY",
             "-DXMLSEC_NO_SIZE_T", "-DXMLSEC_NO_XSLT=1"]
    for path in [
        root / "crates/teeport-nvidia/src", output,
        sources / "nvat/nv-attestation-sdk-cpp/include",
        sources / "nvat/nv-attestation-sdk-cpp/src",
        sources / "json/include", sources / "fmt/include",
        sources / "spdlog/include", sources / "jwt-cpp/include",
        native / "include", native / "openssl-install/include",
        native / "curl-install/include", native / "xmlsec-install/include/xmlsec1",
        native / "libxml2-install/include/libxml2",
    ]:
        flags.extend(["-isystem", str(path)])
    cache = root / "crates/teeport-nvidia/src/ocsp_cache.cpp"
    libraries = [str(native / "openssl-install/lib/libcrypto.a"), "-pthread", "-ldl"]
    if args.build_provisioner:
        subprocess.run(flags + [
            '-DTEEPORT_NVIDIA_CONFIG="unused-in-collateral-provisioner"',
            '-DTEEPORT_NVIDIA_CONFIG_SHA256="unused-in-collateral-provisioner"',
            str(cache), str(root / "tests/nvat/provision-capture.cpp"),
            f"-L{native}", f"-Wl,-rpath,{native}", "-lnvat",
            *libraries, "-o", str(output / "provision-capture")], check=True)
        return
    subprocess.run(flags + ["-DTEEPORT_OCSP_CACHE_TESTING",
        f'-DOCSP_TEST_KEYS="{sources}/openssl/test/ocsp-tests"',
        str(cache), str(root / "tests/nvat/ocsp-cache-tests.cpp"),
        *libraries, "-o", str(output / "ocsp-cache-tests")], check=True)
    subprocess.run([str(output / "ocsp-cache-tests")], check=True)
    subprocess.run(flags + [
        f'-DTEEPORT_NVIDIA_CONFIG="{args.assets.resolve()}/config.json"',
        '-DTEEPORT_NVIDIA_CONFIG_SHA256="unused-in-policy-tests"',
        f'-DPOLICY_FIXTURE_DIRECTORY="{assets}"',
        *(["-DPOLICY_EXPECT_VBIOS"] if args.vbios_xml else []),
        str(cache), str(root / "tests/nvat/offline-policy-tests.cpp"),
        f"-L{native}", f"-Wl,-rpath,{native}", "-lnvat",
        *libraries, "-o", str(output / "policy-tests")], check=True)
    subprocess.run([str(output / "policy-tests")], check=True)
    if args.capture:
        if not args.driver_rim_response or not args.vbios_rim_response:
            parser.error("--capture requires both exact public RIM responses")
        subprocess.run(flags + [
            '-DTEEPORT_NVIDIA_CONFIG="unused-in-capture-diagnostic"',
            '-DTEEPORT_NVIDIA_CONFIG_SHA256="unused-in-capture-diagnostic"',
            str(cache), str(root / "tests/nvat/appraise-capture.cpp"),
            f"-L{native}", f"-Wl,-rpath,{native}", "-lnvat",
            *libraries, "-o", str(output / "appraise-capture")], check=True)
        subprocess.run([str(output / "appraise-capture"), str(args.capture),
            str(args.driver_rim_response), str(args.vbios_rim_response),
            str(args.challenge_nonce_file or args.capture.with_suffix(".nonce")),
            *([str(args.ocsp_manifest)] if args.ocsp_manifest else [])], check=True)


if __name__ == "__main__":
    main()
