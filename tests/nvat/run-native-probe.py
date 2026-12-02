#!/usr/bin/env python3
"""Compile and trace synthetic native API tests against an existing native build."""
import argparse
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    build = work / "build"
    sources = work / "sources"
    sdk = sources / "nvat/nv-attestation-sdk-cpp"
    executable = work / "native-probe"
    command = [
        "c++", "-std=c++14", "-DSPDLOG_FMT_EXTERNAL", "-DFMT_HEADER_ONLY",
        "-DXMLSEC_NO_SIZE_T",
        '-DNVAT_HISTORICAL_FIXTURE="' + str(sdk / "unit-tests/testdata/evidence_hopper_590_12.json") + '"',
        "-DXMLSEC_NO_XSLT=1", "-DXMLSEC_NO_FTP=1", "-DXMLSEC_NO_MD5=1",
        "-DXMLSEC_NO_GOST=1", "-DXMLSEC_NO_GOST2012=1",
        "-DXMLSEC_NO_CRYPTO_DYNAMIC_LOADING=1", "-DXMLSEC_CRYPTO_OPENSSL=1",
        "-I" + str(sdk / "include"),
        "-I" + str(build / "include"),
        "-I" + str(sources / "jwt-cpp/include"),
        "-I" + str(sources / "json/include"),
        "-I" + str(sources / "fmt/include"),
        "-I" + str(sources / "spdlog/include"),
        "-I" + str(build / "openssl-install/include"),
        "-I" + str(build / "curl-install/include"),
        "-I" + str(build / "libxml2-install/include/libxml2"),
        "-I" + str(build / "xmlsec-install/include/xmlsec1"),
        str(Path(__file__).with_name("native-probe.cpp")),
        "-L" + str(build), "-Wl,-rpath," + str(build), "-lnvat",
        str(build / "openssl-install/lib/libcrypto.a"),
        "-pthread", "-ldl", "-o", str(executable),
    ]
    subprocess.run(command, check=True)
    trace = work / "native-probe.trace"
    result = subprocess.run([
        "strace", "-f", "-qq", "-e", "trace=network,open,openat,openat2",
        "-o", str(trace), str(executable),
    ], capture_output=True, text=True, timeout=30)
    # Never forward native exceptions, diagnostics or input excerpts.
    if result.returncode or result.stderr:
        raise RuntimeError("native_probe_failed_or_emitted_diagnostics")
    if not re.fullmatch(
        r"expiry_equality=(?:accepted_requires_policy_rejection|rejected)\n"
        r"missing_ocsp_fields=defaulted_true_requires_presence_rejection\n"
        r"PASS checks=[0-9]+ admission=not_tested\n", result.stdout
    ):
        raise RuntimeError("native_probe_output_invalid")
    observations = trace.read_text()
    calls = re.findall(r"^\s*(?:[0-9]+\s+)?([A-Za-z0-9_]+)\(", observations, re.MULTILINE)
    if not calls or not set(calls) <= {"open", "openat", "openat2"}:
        raise RuntimeError("native_probe_network_syscall")
    if re.search(r"libnvidia-ml|/dev/nvidia|libnvidia-nscq|libnvidia-core", observations):
        raise RuntimeError("native_probe_gpu_access")
    print(result.stdout, end="")
    print("PASS network_syscalls=0 gpu_library_device_opens=0 native_stderr_bytes=0")


if __name__ == "__main__":
    main()
