{ pkgs, native }:
let
  archives = import ./sources.nix { inherit pkgs; };
  deps = import ./native-deps.nix { inherit pkgs archives; };
  fixture = import ./historical-fixture.nix { inherit pkgs archives; };
in
pkgs.stdenv.mkDerivation {
  pname = "teeport-nvat-native-negative-tests";
  version = "2.1.0";
  src = archives.nvat;
  nativeBuildInputs = with pkgs; [ strace python3 ];
  buildInputs = [ native deps.openssl deps.curl deps.xmlsec deps.libxml2 pkgs.zlib ];
  dontConfigure = true;
  postUnpack = ''
    for pair in \
      "jwt:${archives.jwt-cpp}" \
      "json:${archives.json}" \
      "fmt:${archives.fmt}" \
      "spdlog:${archives.spdlog}"; do
      name="''${pair%%:*}"
      archive="''${pair#*:}"
      mkdir "$sourceRoot/$name"
      tar -xf "$archive" --strip-components=1 -C "$sourceRoot/$name"
    done
  '';
  buildPhase = ''
    build_probe() {
    c++ -std=c++14 -DSPDLOG_FMT_EXTERNAL -DFMT_HEADER_ONLY -DXMLSEC_NO_SIZE_T \
      '-DNVAT_HISTORICAL_FIXTURE="${fixture}"' \
      -DXMLSEC_NO_XSLT=1 -DXMLSEC_NO_FTP=1 -DXMLSEC_NO_MD5=1 \
      -DXMLSEC_NO_GOST=1 -DXMLSEC_NO_GOST2012=1 \
      -DXMLSEC_NO_CRYPTO_DYNAMIC_LOADING=1 -DXMLSEC_CRYPTO_OPENSSL=1 \
      -Inv-attestation-sdk-cpp/include -I${native}/include \
      -Ijwt/include -Ijson/include -Ifmt/include -Ispdlog/include \
      -I${deps.openssl}/include -I${deps.curl}/include \
      -I${deps.xmlsec}/include/xmlsec1 -I${deps.libxml2}/include/libxml2 \
      ${../../tests/nvat/native-probe.cpp} \
      -L${native}/lib -Wl,-rpath,${native}/lib -lnvat \
      ${deps.openssl}/lib/libcrypto.a -pthread -ldl "$@"
    }
    build_probe -o native-probe
    build_probe -DNVAT_PRIVATE_IPC_PROBE -o private-native-probe
  '';
  doCheck = true;
  checkPhase = ''
    timeout 30s strace -f -qq -e trace=network,open,openat,openat2 -o native-probe.trace \
      ./native-probe \
      > native-probe.log 2> native-probe.stderr
    test ! -s native-probe.stderr
    python3 - <<'PY'
    import pathlib, re
    result = pathlib.Path("native-probe.log").read_text()
    assert re.fullmatch(
        r"expiry_equality=(?:accepted_requires_policy_rejection|rejected)\n"
        r"missing_ocsp_fields=defaulted_true_requires_presence_rejection\n"
        r"PASS checks=[0-9]+ admission=not_tested\n", result
    ), "native_probe_output_invalid"
    trace = pathlib.Path("native-probe.trace").read_text()
    calls = re.findall(r"^\s*(?:[0-9]+\s+)?([A-Za-z0-9_]+)\(", trace, re.MULTILINE)
    assert calls, "trace_missing"
    # The selected trace contains only file opens and the complete network
    # syscall class. Any other call is a network attempt, including failures.
    assert set(calls) <= {"open", "openat", "openat2"}, "network_syscall"
    assert not re.search(r"libnvidia-ml|/dev/nvidia|libnvidia-nscq|libnvidia-core", trace), "gpu_access"
    print(result, end="")
    print("PASS network_syscalls=0 gpu_library_device_opens=0 native_stderr_bytes=0")
    PY
  '';
  installPhase = ''
    mkdir -p "$out/bin"
    cp native-probe private-native-probe "$out/bin/"
    cp native-probe.log "$out/"
    printf '%s\n' 'network_syscalls=0 gpu_library_device_opens=0 native_stderr_bytes=0' \
      > "$out/trace-summary"
  '';
}
