{ pkgs, native }:
let
  archives = import ./sources.nix { inherit pkgs; };
  deps = import ./native-deps.nix { inherit pkgs archives; };
  evidence = import ./historical-fixture.nix { inherit pkgs archives; };
  response = pkgs.fetchurl {
    name = "nvat-vbios-rim-G520-0200-885-9600A50001.json";
    url = "https://rim.attestation.nvidia.com/v1/rim/NV_GPU_VBIOS_G520_0200_885_9600A50001";
    sha256 = "d56597ef51ae24d1a9991cfff7c9aa8a23b05fe0e47ef18ab6d93b01f07fc63d";
    curlOptsList = [
      "--max-filesize" "8388608" "--max-time" "20" "--max-redirs" "0"
      "--proxy" "" "--noproxy" "*"
    ];
  };
  xml = pkgs.runCommand "nvat-vbios-rim-bounded-xml" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    python3 - ${response} "$out" <<'PY'
    import base64, hashlib, json, pathlib, sys
    with open(sys.argv[1], "rb") as stream:
        raw = stream.read(8 * 1024 * 1024 + 1)
    assert len(raw) == 28088
    assert hashlib.sha256(raw).hexdigest() == "d56597ef51ae24d1a9991cfff7c9aa8a23b05fe0e47ef18ab6d93b01f07fc63d"
    def unique(pairs):
        result = {}
        for key, value in pairs:
            assert key not in result
            result[key] = value
        return result
    response = json.loads(raw, object_pairs_hook=unique)
    assert response["id"] == "NV_GPU_VBIOS_G520_0200_885_9600A50001"
    assert response["rim_format"] == "TCG"
    assert isinstance(response["rim"], str) and len(response["rim"]) <= 8 * 1024 * 1024
    xml = base64.b64decode(response["rim"], validate=True)
    assert len(xml) == 20882 and b"\0" not in xml
    digest = hashlib.sha256(xml).hexdigest()
    assert digest == "f30d5c5d3626ea63ed63721e15dd643b973e74fc697c61d5c5f0b39fece04068"
    assert response["sha256"] == digest
    pathlib.Path(sys.argv[2]).write_bytes(xml)
    PY
  '';
in pkgs.stdenv.mkDerivation {
  pname = "teeport-vbios-rim-partial-qualification";
  version = "0.1.0";
  src = archives.nvat;
  nativeBuildInputs = [ pkgs.strace pkgs.python3 ];
  buildInputs = [ native deps.openssl deps.curl deps.xmlsec deps.libxml2 pkgs.zlib ];
  strictDeps = true;
  dontConfigure = true;
  postUnpack = ''
    for pair in "json:${archives.json}" "fmt:${archives.fmt}" "spdlog:${archives.spdlog}"; do
      name="''${pair%%:*}"
      archive="''${pair#*:}"
      mkdir "$sourceRoot/$name"
      tar -xf "$archive" --strip-components=1 -C "$sourceRoot/$name"
    done
  '';
  buildPhase = ''
    c++ -std=c++14 -Wall -Wextra -Werror -DSPDLOG_FMT_EXTERNAL -DFMT_HEADER_ONLY \
      -DXMLSEC_NO_SIZE_T -DXMLSEC_NO_XSLT=1 -DXMLSEC_NO_FTP=1 -DXMLSEC_NO_MD5=1 \
      -DXMLSEC_NO_GOST=1 -DXMLSEC_NO_GOST2012=1 \
      -DXMLSEC_NO_CRYPTO_DYNAMIC_LOADING=1 -DXMLSEC_CRYPTO_OPENSSL=1 \
      -isystem nv-attestation-sdk-cpp/include -isystem ${native}/include \
      -isystem json/include -isystem fmt/include -isystem spdlog/include \
      -isystem ${deps.openssl}/include -isystem ${deps.curl}/include \
      -isystem ${deps.xmlsec}/include/xmlsec1 -isystem ${deps.libxml2}/include/libxml2 \
      ${../../tests/nvat/vbios-rim-tests.cpp} \
      -L${native}/lib -Wl,-rpath,${native}/lib -lnvat \
      ${deps.openssl}/lib/libcrypto.a -pthread -ldl -o vbios-rim-tests
  '';
  doCheck = true;
  checkPhase = ''
    timeout 20s strace -f -qq -e trace=network,open,openat,openat2 -o trace \
      ./vbios-rim-tests ${response} ${xml} ${evidence} > result 2> diagnostics
    test ! -s diagnostics
    python3 - <<'PY'
    import pathlib, re
    result = pathlib.Path("result").read_text()
    assert re.fullmatch(r"PASS checks=[0-9]+ scope=vbios_signature_production_path_historical_interval parsed_measurements=12 report_measurement_match=not_tested ocsp=not_tested admission=not_tested\n", result)
    trace = pathlib.Path("trace").read_text()
    calls = re.findall(r"^\s*(?:[0-9]+\s+)?([A-Za-z0-9_]+)\(", trace, re.MULTILINE)
    assert calls and set(calls) <= {"open", "openat", "openat2"}
    assert not re.search(r"libnvidia-ml|/dev/nvidia|libnvidia-nscq|libnvidia-core", trace)
    print(result, end="")
    PY
  '';
  installPhase = ''
    mkdir -p "$out/bin"
    cp vbios-rim-tests "$out/bin/"
    cp result "$out/"
    printf '%s\n' 'network_syscalls=0 gpu_library_device_opens=0 native_stderr_bytes=0' \
      > "$out/trace-summary"
  '';
  # Raw collateral is fetched by hash, not vendored; redistribution remains unreviewed.
  passthru = { inherit response xml; };
  meta.description = "Partial historical VBIOS signature/path/interval diagnostic; no admission";
}
