{ pkgs, native, config ? null, vbiosXml ? null }:
let
  archives = import ./sources.nix { inherit pkgs; };
  deps = import ./native-deps.nix { inherit pkgs archives; };
  assets = pkgs.runCommand "teeport-nvidia-offline-qualification-assets" {
    nativeBuildInputs = [ pkgs.python3 pkgs.openssl ];
  } ''
    mkdir -p "$out"
    tar -xf ${archives.nvat} --strip-components=1
    export FIXTURES="$PWD/nv-attestation-sdk-cpp/unit-tests/testdata"
    export OUTPUT="$out"
    python3 - <<'PY'
    import base64, hashlib, json, os, pathlib, re, subprocess
    source = pathlib.Path(os.environ["FIXTURES"])
    out = pathlib.Path(os.environ["OUTPUT"])
    paths = {
        "historical.json": source / "evidence_hopper_590_12.json",
        "driver550.xml": source / "NV_GPU_DRIVER_GH100_550.144.03.xml",
        "driver550-bad-signature.xml": source / "incorrect_signature_driver_rim.xml",
        "historical-nras.json": source / "sample_attestation_data/hopperClaimsv3_detached_eat.json",
        "unrelated-negative.pem": source / "x509_verified_path/unrelated.pem",
    }
    ${pkgs.lib.optionalString (vbiosXml != null) ''
    paths["vbios.xml"] = pathlib.Path("${vbiosXml}")
    ''}
    records = {}
    for name, path in paths.items():
        body = path.read_bytes()
        (out / name).write_bytes(body)
        records[name] = {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
    fixture = json.loads((out / "historical.json").read_text())
    certificate = base64.b64decode(fixture[0]["certificate"], validate=True)
    serial = subprocess.check_output(
        ["openssl", "x509", "-noout", "-serial"], input=certificate, stderr=subprocess.DEVNULL
    ).decode().strip().split("=")[1]
    metadata = {
        "schema": 1,
        "source_revision": "14ac893d93b2a9e233bbade7971d51750ffeadd8",
        "fixture_nonce": fixture[0]["nonce"],
        "fixture_device_serial": str(int(serial, 16)),
        "artifacts": records,
        "nras_historical_signing_keys": "not_present_in_selected_fixture_tree",
        "raw_ocsp_request_response_pairs": "not_present_in_selected_fixture_tree",
    }
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    config = {
        "schema": "teeport.nvidia.config.v1",
        "purpose": "qualification",
        "sdk_revision": metadata["source_revision"],
        "policy_sha256": "1" * 64,
        "nras_keys": [],
        "rims": [{
            "id": "NV_GPU_DRIVER_GH100_550.144.03",
            "artifact": {
                "path": str(out / "driver550.xml"),
                "sha256": records["driver550.xml"]["sha256"],
            },
        }],
    }
    ${pkgs.lib.optionalString (vbiosXml != null) ''
    config["rims"].append({
        "id": "NV_GPU_VBIOS_G520_0200_885_9600A50001",
        "artifact": {
            "path": str(out / "vbios.xml"),
            "sha256": records["vbios.xml"]["sha256"],
        },
    })
    ''}
    (out / "config.json").write_text(json.dumps(config, separators=(",", ":")) + "\n")
    PY
  '';
  helperConfig = if config == null then "${assets}/config.json" else config;
in
pkgs.stdenv.mkDerivation {
  pname = "teeport-nvidia-offline";
  version = "0.1.0";
  src = pkgs.lib.cleanSourceWith {
    name = "teeport-nvidia-source";
    src = ../../crates/teeport-nvidia;
    filter = path: type:
      type == "directory" ||
      builtins.baseNameOf path == "CMakeLists.txt" ||
      pkgs.lib.hasSuffix ".cpp" path ||
      pkgs.lib.hasSuffix ".h" path ||
      pkgs.lib.hasSuffix ".hpp" path;
  };
  nativeBuildInputs = [ pkgs.cmake pkgs.python3 ];
  buildInputs = [ native deps.openssl deps.curl deps.xmlsec deps.libxml2 pkgs.zlib ];
  strictDeps = true;
  dontPatchShebangs = true;
  postUnpack = pkgs.lib.concatMapStringsSep "\n" (name: ''
    mkdir -p "$sourceRoot/deps/${name}"
    tar -xf ${archives.${name}} --strip-components=1 -C "$sourceRoot/deps/${name}"
  '') [ "nvat" "json" "jwt-cpp" "fmt" "spdlog" ];
  preConfigure = ''
    cmakeFlagsArray+=(
      "-DNVAT_SOURCE=$PWD/deps/nvat/nv-attestation-sdk-cpp"
      "-DOCSP_ROOT_GENERATOR=${./ocsp-production-roots.py}"
      "-DNVAT_PREFIX=${native}"
      "-DNVAT_JSON=$PWD/deps/json"
      "-DNVAT_JWT=$PWD/deps/jwt-cpp"
      "-DNVAT_FMT=$PWD/deps/fmt"
      "-DNVAT_SPDLOG=$PWD/deps/spdlog"
      "-DNVAT_OPENSSL=${deps.openssl}"
      "-DNVAT_CURL=${deps.curl}"
      "-DNVAT_XMLSEC=${deps.xmlsec}"
      "-DNVAT_LIBXML2=${deps.libxml2}"
      "-DHELPER_CONFIG=${helperConfig}"
      "-DHELPER_CONFIG_SHA256=$(sha256sum ${helperConfig} | cut -d' ' -f1)"
      "-DBUILD_POLICY_TESTS=ON"
      "-DPOLICY_TEST_SOURCE=${../../tests/nvat/offline-policy-tests.cpp}"
       "-DPOLICY_FIXTURE_DIRECTORY=${assets}"
       "-DPOLICY_EXPECT_VBIOS=${if vbiosXml == null then "OFF" else "ON"}"
    )
  '';
  doCheck = true;
  postBuild = ''
    python3 ${./ocsp-production-roots.py} \
      ../deps/nvat/nv-attestation-sdk-cpp/src/internal/certs.h --check-object \
      CMakeFiles/teeport-nvidia-offline.dir/src/ocsp_cache.cpp.o
    nm -C teeport-nvidia-offline > helper-symbols.txt
    if grep -q 'Cache::for_tests' helper-symbols.txt; then exit 1; fi
  '';
  checkPhase = ''
    if ! ./teeport-nvidia-policy-tests > policy-tests.log 2> /dev/null; then
      cat policy-tests.log
      exit 1
    fi
    cat policy-tests.log
  '';
  postInstall = ''
    mkdir -p "$out/share/licenses/teeport-nvidia"
    cp ${../../LICENSE} "$out/share/licenses/teeport-nvidia/LICENSE"
    mkdir -p "$out/share/teeport-nvidia"
    cp policy-tests.log "$out/share/teeport-nvidia/qualification-tests.log"
  '';
  passthru = { inherit assets; config = helperConfig; };
  meta = {
    description = "Private offline NVAT appraiser with explicit incomplete findings";
    platforms = [ "x86_64-linux" ];
    license = pkgs.lib.licenses.agpl3Plus;
  };
}
