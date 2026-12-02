{ native, vm ? true }:
let
  root = builtins.getFlake (toString ../..);
  pkgs = import root.inputs.nixpkgs { system = "x86_64-linux"; };
  archives = import ./sources.nix { inherit pkgs; };
  deps = import ./native-deps.nix { inherit pkgs archives; };
  package = pkgs.stdenv.mkDerivation {
  pname = "teeport-ocsp-cache-qualification";
  version = "0.1.0";
  src = ../../crates/teeport-nvidia;
  nativeBuildInputs = [ pkgs.binutils pkgs.python3 ];
  buildInputs = [ deps.openssl deps.libxml2 deps.xmlsec deps.curl pkgs.zlib ];
  strictDeps = true;
  dontConfigure = true;
  postUnpack = ''
    mkdir -p "$sourceRoot/deps/nvat" "$sourceRoot/deps/json"
    tar -xf ${archives.nvat} --strip-components=1 -C "$sourceRoot/deps/nvat"
    tar -xf ${archives.json} --strip-components=1 -C "$sourceRoot/deps/json"
    mkdir -p "$sourceRoot/deps/openssl"
    tar -xf ${archives.openssl} --strip-components=1 -C "$sourceRoot/deps/openssl"
    for name in fmt spdlog jwt-cpp; do
      mkdir -p "$sourceRoot/deps/$name"
    done
    tar -xf ${archives.fmt} --strip-components=1 -C "$sourceRoot/deps/fmt"
    tar -xf ${archives.spdlog} --strip-components=1 -C "$sourceRoot/deps/spdlog"
    tar -xf ${archives.jwt-cpp} --strip-components=1 -C "$sourceRoot/deps/jwt-cpp"
  '';
  buildPhase = ''
    python3 ${./ocsp-production-roots.py} \
      deps/nvat/nv-attestation-sdk-cpp/src/internal/certs.h src/ocsp_production_roots.hpp
    flags=(-std=c++14 -Wall -Wextra -Werror -DXMLSEC_NO_XSLT=1 -DXMLSEC_NO_SIZE_T
      -DSPDLOG_FMT_EXTERNAL -DFMT_HEADER_ONLY
      -I src -isystem deps/nvat/nv-attestation-sdk-cpp/include
      -isystem deps/nvat/nv-attestation-sdk-cpp/src -I deps/json/include
      -I deps/fmt/include -I deps/spdlog/include -I deps/jwt-cpp/include
      -I ${deps.openssl}/include -I ${builtins.storePath native}/include
      -I ${deps.libxml2}/include/libxml2 -I ${deps.xmlsec}/include/xmlsec1
      -I ${deps.curl}/include)
    c++ "''${flags[@]}" -c src/ocsp_cache.cpp -o production.o
    nm -C production.o > production-symbols.txt
    if grep -q 'Cache::for_tests' production-symbols.txt; then exit 1; fi
    python3 ${./ocsp-production-roots.py} \
      deps/nvat/nv-attestation-sdk-cpp/src/internal/certs.h --check-object production.o
    c++ "''${flags[@]}" production.o ${../../tests/nvat/ocsp-cache-production-tests.cpp} \
      ${deps.openssl}/lib/libcrypto.a -pthread -ldl -o production-tests
    c++ "''${flags[@]}" -DTEEPORT_OCSP_CACHE_TESTING \
      -DOCSP_TEST_KEYS=\"$PWD/deps/openssl/test/ocsp-tests\" \
      src/ocsp_cache.cpp ${../../tests/nvat/ocsp-cache-tests.cpp} \
      ${deps.openssl}/lib/libcrypto.a -pthread -ldl -o ocsp-cache-tests
  '';
  doCheck = true;
  checkPhase = ''
    set -o pipefail
    mkdir -p "$out/share/fixtures"
    ./ocsp-cache-tests "$out/share/fixtures" | tee qualification.log
    ln -s "$out/share/fixtures/empty.json" "$out/share/fixtures/alias.json"
  '';
  installPhase = ''
    mkdir -p "$out/lib" "$out/share/teeport-nvidia" "$out/bin"
    cp production.o "$out/lib/ocsp-cache.o"
    cp production-tests "$out/bin/"
    cp qualification.log "$out/share/teeport-nvidia/ocsp-cache-tests.log"
  '';
  };
in if vm then import ./ocsp-cache-vm.nix { inherit pkgs package; } else package
