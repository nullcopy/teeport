{ pkgs, rustPlatform, toolchain }:
let
  archives = import ./sources.nix { inherit pkgs; };
  native = import ./native-deps.nix { inherit pkgs archives; };
  manifest = (builtins.fromJSON (builtins.readFile ./sources.json)).sources;
  unpack = pkgs.lib.concatMapStringsSep "\n" (entry: ''
    mkdir -p ${entry.name}
    tar -xf ${archives.${entry.name}} --strip-components=1 -C ${entry.name}
  '') manifest;
  sourceFlags = pkgs.lib.concatMapStringsSep " \\\n" (name:
    ''-DFETCHCONTENT_SOURCE_DIR_${pkgs.lib.toUpper name}="$PWD/${name}"''
  ) [ "corrosion" "regorus" "jwt-cpp" "json" "zcbor" "fmt" "spdlog" ];
in
pkgs.stdenv.mkDerivation {
  pname = "teeport-nvat-native";
  version = "2.1.0";
  dontUnpack = false;
  unpackPhase = ''
    runHook preUnpack
    mkdir source
    cd source
    ${unpack}
    cp ${./regorus-ffi.Cargo.lock} regorus/bindings/ffi/Cargo.lock
    sourceRoot="$PWD"
    runHook postUnpack
  '';
  cargoRoot = "regorus/bindings/ffi";
  cargoDeps = rustPlatform.importCargoLock {
    lockFile = ./regorus-ffi.Cargo.lock;
  };
  nativeBuildInputs = with pkgs; [
    cmake gnumake perl autoconf automake libtool pkg-config git
    toolchain rustPlatform.cargoSetupHook
  ];
  buildInputs = [ pkgs.zlib native.openssl native.libxml2 native.xmlsec native.curl ];
  strictDeps = true;
  CARGO_NET_OFFLINE = "true";
  CARGO_BUILD_JOBS = "2";
  configurePhase = ''
    runHook preConfigure
    cmake -S nvat/nv-attestation-sdk-cpp -B build \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
      -DCMAKE_POLICY_DEFAULT_CMP0169=OLD \
      -DCMAKE_INSTALL_PREFIX="$out" \
      -DCMAKE_BUILD_PARALLEL_LEVEL=2 \
      -DBUILD_TESTING=OFF -DBUILD_EXAMPLES=OFF \
      -DREGENERATE_ZCBOR=OFF -DUSE_SYSTEM_DEPS=ON \
      -DOPENSSL_ROOT_DIR=${native.openssl} \
      -DOPENSSL_USE_STATIC_LIBS=TRUE \
      -DCURL_LIBRARY=${native.curl}/lib/libcurl.a \
      -DCURL_INCLUDE_DIR=${native.curl}/include \
      -DLIBXML2_LIBRARY=${native.libxml2}/lib/libxml2.a \
      -DLIBXML2_INCLUDE_DIR=${native.libxml2}/include/libxml2 \
      -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
      ${sourceFlags}
    cmp ${./regorus-ffi.Cargo.lock} regorus/bindings/ffi/Cargo.lock
    runHook postConfigure
  '';
  buildPhase = ''
    runHook preBuild
    cmake --build build --target nvat --parallel 2
    cmp ${./regorus-ffi.Cargo.lock} regorus/bindings/ffi/Cargo.lock
    runHook postBuild
  '';
  installPhase = ''
    runHook preInstall
    cmake --install build
    mkdir -p "$out/share/licenses"
    ${pkgs.lib.concatMapStringsSep "\n" (entry: ''
      mkdir -p "$out/share/licenses/${entry.name}"
      cp ${entry.name}/${entry.notice} "$out/share/licenses/${entry.name}/"
    '') manifest}
    cp xmlsec/COPYING "$out/share/licenses/xmlsec/"
    cp -r json/LICENSES "$out/share/licenses/json/"
    runHook postInstall
  '';
  doCheck = false;
  meta = {
    description = "Unmodified pinned NVAT native library; no admission policy";
    platforms = [ "x86_64-linux" ];
    license = pkgs.lib.licenses.asl20;
  };
}
