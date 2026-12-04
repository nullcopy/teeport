# Explicit administrator utility; never invoked by the offline verifier worker.
{ pkgs, rustPlatform, toolchain, src, native }:
let
  base = import ./offline-helper.nix { inherit pkgs native; };
  nativeTool = base.overrideAttrs (old: {
    pname = "teeport-nvidia-collateral-provisioner";
    preConfigure = old.preConfigure + ''
      cmakeFlagsArray+=(
        "-DBUILD_OCSP_INTEGRATION_FIXTURES=ON"
        "-DOCSP_FIXTURE_SOURCE=${../../tests/nvat/provision-capture.cpp}"
      )
    '';
    postInstall = old.postInstall + ''
      cp "$out/bin/teeport-ocsp-helper-fixtures" "$out/bin/provision-capture"
    '';
  });
  clock = rustPlatform.buildRustPackage {
    pname = "teeport-nvidia-collateral-clock";
    version = "0.1.0";
    inherit src;
    cargoLock = import ../cargo-lock.nix;
    nativeBuildInputs = [ toolchain ];
    cargoBuildFlags = [ "--package=teeport-foundation" ];
    doCheck = false;
    postBuild = ''
      rustc --edition=2021 ${../../tests/nvat/nvidia-ocsp/clock.rs} \
        --extern teeport_foundation="$PWD/target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/libteeport_foundation.rlib" \
        -L dependency="$PWD/target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/deps" \
        -o collateral-clock
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      cp collateral-clock "$out/bin/"
    '';
  };
  scripts = pkgs.runCommand "teeport-nvidia-collateral-source" { } ''
    mkdir -p "$out/nvidia-ocsp"
    cp ${../../tests/nvat/acquire-capture-collateral.py} "$out/acquire-capture-collateral.py"
    cp ${../../tests/nvat/nvidia-ocsp/acquire.py} "$out/nvidia-ocsp/acquire.py"
    cp ${../../tests/nvat/check-capture-collateral.py} "$out/check-capture-collateral.py"
  '';
  collector = pkgs.writeShellApplication {
    name = "acquire-nvidia-collateral";
    runtimeInputs = [ pkgs.python3 pkgs.nix ];
    text = ''
      exec python3 -I ${scripts}/acquire-capture-collateral.py \
        --tool ${nativeTool}/bin/provision-capture \
        --clock ${clock}/bin/collateral-clock \
        --ca-file ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt "$@"
    '';
  };
in pkgs.symlinkJoin {
  name = "teeport-nvidia-collateral-tools";
  paths = [ nativeTool clock collector ];
  passthru = { inherit nativeTool clock collector scripts; };
}
