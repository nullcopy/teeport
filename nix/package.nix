{
  lib,
  rustPlatform,
  src,
  notices,
}:

rustPlatform.buildRustPackage {
  pname = "teeport";
  version = "0.1.0";
  src = lib.cleanSourceWith {
    inherit src;
    filter =
      path: _:
      let
        relative = lib.removePrefix "${toString src}/" (toString path);
        top = builtins.head (lib.splitString "/" relative);
      in
      toString path == toString src
      || builtins.elem top [
        "Cargo.toml"
        "Cargo.lock"
        "rust-toolchain.toml"
        ".cargo"
        "crates"
        "assets"
        "docs"
        "LICENSE"
      ]
      || builtins.elem relative [
        "tests"
        "tests/opencode"
        "tests/opencode/stock"
        "tests/opencode/stock/opencode.json"
      ];
  };
  cargoLock = import ./cargo-lock.nix;
  cargoBuildFlags = [
    "--package=teeport"
    "--package=teeport-schema"
    "--package=teeport-helper"
    "--package=teeport-attestation"
    "--features=teeport-attestation/measured-boot"
    "--bin=teeport"
    "--bin=teeport-schema-worker"
    "--bin=teeport-helper-launcher"
    "--bin=teeport-attestation-worker"
    "--bin=teeport-admission-worker"
  ];
  cargoTestFlags = [ "--package=teeport" ];
  strictDeps = true;
  doCheck = true;
  postInstall = ''
    install -Dm444 LICENSE "$out/share/licenses/teeport/LICENSE"
    mkdir -p "$out/share/teeport/contracts"
    cp docs/design/{operations,local-api,attestation-policy,venice-legacy}.md \
      "$out/share/teeport/contracts/"
    install -Dm444 tests/opencode/stock/opencode.json \
      "$out/share/teeport/examples/opencode.json"
    ln -s ${notices} "$out/share/licenses/teeport/upstream"
  '';
  passthru = {
    thirdPartyNotices = notices;
    legalClearance = false;
  };
  meta = {
    description = "Loopback legacy encrypted inference relay";
    mainProgram = "teeport";
    platforms = [ "x86_64-linux" ];
    license = lib.licenses.agpl3Plus;
  };
}
