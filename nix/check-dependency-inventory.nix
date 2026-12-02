{ pkgs, rustPlatform, src }:
rustPlatform.buildRustPackage {
  pname = "teeport-dependency-inventory";
  version = "0.1.0";
  inherit src;
  cargoLock = import ./cargo-lock.nix;
  nativeBuildInputs = [ pkgs.python3 ];
  strictDeps = true;
  doCheck = false;
  buildPhase = ''
    runHook preBuild
    python3 scripts/dependency_inventory.py --output dependency-inventory.json
    python3 -m unittest discover -s scripts -p 'test_dependency_inventory.py'
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p "$out"
    cp dependency-inventory.json "$out/"
  '';
}
