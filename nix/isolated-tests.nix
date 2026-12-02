{ pkgs, rustPlatform, src, package, executable }:
rustPlatform.buildRustPackage {
  pname = "${package}-isolated-tests";
  version = "0.1.0";
  inherit src;
  cargoLock = import ./cargo-lock.nix;
  nativeBuildInputs = [ pkgs.jq ];
  strictDeps = true;
  doCheck = false;
  buildPhase = ''
    runHook preBuild
    cargo test --locked --offline --release \
      --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
      --package ${package} --test isolated --no-run --message-format=json \
      > test-artifacts.json
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p "$out/bin"
    jq -r 'select(.reason == "compiler-artifact" and .target.name == "isolated"
      and .executable != null) | .executable' test-artifacts.json > executable-paths
    test "$(wc -l < executable-paths)" = 1
    cp "$(cat executable-paths)" "$out/bin/${executable}"
  '';
}
