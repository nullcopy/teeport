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
    cargo metadata --locked --offline --no-deps --format-version=1 \
      | jq -r --arg name ${pkgs.lib.escapeShellArg package} \
        '.packages[] | select(.name == $name) | .id' > package-id
    test "$(wc -l < package-id)" = 1
    cargo test --locked --offline --release --workspace --all-features \
      --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
      --test isolated --no-run --message-format=json \
      > test-artifacts.json
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p "$out/bin"
    jq -r --arg package "$(cat package-id)" \
      'select(.reason == "compiler-artifact" and .package_id == $package
      and .target.name == "isolated"
      and .executable != null) | .executable' test-artifacts.json > executable-paths
    test "$(wc -l < executable-paths)" = 1
    cp "$(cat executable-paths)" "$out/bin/${executable}"
  '';
}
