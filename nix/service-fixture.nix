{
  pkgs,
  rustPlatform,
  src,
}:
let
  fixture = rustPlatform.buildRustPackage {
    pname = "teeport-socket-fixture-tests";
    version = "0.1.0";
    src = pkgs.lib.cleanSourceWith {
      inherit src;
      filter =
        path: _:
        let
          relative = pkgs.lib.removePrefix "${toString src}/" (toString path);
          top = builtins.head (pkgs.lib.splitString "/" relative);
        in
        toString path == toString src
        || builtins.elem top [
          "Cargo.toml"
          "Cargo.lock"
          "rust-toolchain.toml"
          ".cargo"
          "crates"
          "assets"
          "LICENSE"
        ];
    };
    cargoLock = import ./cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    strictDeps = true;
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      cargo pkgid --locked --offline --package teeport > package-id
      cargo test --locked --offline --release --package teeport --lib --no-run \
        --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --message-format=json > test-artifacts.json
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r --arg package "$(cat package-id)" \
        'select(.reason == "compiler-artifact" and .package_id == $package
        and .target.name == "teeport" and .profile.test
        and .executable != null) | .executable' test-artifacts.json > executable-paths
      test "$(wc -l < executable-paths)" = 1
      cp "$(cat executable-paths)" "$out/bin/teeport-socket-fixture-tests"
    '';
    passthru.testExecutable = "${fixture}/bin/teeport-socket-fixture-tests";
    meta = {
      description = "Test-only actual-socket service fixture; not a production daemon";
      platforms = [ "x86_64-linux" ];
      license = pkgs.lib.licenses.agpl3Plus;
    };
  };
in
fixture
