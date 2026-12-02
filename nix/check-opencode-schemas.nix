{ pkgs, rustPlatform, src }:
let
  effect = pkgs.fetchurl {
    url = "https://registry.npmjs.org/effect/-/effect-4.1.0.tgz";
    hash = "sha256-QXBaNclkGS38dChj8OCZcnzNp/8r1noG0JsJOjNvKw4=";
  };
  probes = rustPlatform.buildRustPackage {
    pname = "teeport-opencode-schema-probes";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    postPatch = ''
      cp tests/opencode/probe.rs crates/teeport-schema/examples/opencode_schema_probe.rs
    '';
    cargoBuildFlags = [
      "--package=teeport-schema"
      "--package=teeport-helper"
      "--bin=teeport-schema-worker"
      "--bin=teeport-helper-launcher"
      "--example=opencode_schema_probe"
    ];
    doCheck = false;
    strictDeps = true;
    installPhase = ''
      mkdir -p "$out/bin"
      target=target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release
      cp "$target/examples/opencode_schema_probe" "$out/bin/opencode-schema-probe"
      cp "$target/teeport-schema-worker" "$out/bin/teeport-schema-worker"
      cp "$target/teeport-helper-launcher" "$out/bin/teeport-helper-launcher"
    '';
  };
in pkgs.runCommand "teeport-opencode-schema-inventory" {
  nativeBuildInputs = [ pkgs.python3 pkgs.bun ];
  passthru = { inherit probes; };
} ''
  cp -r ${src}/tests/opencode fixtures
  chmod -R u+w fixtures
  mkdir -p fixtures/node_modules/effect
  tar -xzf ${effect} --strip-components=1 -C fixtures/node_modules/effect
  python3 fixtures/extract.py
  python3 -m unittest discover -s fixtures -p 'test_*.py'
  bun fixtures/capture.ts --check
  ${probes}/bin/opencode-schema-probe fixtures
  touch "$out"
''
