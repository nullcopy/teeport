{ pkgs, src ? ../.. }:
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  version = "2.4.3-teeport.1";
  revision = "81e5d488bcc24575cf27c8fd5754b70f598ff27b";
  manifest = builtins.fromJSON (builtins.readFile ./manifest.json);
  bun = pkgs.bun.overrideAttrs (_: {
    version = "1.4.4";
    src = pkgs.fetchurl {
      url = "https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip";
      hash = "sha256-v4zL+ysLgBWeD5ptFcVTF63YB3U028YTCj7bUvzLOVw=";
    };
  });
  archive = pkgs.fetchurl {
    name = "opencode-81e5d488.tar.gz";
    url = "https://codeload.github.com/anomalyco/opencode/tar.gz/${revision}";
    sha256 = "1bf9845df7d92e99cada2bd4c2c22081b977a180a95932cbc029f6569615105f";
  };
  dependencies = pkgs.stdenvNoCC.mkDerivation {
    pname = "opencode-teeport-locked-source";
    version = "2.4.3-81e5d488";
    src = archive;
    nativeBuildInputs = [ bun pkgs.cacert ];
    phases = [ "unpackPhase" "installPhase" ];
    installPhase = ''
      mkdir -p "$out"
      cp -a ./. "$out/"
      chmod -R u+w "$out"
      export HOME="$TMPDIR/home" BUN_INSTALL_CACHE_DIR="$TMPDIR/bun-cache"
      export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
      mkdir -p "$HOME"
      cd "$out"
      cp bun.lock "$TMPDIR/bun.lock"
      bun install --frozen-lockfile --ignore-scripts \
        --filter opencode --filter @opencode/cli --filter @opencode/sdk
      cmp bun.lock "$TMPDIR/bun.lock"
    '';
    outputHashAlgo = "sha256";
    outputHashMode = "recursive";
    outputHash = "sha256-lwrRaIs4UxMCPnZQeEAPFnW20FSoPTPCuuVYgXSEzeM=";
    dontFixup = true;
  };
  runtime = pkgs.stdenvNoCC.mkDerivation {
    pname = "opencode-teeport-sdk";
    inherit version;
    src = dependencies;
    patches = [ ./maintained.patch ];
    patchFlags = [ "-p1" ];
    installPhase = ''
      mkdir -p "$out"
      cp -a ./. "$out/"
    '';
    dontFixup = true;
    outputHashAlgo = "sha256";
    outputHashMode = "recursive";
    outputHash = manifest.runtime_nar_hash;
  };
  package = pkgs.stdenvNoCC.mkDerivation {
    pname = "opencode-teeport";
    inherit version;
    src = runtime;
    nativeBuildInputs = [ bun pkgs.makeWrapper pkgs.python3 ];
    buildPhase = ''
      export HOME="$TMPDIR/home"
      mkdir -p "$HOME"
      python3 ${./verify-source.py} "$PWD" ${./manifest.json}
      export OPENCODE_CHANNEL=teeport OPENCODE_VERSION=${version}
      cd packages/cli
      bun run script/build.ts --single --skip-install --skip-web-ui
    '';
    installPhase = ''
      mkdir -p "$out/bin" "$out/libexec" "$out/share/teeport-opencode"
      cp dist/cli-linux-x64/bin/opencode "$out/libexec/opencode"
      makeWrapper "$out/libexec/opencode" "$out/bin/opencode-teeport" \
        --set OPENCODE_DISABLE_AUTOUPDATE true
      ln -s opencode-teeport "$out/bin/opencode"
      ln -s ${runtime} "$out/share/teeport-opencode/runtime"
      cp ${./manifest.json} "$out/share/teeport-opencode/manifest.json"
      cp ${runtime}/LICENSE "$out/share/teeport-opencode/LICENSE"
    '';
    passthru = { inherit runtime dependencies bun revision; };
    meta = {
      description = "Teeport-maintained patched OpenCode V2 terminal client and server";
      license = pkgs.lib.licenses.mit;
      platforms = [ "x86_64-linux" ];
      mainProgram = "opencode-teeport";
    };
  };
  runner = pkgs.writeShellApplication {
    name = "teeport-opencode-reexecution";
    runtimeInputs = [ pkgs.python3 pkgs.nix ];
    text = ''
      exec python3 ${src}/tests/opencode/reexecution/packaged-run.py \
        --package ${package} --bun ${bun}/bin/bun \
        --tools-path ${pkgs.lib.makeBinPath [ pkgs.bash pkgs.coreutils pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal ]} "$@"
    '';
  };
  checks = pkgs.stdenvNoCC.mkDerivation {
    pname = "opencode-teeport-regressions";
    inherit version;
    src = runtime;
    nativeBuildInputs = [ bun pkgs.gitMinimal pkgs.python3 pkgs.nodejs ];
    buildPhase = ''
      export HOME="$TMPDIR/home" DO_NOT_TRACK=1 TURBO_TELEMETRY_DISABLED=1
      mkdir -p "$HOME"
      patchShebangs node_modules
      for package in schema ai core server sdk cli; do
        (cd "packages/$package" && bun run typecheck:tsc)
      done
      (cd packages/core && bun run script/test.ts \
        test/model-reexecution.test.ts test/session-runner-retry.test.ts test/session-runner.test.ts \
        test/session-compaction.test.ts test/session-compaction-transport.test.ts \
        test/session-native-compaction.test.ts test/session-generate.test.ts \
        test/session-title.test.ts test/generate.test.ts test/session-execution.test.ts)
      (cd packages/ai && bun run test)
      bun ${src}/tests/opencode/reexecution/verify-config.ts "$PWD" ${./teeport.json}
      python3 ${src}/tests/opencode/reexecution/test_qualification.py
      python3 ${src}/tests/opencode/reexecution/test_packaged.py
    '';
    installPhase = ''touch "$out"'';
  };
in
assert manifest.upstream_revision == revision && manifest.version == version;
assert builtins.hashFile "sha256" ./maintained.patch == manifest.patch_sha256;
{ inherit package runtime dependencies bun revision version runner checks; }
