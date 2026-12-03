{ pkgs, src }:
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  bun = pkgs.bun.overrideAttrs (_: {
    version = "1.4.4";
    src = pkgs.fetchurl {
      url = "https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip";
      hash = "sha256-v4zL+ysLgBWeD5ptFcVTF63YB3U028YTCj7bUvzLOVw=";
    };
  });
  archive = pkgs.fetchurl {
    name = "opencode-81e5d488.tar.gz";
    url = "https://codeload.github.com/anomalyco/opencode/tar.gz/81e5d488bcc24575cf27c8fd5754b70f598ff27b";
    sha256 = "1bf9845df7d92e99cada2bd4c2c22081b977a180a95932cbc029f6569615105f";
  };
  runtime = pkgs.stdenvNoCC.mkDerivation {
    pname = "opencode-offline-sdk";
    version = "2.4.3-81e5d488";
    src = archive;
    nativeBuildInputs = [ bun pkgs.cacert ];
    phases = [ "unpackPhase" "installPhase" ];
    installPhase = ''
      mkdir -p "$out"
      cp -a ./. "$out/"
      chmod -R u+w "$out"
      export HOME="$TMPDIR/home"
      export BUN_INSTALL_CACHE_DIR="$TMPDIR/bun-cache"
      export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
      mkdir -p "$HOME"
      cd "$out"
      cp bun.lock "$TMPDIR/original-bun.lock"
      bun install --production --frozen-lockfile --ignore-scripts --filter @opencode/sdk
      cmp bun.lock "$TMPDIR/original-bun.lock"
    '';
    outputHashAlgo = "sha256";
    outputHashMode = "recursive";
    outputHash = "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=";
    dontFixup = true;
  };
  runner = pkgs.writeShellApplication {
    name = "teeport-opencode-transport";
    runtimeInputs = [ pkgs.python3 pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal ];
    text = ''
      exec python3 ${src}/tests/opencode/transport/run.py \
        --source ${runtime} --bun ${bun}/bin/bun \
        --tools-path ${pkgs.lib.makeBinPath [ pkgs.bash pkgs.coreutils pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal ]} "$@"
    '';
  };
in pkgs.runCommand "teeport-opencode-transport-fixtures" {
  nativeBuildInputs = [ pkgs.python3 ];
  passthru = { inherit runtime runner bun; };
} ''
  python3 ${src}/tests/opencode/transport/test_transport.py
  python3 ${src}/tests/opencode/transport/test_summary.py
  python3 ${src}/tests/opencode/transport/test_runner.py
  python3 ${src}/tests/opencode/transport/test_source.py
  python3 ${src}/tests/opencode/transport/test_failure_diagnostics.py
  python3 ${src}/tests/opencode/transport/test_metadata.py
  python3 ${src}/tests/opencode/reexecution/test_qualification.py
  ${bun}/bin/bun test ${src}/tests/opencode/transport/diagnostic_metadata.test.ts
  touch "$out"
''
