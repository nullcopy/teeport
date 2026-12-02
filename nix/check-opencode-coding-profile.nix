{ pkgs, src, transport }:
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  runner = pkgs.writeShellApplication {
    name = "teeport-opencode-coding-profile";
    runtimeInputs = [ pkgs.python3 pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal pkgs.bash pkgs.coreutils ];
    text = ''
      exec python3 ${src}/tests/opencode/coding-profile/run.py \
        --source ${transport.runtime} --bun ${transport.bun}/bin/bun \
        --bash ${pkgs.bash}/bin/bash \
        --tools-path ${pkgs.lib.makeBinPath [ pkgs.bash pkgs.coreutils pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal ]} "$@"
    '';
  };
in pkgs.runCommand "teeport-opencode-coding-profile-fixtures" {
  nativeBuildInputs = [ pkgs.python3 pkgs.bash ];
  passthru = { inherit runner; runtime = transport.runtime; bun = transport.bun; };
} ''
  python3 ${src}/tests/opencode/coding-profile/test_coding.py
  touch "$out"
''
