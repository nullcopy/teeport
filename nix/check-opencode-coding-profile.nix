{ pkgs, src, transport }:
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  runner = pkgs.writeShellApplication {
    name = "teeport-opencode-coding-profile";
    runtimeInputs = [ pkgs.python3 pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal pkgs.coreutils ];
    text = ''
      exec python3 ${src}/tests/opencode/coding-profile/run.py \
        --source ${transport.runtime} --bun ${transport.bun}/bin/bun \
        --bash ${pkgs.bash}/bin/bash \
        --tools-path ${pkgs.lib.makeBinPath [ pkgs.bash pkgs.coreutils pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal ]} "$@"
    '';
  };
in pkgs.runCommand "teeport-opencode-coding-profile-fixtures" {
  nativeBuildInputs = [ pkgs.python3 ];
  passthru = { inherit runner; runtime = transport.runtime; bun = transport.bun; };
} ''
  # Synthetic compatibility and retained-failure checks are not deployment qualification.
  export PATH=${pkgs.lib.makeBinPath [ pkgs.bash ]}:$PATH
  python3 ${src}/tests/opencode/coding-profile/test_profile.py
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --failure-evidence
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-2 --failure-evidence
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-3 --failure-evidence
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-4
  ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-4/verify-capture.ts
  touch "$out"
''
