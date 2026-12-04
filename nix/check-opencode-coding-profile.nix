{ pkgs, src, transport }:
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  nativeDecoder = pkgs.runCommand "teeport-opencode-native-body-decoder" {
    nativeBuildInputs = [ transport.bun ];
  } ''
    mkdir -p "$out"
    cat > decoder.ts <<'EOF'
    import { bodyFields } from "${transport.runtime}/packages/ai/src/protocols/openai-chat.ts"
    import { Schema } from "${transport.runtime}/packages/ai/node_modules/effect/dist/index.js"
    const body = Schema.Struct(bodyFields)
    export const decode = Schema.decodeUnknownSync(body)
    export const schema = Schema.toJsonSchemaDocument(body)
    EOF
    bun build decoder.ts --target=bun --outfile="$out/decoder.mjs"
  '';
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
  passthru = { inherit runner nativeDecoder; runtime = transport.runtime; bun = transport.bun; };
} ''
  # Synthetic compatibility and retained-failure checks are not deployment qualification.
  export PATH=${pkgs.lib.makeBinPath [ pkgs.bash ]}:$PATH
  python3 ${src}/tests/opencode/coding-profile/test_profile.py
  python3 ${src}/tests/opencode/coding-profile/candidate-6/test_repeat.py
  python3 ${src}/tests/opencode/daemon/test_oracles.py
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --failure-evidence
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-2 --failure-evidence
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-3 --failure-evidence
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-4
  python3 ${src}/tests/opencode/coding-profile/test_coding.py --candidate-5
  ${transport.bun}/bin/bun test ${src}/tests/opencode/coding-profile/candidate-5/setup.test.ts
  ${transport.bun}/bin/bun test ${src}/tests/opencode/coding-profile/candidate-6/setup.test.ts
  OPENCODE_TEST_SOURCE=${transport.runtime} \
    ${transport.bun}/bin/bun test ${src}/tests/opencode/coding-profile/candidate-6/config.test.ts
  ${transport.bun}/bin/bun test ${src}/tests/opencode/daemon/fetch.test.ts
  ${transport.bun}/bin/bun test ${src}/tests/opencode/daemon/startup.test.ts
  ${transport.bun}/bin/bun build --target=bun --external '*' --outdir "$TMPDIR/daemon-client-syntax" \
    ${src}/tests/opencode/daemon/sdk.ts ${src}/tests/opencode/daemon/denial.ts
  OPENCODE_TEST_SOURCE=${transport.runtime} \
    timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/stock/check.ts
  timeout 120 python3 -I ${src}/tests/opencode/transport/source.py --verify-tree ${transport.runtime}
  OPENCODE_TEST_SOURCE=${transport.runtime} \
    timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-3/dry-policy.ts > policy-report.json
  OPENCODE_TEST_SOURCE=${transport.runtime} \
    timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-4/offline.ts > offline-report.json
  python3 - offline-report.json ${src}/tests/opencode/coding-profile/candidate-4/offline-evidence.json <<'PY'
  import json, pathlib, sys
  actual, expected = [json.loads(pathlib.Path(path).read_text()) for path in sys.argv[1:]]
  assert actual == expected, "offline_contract_report_mismatch"
  policy = json.loads(pathlib.Path("policy-report.json").read_text())
  assert policy == {
      "status": "pass", "candidate": 3, "native_policy_checks": 31,
      "sdk_sessions": 0, "http_sends": 0,
  }, "native_policy_report_mismatch"
  print("native_bodies=14 rejected_mutations=38 sdk_sessions=0 http_sends=0")
  PY
  timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-4/verify-capture.ts
  OPENCODE_TEST_SOURCE=${transport.runtime} \
    timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-5/verify-capture.ts
  OPENCODE_TEST_SOURCE=${transport.runtime} OPENCODE_TEST_BODY_DECODER=${nativeDecoder}/decoder.mjs \
    timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-6/check-decoder.ts
  OPENCODE_TEST_BODY_DECODER=${nativeDecoder}/decoder.mjs \
    timeout 10 ${transport.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-6/verify-capture.ts \
      ${src}/tests/opencode/coding-profile/candidate-5/fixtures
  touch "$out"
''
