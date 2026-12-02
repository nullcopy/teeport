{ pkgs, archives }:
pkgs.runCommand "nvat-historical-hopper-signature-fixture" { } ''
  tar -xOf ${archives.nvat} \
    attestation-sdk-14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/unit-tests/testdata/evidence_hopper_590_12.json \
    > "$out"
  echo "81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1  $out" \
    | sha256sum -c -
''
