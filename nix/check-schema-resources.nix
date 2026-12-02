{ pkgs, rustPlatform, src }:
let
  workers = rustPlatform.buildRustPackage {
    pname = "teeport-schema-resource-workers";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    cargoBuildFlags = [
      "--package=teeport-schema"
      "--package=teeport-helper"
      "--bin=teeport-schema-worker"
      "--bin=teeport-helper-launcher"
      "--example=resource_probe"
      "--example=isolated_schema_probe"
    ];
    doCheck = false;
    strictDeps = true;
    installPhase = ''
      mkdir -p "$out/bin"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/teeport-schema-worker \
        "$out/bin/teeport-schema-worker"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/examples/resource_probe \
        "$out/bin/resource-probe"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/teeport-helper-launcher \
        "$out/bin/teeport-helper-launcher"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/examples/isolated_schema_probe \
        "$out/bin/isolated-schema-probe"
    '';
  };
in pkgs.runCommand "teeport-schema-resource-limits" {
  nativeBuildInputs = [ pkgs.python3 ];
  passthru = { inherit workers; };
} ''
  python3 - <<'PY'
  import signal
  import subprocess
  probe = "${workers}/bin/resource-probe"
  for mode, expected in [
      ("allocation", 70),
      ("cpu", -signal.SIGKILL),
      ("address-space", 0),
      ("network-and-files", 0),
      ("limits", 0),
  ]:
      result = subprocess.run([probe, mode], capture_output=True, timeout=5)
      assert result.returncode == expected, (mode, result.returncode)
      assert not result.stderr, mode
      print(mode + ": enforced")
  # This is a fresh, cold meta-schema/compiler process under the same allowlist.
  schema = b'{"type":"object","allOf":[{"properties":{"x":true}},{"required":["x"]}]}'
  argument = b'{"x":1}'
  payload = b"\x01" + (100000).to_bytes(4, "big") + len(schema).to_bytes(4, "big") + schema + argument
  result = subprocess.run(["${workers}/bin/teeport-schema-worker"],
      input=len(payload).to_bytes(4, "big") + payload, capture_output=True, timeout=5)
  assert result.returncode == 0 and not result.stderr
  assert len(result.stdout) == 22 and result.stdout[:6] == b"\x00\x00\x00\x12\x01\x01"
  allocated = int.from_bytes(result.stdout[6:14], "big")
  cpu_us = int.from_bytes(result.stdout[14:22], "big")
  assert allocated <= 64 * 1024 * 1024 and cpu_us < 2000000
  print(f"cold compiler/meta-schema: {allocated} cumulative allocation bytes; {cpu_us} CPU microseconds")
  PY
  touch "$out"
''
