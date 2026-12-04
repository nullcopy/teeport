{ pkgs }:
let
  mkManifest = import ./worker-manifest.nix;
  files = builtins.listToAttrs (
    map
      (name: {
        inherit name;
        value = pkgs.writeText "teeport-manifest-${name}" "${name}\n";
      })
      [
        "launcher"
        "worker"
        "configuration"
        "collateral"
      ]
  );
  inputs = files // {
    launcherConfig = files.configuration;
  };
  manifest = mkManifest (inputs // { inherit pkgs; });
  changed = mkManifest (
    inputs
    // {
      inherit pkgs;
      configuration = otherConfiguration;
      launcherConfig = otherConfiguration;
    }
  );
  otherConfiguration = pkgs.writeText "teeport-manifest-other-configuration" "different\n";
  paths = pkgs.writeText "teeport-manifest-test-inputs.json" (builtins.toJSON inputs);
in
pkgs.runCommand "teeport-worker-manifest-check" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 - ${manifest} ${changed} ${paths} "$out" <<'PY'
  import hashlib, json, sys
  from pathlib import Path
  manifest, changed, paths = [json.loads(Path(p).read_text()) for p in sys.argv[1:4]]
  fields = {
      "launcher": "launcher_sha256",
      "worker": "worker_sha256",
      "launcherConfig": "launcher_config_sha256",
      "configuration": "configuration_sha256",
      "collateral": "collateral_sha256",
  }
  assert manifest["schema"] == "teeport.worker-manifest.v1"
  assert set(manifest) == {"schema", *fields.values()}
  for name, field in fields.items():
      assert manifest[field] == hashlib.sha256(Path(paths[name]).read_bytes()).hexdigest()
      assert (manifest[field] != changed[field]) == (name in ("configuration", "launcherConfig"))
  assert hashlib.sha256(Path(sys.argv[1]).read_bytes()).digest() != hashlib.sha256(Path(sys.argv[2]).read_bytes()).digest()
  Path(sys.argv[4]).write_text("All five invocation pins match; configuration changes alter the manifest.\n")
  PY
''
