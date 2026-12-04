# Explicit administrator enrollment inputs; no automatic route approval.
{ pkgs, native, launcher, policySha256, expectedDevices, rims, ocspCache
, workerSocket ? "/run/teeport-workers/nvidia.sock" }:
let
  config = import ./appraisal-config.nix {
    inherit pkgs policySha256 rims ocspCache;
    purpose = "production";
  };
  helper = import ./offline-helper.nix { inherit pkgs native config; };
  enrollment = pkgs.runCommand "teeport-nvidia-local-enrollment.json" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    python3 - <<'PY'
    import hashlib, json, os, pathlib
    worker = pathlib.Path("${helper}/bin/teeport-nvidia-offline")
    config = pathlib.Path("${config}")
    value = {
        "schema": "teeport.nvidia.local-enrollment.v1",
        "sdk_revision": "14ac893d93b2a9e233bbade7971d51750ffeadd8",
        "purpose": "production", "launcher": "${launcher}",
        "worker": str(worker), "config": str(config),
        "worker_sha256": hashlib.sha256(worker.read_bytes()).hexdigest(),
        "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        "policy_sha256": "${policySha256}",
        "expected_devices": json.loads(${builtins.toJSON (builtins.toJSON expectedDevices)}),
        "worker_socket": ${builtins.toJSON workerSocket},
    }
    pathlib.Path(os.environ["out"]).write_text(json.dumps(value, separators=(",", ":")))
    PY
  '';
in
assert builtins.isList expectedDevices && builtins.length expectedDevices > 0 &&
  builtins.length expectedDevices <= 8 &&
  builtins.length (pkgs.lib.unique expectedDevices) == builtins.length expectedDevices;
assert builtins.all (id: builtins.isString id && builtins.stringLength id > 0 &&
  builtins.stringLength id <= 128 && builtins.match "[!-~]+" id != null) expectedDevices;
assert builtins.match "/run/teeport-workers/[A-Za-z0-9_.-]+[.]sock" workerSocket != null;
{ inherit helper config enrollment; }
