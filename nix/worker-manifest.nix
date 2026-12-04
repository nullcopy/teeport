{
  pkgs,
  launcher,
  worker,
  launcherConfig ? configuration,
  configuration,
  collateral,
}:
let
  inputs = pkgs.writeText "teeport-worker-manifest-inputs.json" (
    builtins.toJSON {
      launcher_sha256 = toString launcher;
      worker_sha256 = toString worker;
      launcher_config_sha256 = toString launcherConfig;
      configuration_sha256 = toString configuration;
      collateral_sha256 = toString collateral;
    }
  );
  manifest =
    pkgs.runCommand "teeport-worker-manifest"
      {
        nativeBuildInputs = [ pkgs.python3 ];
      }
      ''
        mkdir -p "$out/share/teeport"
        python3 - ${inputs} "$out/share/teeport/worker-manifest.json" <<'PY'
        import hashlib, json, sys
        from pathlib import Path
        inputs = json.loads(Path(sys.argv[1]).read_text())
        result = {"schema":"teeport.worker-manifest.v1"}
        for key, name in inputs.items():
            path = Path(name)
            if not name.startswith("/nix/store/") or not path.is_file() or path.stat().st_size > 64*1024*1024:
                raise SystemExit("worker_manifest_artifact_invalid")
            result[key] = hashlib.sha256(path.read_bytes()).hexdigest()
        if result["launcher_config_sha256"] != result["configuration_sha256"]:
            raise SystemExit("worker_manifest_direct_configuration_required")
        Path(sys.argv[2]).write_text(json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n")
        PY
      '';
in
"${manifest}/share/teeport/worker-manifest.json"
