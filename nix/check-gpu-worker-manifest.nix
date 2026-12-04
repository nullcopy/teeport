{ pkgs }:
let
  worker = pkgs.writeText "teeport-gpu-manifest-worker" "worker\n";
  launcher = pkgs.writeText "teeport-gpu-manifest-launcher" "launcher\n";
  configuration = pkgs.writeText "teeport-gpu-manifest-configuration" "{}\n";
  appraisalPolicy = pkgs.writeText "teeport-gpu-manifest-subpolicy" "subpolicy\n";
  workerSocket = "/run/teeport-workers/nvidia.sock";
  enrollment =
    pkgs.runCommand "teeport-gpu-manifest-enrollment.json"
      {
        nativeBuildInputs = [ pkgs.python3 ];
      }
      ''
        python3 - "$out" <<'PY'
        import hashlib, json, sys
        from pathlib import Path
        sha = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        Path(sys.argv[1]).write_text(json.dumps({
            "schema": "teeport.nvidia.local-enrollment.v1",
            "purpose": "production",
            "launcher": "${launcher}", "worker": "${worker}", "config": "${configuration}",
            "worker_sha256": sha("${worker}"), "config_sha256": sha("${configuration}"),
            "policy_sha256": sha("${appraisalPolicy}"), "worker_socket": "${workerSocket}"
        }))
        PY
      '';
  manifest = import ./gpu-worker-manifest.nix {
    inherit
      pkgs
      enrollment
      launcher
      worker
      configuration
      appraisalPolicy
      workerSocket
      ;
  };
  runtime = import ./runtime-inventory.nix {
    inherit pkgs;
    schemaLauncher = launcher;
    schemaWorker = worker;
    images = [ ];
    artifacts = [ ];
    gpuHelpers = [
      {
        inherit
          enrollment
          launcher
          worker
          configuration
          ;
        worker_socket = workerSocket;
      }
    ];
  };
  paths = pkgs.writeText "teeport-gpu-manifest-test-paths.json" (
    builtins.toJSON {
      inherit
        enrollment
        launcher
        worker
        configuration
        appraisalPolicy
        workerSocket
        ;
    }
  );
in
pkgs.runCommand "teeport-gpu-worker-manifest-check" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  python3 ${../tests/nixos/check_gpu_inventory.py} ${./runtime-inventory.py} \
    ${manifest} ${runtime} ${paths}
  touch "$out"
''
