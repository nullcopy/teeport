{
  pkgs,
  module,
  src,
}:
let
  policy = pkgs.writeText "teeport-module-evaluation-policy.json" "{}\n";
  # Option/arithmetic tests do not execute a daemon. Production binaries and
  # valid public inputs are exercised by deployment-package/deployment-service.
  evaluationPackage =
    pkgs.runCommand "teeport-option-evaluation-only"
      {
        meta.mainProgram = "teeport";
      }
      ''
        mkdir -p "$out/bin"
        for name in teeport teeport-schema-worker teeport-helper-launcher teeport-admission-worker teeport-nvidia-offline; do
          printf 'option evaluation only; not an executable\n' > "$out/bin/$name"
        done
      '';
  evaluate =
    extra:
    (import "${pkgs.path}/nixos/lib/eval-config.nix" {
      system = pkgs.stdenv.hostPlatform.system;
      modules = [
        module
        {
          nixpkgs.pkgs = pkgs;
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/vda";
            fsType = "ext4";
          };
          system.stateVersion = "25.11";
          services.teeport = {
            enable = true;
            package = evaluationPackage;
            settings.policyFile = policy;
          };
        }
        extra
      ];
    }).config;
  base = evaluate { };
  daemon = base.systemd.services.teeport.serviceConfig;
  floor = base.systemd.services.teeport-policy-floor.serviceConfig;
  configFile = base.services.teeport.configFile;
  defaults = pkgs.writeText "teeport-limit-defaults.json" (builtins.toJSON (import ./limits.nix));
  runtimeFile = import ./runtime-inventory.nix {
    inherit pkgs;
    schemaLauncher = base.services.teeport.workers.schemaLauncher;
    schemaWorker = "${base.services.teeport.package}/bin/teeport-schema-worker";
    images = [ ];
    artifacts = [ ];
  };
  runtime = evaluate { services.teeport.settings = { inherit runtimeFile; }; };
  gpuSettings = {
    services.teeport.workers = {
      attestationConfig = policy;
      nvidiaPackage = evaluationPackage // {
        config = policy;
      };
    };
  };
  gpu = evaluate gpuSettings;
  gpuRuntimeFile = import ./runtime-inventory.nix {
    inherit pkgs;
    schemaLauncher = gpu.services.teeport.workers.schemaLauncher;
    schemaWorker = "${evaluationPackage}/bin/teeport-schema-worker";
    images = [ ];
    artifacts = [ ];
    gpuHelpers = [
      {
        enrollment = policy;
        launcher = gpu.services.teeport.workers.nvidiaLauncher;
        worker = "${evaluationPackage}/bin/teeport-nvidia-offline";
        configuration = policy;
        worker_socket = "/run/teeport-workers/nvidia.sock";
      }
    ];
  };
  gpuRuntime = builtins.fromJSON (
    builtins.unsafeDiscardStringContext (builtins.readFile gpuRuntimeFile)
  );
  wrongGpuSocket = pkgs.writeText "teeport-module-wrong-gpu-socket.json" (
    builtins.toJSON (
      gpuRuntime
      // {
        gpu_helpers = map (
          helper:
          helper
          // {
            worker_socket = "/run/teeport-workers/not-deployed.sock";
          }
        ) gpuRuntime.gpu_helpers;
      }
    )
  );
  gpuConfigFile =
    (evaluate (
      pkgs.lib.recursiveUpdate gpuSettings {
        services.teeport.settings.runtimeFile = gpuRuntimeFile;
      }
    )).services.teeport.configFile;
  runtimeClosure = pkgs.closureInfo { rootPaths = [ gpuConfigFile ]; };
  deferredPolicy = pkgs.runCommand "teeport-deferred-context-policy" { } ''
    mkdir -p "$out"
    printf 'deferred context fixture\n' > "$out/policy.json"
  '';
  # Serialization-only fixture: preserve buildable derivation context without
  # requiring this output to exist during evaluation.
  deferredConfig = import ./public-config.nix {
    inherit pkgs;
    inherit (pkgs) lib;
    settings = {
      policy_file = "${deferredPolicy}/policy.json";
      routes = [ ];
      limits = { };
    };
  };
  deferredClosure = pkgs.closureInfo { rootPaths = [ deferredConfig ]; };
  fails =
    extra:
    !(builtins.tryEval (builtins.deepSeq (evaluate extra).system.build.toplevel.drvPath true)).success;
in
assert daemon.DynamicUser && daemon.NoNewPrivileges;
assert daemon.CapabilityBoundingSet == "" && daemon.AmbientCapabilities == "";
assert daemon.ProtectSystem == "strict" && daemon.ProtectHome;
assert daemon.MemoryDenyWriteExecute && daemon.RestrictNamespaces;
assert daemon.LimitCORE == 0 && daemon.CoredumpFilter == "0x0";
assert !(daemon ? StateDirectory) && !(daemon ? CacheDirectory);
assert !(daemon ? LoadCredential) && !(daemon ? EnvironmentFile);
assert !(daemon.PrivateNetwork or false) && !(daemon ? IPAddressDeny);
assert floor.User == "root" && floor.PrivateNetwork && floor.IPAddressDeny == "any";
assert floor.StateDirectory == "teeport-policy";
assert gpu.systemd.services."teeport-nvidia-worker@".serviceConfig.RuntimeMaxSec == "10s";
assert gpu.systemd.services."teeport-nvidia-worker@".serviceConfig.TimeoutStopSec == "2s";
assert gpu.systemd.services."teeport-nvidia-worker@".partOf == [ "teeport.service" ];
assert gpu.systemd.services."teeport-admission-worker@".serviceConfig.RuntimeMaxSec == "35s";
assert pkgs.lib.all (check: check.assertion)
  (evaluate (
    pkgs.lib.recursiveUpdate gpuSettings {
      services.teeport.settings.runtimeFile = gpuRuntimeFile;
    }
  )).assertions;
assert fails (
  pkgs.lib.recursiveUpdate gpuSettings {
    services.teeport.settings.runtimeFile = wrongGpuSocket;
  }
);
assert base.networking.firewall.allowedTCPPorts == [ ];
assert runtime.services.teeport.settings.memoryBudgetBytes == 3221225472;
assert runtime.services.teeport.resources.memoryMax == 3221225472;
assert pkgs.lib.all (check: check.assertion) runtime.assertions;
assert fails {
  services.teeport = {
    settings = {
      inherit runtimeFile;
      memoryBudgetBytes = 2147483648;
    };
    resources = {
      memoryMax = 2147483648;
      memoryHigh = 1610612736;
    };
  };
};
assert fails {
  services.teeport.settings = {
    inherit runtimeFile;
    limits.concurrent_requests = 64;
  };
};
assert pkgs.lib.all (check: check.assertion)
  (evaluate {
    services.teeport = {
      settings = {
        inherit runtimeFile;
        memoryBudgetBytes = 2147483648;
        limits = {
          concurrent_requests = 1;
          queue_requests = 0;
          connections = 4;
        };
      };
      resources = {
        memoryMax = 2147483648;
        memoryHigh = 1610612736;
      };
    };
  }).assertions;
assert fails { services.teeport.settings.limits.infinite = 0; };
assert fails { services.teeport.settings.memoryHeadroomBytes = 2147483648; };
assert fails { services.teeport.resources.memoryHigh = 2147483648; };
assert fails { services.teeport.settings.policyEpochFloorFile = "/tmp/floor.json"; };
assert fails { services.teeport.settings.limits.concurrent_requests = 9223372036854775807; };
assert fails {
  services.teeport.settings.routes = [
    {
      alias = "x";
      protocol = "venice-legacy";
      policy_route = "x";
      context_tokens = 1024;
      input_tokens = 512;
      output_tokens = 512;
      token_estimator = "x";
      skipVerification = true;
    }
  ];
};
pkgs.runCommand "teeport-deployment-module"
  {
    nativeBuildInputs = [ pkgs.python3 ];
  }
  ''
    python3 ${../tests/nixos/check_module.py} \
      ${configFile} ${defaults} ${src}/crates/teeport-foundation/src/limits.rs
    python3 - ${gpuRuntimeFile} ${runtimeClosure}/store-paths <<'PY'
    import json, sys
    from pathlib import Path
    roots = set(Path(sys.argv[2]).read_text().splitlines())
    def check(value):
        if isinstance(value, dict):
            for item in value.values():
                check(item)
        elif isinstance(value, list):
            for item in value:
                check(item)
        elif isinstance(value, str) and value.startswith("/nix/store/"):
            assert "/".join(value.split("/")[:4]) in roots, "runtime artifact absent from closure"
    check(json.loads(Path(sys.argv[1]).read_text()))
    print("Inline runtime artifacts retained in configuration closure.")
    PY
    python3 - ${deferredConfig} ${deferredClosure}/store-paths <<'PY'
    import sys, tomllib
    from pathlib import Path
    value = tomllib.loads(Path(sys.argv[1]).read_text())
    path = Path(value["policy_file"])
    assert path.read_text() == "deferred context fixture\n"
    assert str(path.parent) in Path(sys.argv[2]).read_text().splitlines()
    print("Unbuilt public values retain buildable derivation context.")
    PY
    touch "$out"
  ''
