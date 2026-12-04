{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.teeport;
  confinement = import ./confinement.nix;
  supervisor = import ./worker-ipc.nix { inherit pkgs; };
  client =
    worker: configuration: socket:
    import ./worker-ipc.nix {
      inherit
        pkgs
        worker
        configuration
        socket
        ;
    };
  schemaWorker = "${cfg.package}/bin/teeport-schema-worker";
  admissionWorker = "${cfg.package}/bin/teeport-admission-worker";
  admissionConfig =
    if cfg.workers.attestationConfig == null then
      null
    else
      builtins.path {
        path = cfg.workers.attestationConfig;
        name = "teeport-admission-launch.json";
      };
  nvidiaWorker = "${cfg.workers.nvidiaPackage}/bin/teeport-nvidia-offline";
  specifications = {
    schema = {
      executable = schemaWorker;
      arguments = [ ];
      memory = 268435456;
      connections = 1;
      runtime = "35s";
    };
  }
  // lib.optionalAttrs (cfg.workers.attestationConfig != null) {
    admission = {
      executable = admissionWorker;
      arguments = [ admissionConfig ];
      memory = 1073741824;
      connections = 1;
      runtime = "35s";
    };
  }
  // lib.optionalAttrs (cfg.workers.nvidiaPackage != null) {
    nvidia = {
      executable = nvidiaWorker;
      arguments = [ cfg.workers.nvidiaPackage.config ];
      memory = 1073741824;
      connections = 1;
      runtime = "10s";
    };
  };
in
{
  options.services.teeport.workers = {
    schemaLauncher = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      internal = true;
      default = "${client schemaWorker null "/run/teeport-workers/schema.sock"}/bin/worker-ipc";
      description = "Fixed framed socket client to pin as runtime schema_launcher.";
    };
    admissionLauncher = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      readOnly = true;
      internal = true;
      default =
        if cfg.workers.attestationConfig == null then
          null
        else
          "${client admissionWorker admissionConfig "/run/teeport-workers/admission.sock"}/bin/worker-ipc";
      description = "Fixed framed socket client to pin as runtime admission_launcher.";
    };
    admissionConfigFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      readOnly = true;
      internal = true;
      default = admissionConfig;
      description = "Direct immutable admission-worker configuration used by the fixed socket client and worker unit.";
    };
    nvidiaLauncher = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      readOnly = true;
      internal = true;
      default =
        if cfg.workers.nvidiaPackage == null then
          null
        else
          "${
            client nvidiaWorker cfg.workers.nvidiaPackage.config "/run/teeport-workers/nvidia.sock"
          }/bin/worker-ipc";
      description = "Fixed framed socket client to pin for the offline NVIDIA broker.";
    };
    attestationConfig = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Immutable public attestation launch record and pinned collateral/image inventory. Required by enrolled routes.";
    };
    nvidiaPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Reviewed offline NVIDIA appraiser compiled with its immutable production artifact configuration.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.teeport-workers = { };
    systemd.tmpfiles.rules = [ "d /run/teeport-workers 0750 root teeport-workers -" ];
    systemd.slices.teeport = {
      description = "Aggregate Teeport daemon and verifier resource boundary";
      sliceConfig = {
        MemoryHigh = cfg.resources.memoryHigh;
        MemoryMax = cfg.resources.memoryMax;
        TasksMax = cfg.resources.tasksMax;
        CPUQuota = "${toString cfg.resources.cpuQuotaPercent}%";
      };
    };
    systemd.sockets = lib.mapAttrs' (
      name: spec:
      lib.nameValuePair "teeport-${name}-worker" {
        description = "Private one-shot Teeport ${name} worker socket";
        wantedBy = [ "sockets.target" ];
        before = [ "teeport.service" ];
        socketConfig = {
          ListenStream = "/run/teeport-workers/${name}.sock";
          Accept = true;
          SocketUser = "root";
          SocketGroup = "teeport-workers";
          SocketMode = "0660";
          DirectoryMode = "0750";
          RemoveOnStop = true;
          MaxConnections = spec.connections;
          Backlog = spec.connections;
          FlushPending = true;
        };
      }
    ) specifications;
    systemd.services = {
      teeport = {
        requires = map (name: "teeport-${name}-worker.socket") (builtins.attrNames specifications);
        after = map (name: "teeport-${name}-worker.socket") (builtins.attrNames specifications);
        serviceConfig = {
          SupplementaryGroups = [ "teeport-workers" ];
          Slice = "teeport.slice";
        };
      };
    }
    // lib.mapAttrs' (
      name: spec:
      lib.nameValuePair "teeport-${name}-worker@" {
        description = "Isolated one-shot Teeport ${name} verifier";
        partOf = [ "teeport.service" ];
        serviceConfig = confinement // {
          Type = "exec";
          ExecStart = lib.escapeShellArgs (
            [
              "${supervisor}/bin/worker-ipc"
              "${cfg.package}/bin/teeport-helper-launcher"
              spec.executable
            ]
            ++ map toString spec.arguments
          );
          Slice = "teeport.slice";
          StandardInput = "socket";
          StandardOutput = "inherit";
          StandardError = "null";
          PrivateNetwork = true;
          RestrictAddressFamilies = [ "AF_UNIX" ];
          IPAddressDeny = "any";
          SystemCallFilter = confinement.SystemCallFilter ++ [ "~@network-io" ];
          InaccessiblePaths = [ "/run/teeport-workers" ];
          ProtectProc = "invisible";
          ProcSubset = "pid";
          MemoryMax = spec.memory;
          TasksMax = 64;
          LimitNOFILE = 64;
          CPUQuota = "100%";
          RuntimeMaxSec = spec.runtime;
          TimeoutStopSec = "2s";
          Restart = "no";
        };
      }
    ) specifications;
  };
}
