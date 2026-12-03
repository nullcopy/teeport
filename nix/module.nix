{ teeportPackage }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
  cfg = config.services.teeport;
  defaults = import ./limits.nix;
  reservation = import ./memory-reservation.nix cfg.settings.limits;
  confinement = import ./confinement.nix;
  positive = types.ints.positive;
  absolutePath = types.strMatching "/[^[:cntrl:]]+";
  identifier = types.strMatching "[A-Za-z0-9_.-]{1,128}";
  publicPolicy = builtins.path {
    path = cfg.settings.policyFile;
    name = "teeport-policy.json";
  };
  configFile = import ./public-config.nix {
    inherit lib pkgs;
    settings = {
      schema_version = 1;
      listen = cfg.settings.listen;
      policy_file = toString publicPolicy;
      policy_sha256 = builtins.hashFile "sha256" publicPolicy;
      policy_epoch_floor_file = cfg.settings.policyEpochFloorFile;
      clock_health = "linux-adjtimex";
      routes = cfg.settings.routes;
      limits = cfg.settings.limits;
      memory_budget_bytes = cfg.settings.memoryBudgetBytes;
      memory_headroom_bytes = cfg.settings.memoryHeadroomBytes;
    };
  };
  cli = "${lib.getExe cfg.package}";
in
{
  options.services.teeport = {
    enable = mkEnableOption "the loopback Teeport encrypted inference relay";
    package = mkOption {
      type = types.package;
      default = teeportPackage;
      description = "Pinned Teeport package including the daemon and verifier workers.";
    };
    configFile = mkOption {
      type = types.path;
      readOnly = true;
      internal = true;
      default = configFile;
      description = "Generated immutable public configuration.";
    };
    settings = {
      listen = mkOption {
        type = types.listOf types.str;
        default = [ "127.0.0.1:8787" ];
        description = "Unique numeric loopback listeners. All are validated before any bind.";
      };
      policyFile = mkOption {
        type = types.path;
        description = "Reviewed public production policy. Copied immutably into the Nix store.";
      };
      policyEpochFloorFile = mkOption {
        type = absolutePath;
        default = "/var/lib/teeport-policy/floor.json";
        description = "Durable public root-owned authorization floor; never restored from a NixOS generation.";
      };
      routes = mkOption {
        default = [ ];
        description = "Explicitly selected enrolled policy routes; selection does not authorize inference.";
        type = types.listOf (
          types.submodule {
            options = {
              alias = mkOption { type = identifier; };
              protocol = mkOption { type = types.enum [ "venice-legacy" ]; };
              policy_route = mkOption { type = identifier; };
              context_tokens = mkOption { type = positive; };
              input_tokens = mkOption { type = positive; };
              output_tokens = mkOption { type = positive; };
              token_estimator = mkOption { type = identifier; };
            };
          }
        );
      };
      limits = mkOption {
        default = { };
        description = "Closed finite local API limits. Structural relationships are checked offline at service start.";
        type = types.submodule {
          options = lib.mapAttrs (
            name: default:
            mkOption {
              type = if name == "queue_requests" then types.ints.unsigned else positive;
              inherit default;
            }
          ) defaults;
        };
      };
      memoryBudgetBytes = mkOption {
        type = positive;
        default = 2147483648;
      };
      memoryHeadroomBytes = mkOption {
        type = positive;
        default = 536870912;
      };
    };
    resources = {
      memoryHigh = mkOption {
        type = positive;
        default = 1610612736;
      };
      memoryMax = mkOption {
        type = positive;
        default = 2147483648;
      };
      tasksMax = mkOption {
        type = positive;
        default = 128;
      };
      limitNOFILE = mkOption {
        type = positive;
        default = 1024;
      };
      cpuQuotaPercent = mkOption {
        type = positive;
        default = 200;
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.system == "x86_64-linux";
        message = "services.teeport supports only the qualified x86_64-linux target.";
      }
      {
        assertion =
          cfg.settings.memoryBudgetBytes <= cfg.resources.memoryMax
          && cfg.resources.memoryHigh < cfg.resources.memoryMax;
        message = "teeport: memory budget must fit MemoryMax and MemoryHigh must be lower than MemoryMax.";
      }
      {
        assertion =
          reservation <= cfg.settings.memoryBudgetBytes
          && cfg.settings.memoryHeadroomBytes <= cfg.settings.memoryBudgetBytes - reservation;
        message = "teeport: checked buffer/worker reservation plus explicit headroom exceeds the memory budget.";
      }
      {
        assertion = builtins.dirOf cfg.settings.policyEpochFloorFile == "/var/lib/teeport-policy";
        message = "teeport: the durable floor must be a direct file in /var/lib/teeport-policy.";
      }
      {
        assertion = cfg.settings.limits.shutdown_ms <= 10000;
        message = "teeport: shutdown_ms must fit the unit's ten-second stop bound.";
      }
    ];

    environment.systemPackages = [ cfg.package ];
    systemd.services.teeport = {
      description = "Teeport loopback encrypted inference relay";
      wantedBy = [ "multi-user.target" ];
      requires = [ "teeport-policy-floor.service" ];
      after = [
        "teeport-policy-floor.service"
        "network.target"
      ];
      restartTriggers = [
        configFile
        publicPolicy
      ];
      unitConfig = {
        StartLimitIntervalSec = "60s";
        StartLimitBurst = 3;
      };
      serviceConfig = confinement // {
        Type = "simple";
        ExecStartPre = "${cli} check-config --config ${configFile}";
        ExecStart = "${cli} serve --config ${configFile}";
        Restart = "on-failure";
        RestartSec = "5s";
        MemoryHigh = cfg.resources.memoryHigh;
        MemoryMax = cfg.resources.memoryMax;
        TasksMax = cfg.resources.tasksMax;
        LimitNOFILE = cfg.resources.limitNOFILE;
        CPUQuota = "${toString cfg.resources.cpuQuotaPercent}%";
      };
    };

    systemd.services.teeport-policy-floor = {
      description = "Advance the durable public Teeport authorization floor";
      before = [ "teeport.service" ];
      requiredBy = [ "teeport.service" ];
      restartTriggers = [
        configFile
        publicPolicy
      ];
      serviceConfig = confinement // {
        Type = "oneshot";
        RemainAfterExit = true;
        DynamicUser = false;
        User = "root";
        Group = "root";
        StateDirectory = "teeport-policy";
        StateDirectoryMode = "0755";
        ExecStart = "${cli} advance-policy-floor --config ${configFile}";
        PrivateNetwork = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        IPAddressDeny = "any";
        SystemCallFilter = confinement.SystemCallFilter ++ [ "~@network-io" ];
        TimeoutStartSec = "30s";
        MemoryMax = "512M";
        TasksMax = 16;
        LimitNOFILE = 64;
      };
    };
  };
}
