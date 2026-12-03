{
  config,
  lib,
  options,
  teeport,
  ...
}:
let
  cfg = config.infra.teeport;
in
{
  imports = [ teeport.nixosModules.default ];

  options.infra.teeport = {
    enable = lib.mkEnableOption "Teeport beside this host's trusted OpenCode server";
    policyFile = lib.mkOption {
      type = lib.types.path;
      description = "Independently reviewed, explicitly enrolled public production policy.";
    };
    runtimeFile = lib.mkOption {
      type = lib.types.path;
      description = "Public runtime inventory pinning the module's isolated helper clients and reviewed reference artifacts.";
    };
    routes = lib.mkOption {
      type = options.services.teeport.settings.routes.type;
      description = "Explicit local selections from the enrolled policy; validated by services.teeport.";
    };
    attestationConfig = lib.mkOption {
      type = lib.types.path;
      description = "Pinned public attestation launch record, collateral, and image references.";
    };
    nvidiaPackage = lib.mkOption {
      type = lib.types.package;
      description = "Offline NVIDIA helper with its reviewed immutable production configuration.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.teeport = {
      enable = true;
      settings = {
        inherit (cfg) policyFile runtimeFile routes;
        listen = [
          "127.0.0.1:8787"
          "[::1]:8787"
        ];
      };
      workers = {
        inherit (cfg) attestationConfig nvidiaPackage;
      };
    };
  };
}
