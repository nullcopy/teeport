{
  pkgs,
  module,
  src,
}:
let
  policy = pkgs.writeText "teeport-module-evaluation-policy.json" "{}\n";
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
assert base.networking.firewall.allowedTCPPorts == [ ];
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
    touch "$out"
  ''
