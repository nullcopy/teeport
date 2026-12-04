{
  pkgs,
  module,
  package,
  policyFile,
  runtimeFile ? null,
  workerSettings ? { },
}:
let
  policy = builtins.fromJSON (builtins.unsafeDiscardStringContext (builtins.readFile policyFile));
  nextPolicy = pkgs.writeText "teeport-vm-next-policy.json" (
    builtins.toJSON (policy // { epoch = policy.epoch + 1; })
  );
  substitutedPolicy = pkgs.writeText "teeport-vm-substituted-policy.json" (
    builtins.toJSON (policy // { epoch = policy.epoch + 1; }) + "\n"
  );
  floorConfig =
    policyFile:
    import ../../nix/public-config.nix {
      inherit (pkgs) lib;
      inherit pkgs;
      settings = {
        schema_version = 1;
        listen = [
          "127.0.0.1:8787"
          "[::1]:8787"
        ];
        policy_file = toString policyFile;
        policy_sha256 = builtins.hashFile "sha256" policyFile;
        policy_epoch_floor_file = "/var/lib/teeport-policy/floor.json";
        clock_health = "linux-adjtimex";
        routes = [ ];
        limits = import ../../nix/limits.nix;
        memory_budget_bytes = 2147483648;
        memory_headroom_bytes = 536870912;
      };
    };
  nextConfig = floorConfig nextPolicy;
  substitutedConfig = floorConfig substitutedPolicy;
  probes = pkgs.runCommandCC "teeport-deployment-clock-probes" { } ''
    mkdir -p "$out/bin"
    $CC -std=c11 -Wall -Wextra -Werror ${./healthy_clock.c} -o "$out/bin/healthy-clock"
    $CC -std=c11 -Wall -Wextra -Werror ${../clock-sandbox/probe.c} -o "$out/bin/clock-probe"
  '';
in
pkgs.testers.runNixOSTest {
  name = "teeport-deployment-service";
  nodes.machine = { lib, ... }: {
    imports = [ module ];
    virtualisation = {
      memorySize = 4096;
      cores = 2;
    };
    documentation.enable = false;
    services.teeport = {
      enable = true;
      inherit package;
      workers = workerSettings;
      settings = {
        inherit policyFile runtimeFile;
        listen = [
          "127.0.0.1:8787"
          "[::1]:8787"
        ];
      };
    };
    # Clock setup occurs before starting the unchanged production unit.
    systemd.services.teeport.wantedBy = lib.mkForce [ ];
    systemd.services.clock-confinement-probe.serviceConfig = (import ../../nix/confinement.nix) // {
      Type = "oneshot";
      ExecStart = "${probes}/bin/clock-probe";
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("udevadm settle")
    machine.succeed("${pkgs.python3}/bin/python3 ${./setup_clock.py} ${policyFile} ${probes}/bin/healthy-clock")
    machine.succeed("systemctl start teeport.service")
    machine.wait_for_unit("teeport.service")
    machine.wait_for_open_port(8787)
    machine.succeed("systemctl start clock-confinement-probe.service")
    clock = machine.succeed("journalctl -u clock-confinement-probe --no-pager")
    for expected in ["raw query available", "raw adjustment denied",
                     "clock_adjtime denied", "clock_settime denied", "RTC devices hidden"]:
        assert expected in clock, expected
    machine.succeed("${pkgs.python3}/bin/python3 ${./service_client.py}")
    machine.fail("runuser -u nobody -- ${package}/bin/teeport advance-policy-floor --config ${nextConfig}")
    machine.succeed("systemctl stop teeport.service")
    machine.succeed("${package}/bin/teeport advance-policy-floor --config ${nextConfig}")
    machine.fail("${package}/bin/teeport advance-policy-floor --config ${substitutedConfig}")
    machine.fail("systemctl restart teeport-policy-floor.service")
    machine.fail("systemctl start teeport.service")
    machine.fail("ss -lntH '( sport = :8787 )' | grep .")
    floor_before_reboot = machine.succeed("cat /var/lib/teeport-policy/floor.json")
    machine.reboot()
    machine.wait_for_unit("multi-user.target")
    assert machine.succeed("cat /var/lib/teeport-policy/floor.json") == floor_before_reboot
    machine.fail("systemctl start teeport.service")
    machine.fail("ss -lntH '( sport = :8787 )' | grep .")
  '';
}
