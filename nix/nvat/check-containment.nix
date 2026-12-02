{ pkgs, nativeCheck, launcher }:
let
  config = pkgs.writeText "nvat-negative-probe-config" ''
    {"purpose":"nvat-negative-probe"}
  '';
  driver = pkgs.writeShellScript "nvat-contained-probe" ''
    exec ${pkgs.python3}/bin/python3 ${../../tests/nvat/run-containment.py} \
      --launcher ${launcher} \
      --worker ${nativeCheck}/bin/private-native-probe \
      --config ${config}
  '';
in
pkgs.testers.runNixOSTest {
  name = "teeport-nvat-supplied-evidence-containment";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.nvat-supplied-evidence-probe.serviceConfig = {
      Type = "oneshot";
      ExecStart = driver;
      DynamicUser = true;
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateDevices = true;
      PrivateNetwork = true;
      RestrictAddressFamilies = [ "AF_UNIX" ];
      IPAddressDeny = "any";
      SystemCallFilter = [ "@system-service" "~@network-io" ];
      SystemCallErrorNumber = "EPERM";
      RestrictNamespaces = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      ProtectControlGroups = true;
      RestrictSUIDSGID = true;
      RestrictRealtime = true;
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      TemporaryFileSystem = "/tmp:rw,size=16M,mode=1777";
      UMask = "0077";
      LimitCORE = 0;
      MemoryMax = "1G";
      TasksMax = 64;
      CPUQuota = "100%";
      LimitNOFILE = 64;
      TimeoutStartSec = 35;
      TimeoutStopSec = 2;
      KillMode = "control-group";
      SendSIGKILL = true;
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    status, _ = machine.execute("systemctl start nvat-supplied-evidence-probe.service")
    journal = machine.succeed("journalctl -u nvat-supplied-evidence-probe.service --no-pager")
    print(journal)
    assert status == 0
    assert "native SDK supplied-evidence compatibility passed; checks=65 admission=false" in journal
    assert "must-not-inherit" not in journal
    machine.succeed("test \"$(systemctl show nvat-supplied-evidence-probe -p Result --value)\" = success")
  '';
}
