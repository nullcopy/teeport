{ pkgs, driver }:
pkgs.testers.runNixOSTest {
  name = "teeport-ocsp-helper-integration";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.ocsp-helper-check.serviceConfig = {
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
    status, _ = machine.execute("systemctl start ocsp-helper-check.service")
    journal = machine.succeed("journalctl -u ocsp-helper-check.service --no-pager")
    print(journal)
    assert status == 0
    assert "offline appraiser cases=26" in journal
    assert "configured offline OCSP helper cases=9 admission=false" in journal
    assert "not-for-helper" not in journal
  '';
}
