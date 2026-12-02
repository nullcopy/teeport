{ pkgs, driver, fixtureEpoch }:
pkgs.testers.runNixOSTest {
  name = "teeport-ocsp-helper-integration";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    services.timesyncd.enable = false;
    systemd.services."ocsp-helper-check@".serviceConfig = {
      Type = "oneshot";
      ExecStart = "${driver} %i";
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
    # Only this static-negative VM uses an untrusted historical clock. The
    # contained helper reads the real guest clock; no helper clock is injected.
    for phase, offset, count in [("fresh", 60, 10), ("expired", 7260, 2), ("cached", 60, 10)]:
        machine.succeed(f"date --set=@{${toString fixtureEpoch} + offset}")
        status, _ = machine.execute(f"systemctl start ocsp-helper-check@{phase}.service")
        journal = machine.succeed(f"journalctl -u ocsp-helper-check@{phase}.service --no-pager")
        print(journal)
        assert status == 0
        assert f"configured offline OCSP helper cases={count} admission=false fixture_clock=untrusted phase={phase}" in journal
        if phase != "expired":
            assert "offline appraiser cases=26" in journal
        assert "not-for-helper" not in journal
    print("configured fixture cached-delay regression=pass untrusted_clock=true admission=false")
  '';
}
