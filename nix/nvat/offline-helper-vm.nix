{ pkgs, helper, launcher }:
let
  driver = pkgs.writeShellScript "teeport-nvidia-offline-appraiser-check" ''
    exec ${pkgs.python3}/bin/python3 ${../../tests/nvat/check-offline-helper.py} \
      --launcher ${launcher} \
      --helper ${helper}/bin/teeport-nvidia-offline \
      --assets ${helper.assets}
  '';
in
pkgs.testers.runNixOSTest {
  name = "teeport-nvidia-offline-appraiser";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.nvidia-offline-appraiser-check.serviceConfig = {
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
    status, _ = machine.execute("systemctl start nvidia-offline-appraiser-check.service")
    journal = machine.succeed("journalctl -u nvidia-offline-appraiser-check.service --no-pager")
    print(journal)
    assert status == 0
    assert "real_signature_chain_nonce_device_time=pass missing_ocsp=closed admission=false" in journal
    assert "not-for-helper" not in journal
    machine.succeed("test \"$(systemctl show nvidia-offline-appraiser-check -p Result --value)\" = success")
  '';
}
