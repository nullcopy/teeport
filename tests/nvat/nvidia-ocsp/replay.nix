{ native
, pkgs ? import (builtins.getFlake (toString ../../..)).inputs.nixpkgs {
    system = "x86_64-linux";
  }
}:
let
  tool = import ./build.nix { inherit native pkgs; };
  immutable = import ./freeze.nix { inherit pkgs; corpus = ./corpus; };
  driver = pkgs.writeShellScript "public-nvidia-ocsp-historical-replay" ''
    exec ${tool}/bin/python3 -I ${./replay.py} ${tool}/bin/collateral ${immutable} ${./corpus}
  '';
in pkgs.testers.runNixOSTest {
  name = "public-nvidia-ocsp-historical-policy";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.ocsp-historical-replay.serviceConfig = {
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
    status, _ = machine.execute("systemctl start ocsp-historical-replay.service")
    journal = machine.succeed("journalctl -u ocsp-historical-replay.service --no-pager")
    print(journal)
    assert status == 0
    assert "historical_nvidia_ocsp_responder_policy_denials=6 nonce_matches=6 good_statuses=6 admission=false" in journal
  '';
}
