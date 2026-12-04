{
  pkgs,
  workers,
  module,
}:
let
  supervisor = import ../../nix/worker-ipc.nix { inherit pkgs; };
  probe = pkgs.runCommandCC "teeport-cgroup-escape-probe" { } ''
    mkdir -p "$out/bin"
    $CC -std=c11 -O2 -Wall -Wextra -Werror ${./ipc_probe.c} -o "$out/bin/probe"
  '';
in
pkgs.testers.runNixOSTest {
  name = "teeport-deployment-workers";
  nodes.machine = { config, lib, ... }: {
    imports = [ module ];
    virtualisation.memorySize = 1536;
    services.teeport = {
      enable = true;
      package = workers;
      settings.policyFile = pkgs.writeText "teeport-worker-unit-evaluation-only.json" "{}\n";
    };
    # This check exercises production worker units independently of the daemon.
    # Packaged daemon startup is covered by the separate deployment-service VM.
    systemd.services.teeport.wantedBy = lib.mkForce [ ];
    systemd.services.teeport-policy-floor.requiredBy = lib.mkForce [ ];
    systemd.services.schema-client-probe.serviceConfig = (import ../../nix/confinement.nix) // {
      Type = "oneshot";
      SupplementaryGroups = [ "teeport-workers" ];
      ExecStart = "${workers}/bin/isolated-schema-probe ${config.services.teeport.workers.schemaLauncher} ${workers}/bin/teeport-schema-worker";
    };
    systemd.sockets.teeport-test-backstop = {
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/teeport-test-backstop.sock";
        Accept = true;
        SocketMode = "0600";
        MaxConnections = 1;
      };
    };
    systemd.services."teeport-test-backstop@".serviceConfig =
      config.systemd.services."teeport-schema-worker@".serviceConfig
      // {
        ExecStart = "${supervisor}/bin/worker-ipc ${probe}/bin/probe /test/fixed-worker";
        Environment = [
          "PROBE_MODE=escape"
          "PROBE_PID_FILE=/tmp/descendant.pid"
        ];
      };
    documentation.enable = false;
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("sockets.target")
    machine.wait_for_unit("teeport-schema-worker.socket")
    machine.succeed("${pkgs.python3}/bin/python3 ${./worker_client.py}")
    machine.succeed("systemctl start schema-client-probe.service")
    journal = machine.succeed("journalctl -u schema-client-probe --no-pager")
    assert "supervised cold schema compilation and validation passed" in journal
    machine.succeed("${pkgs.python3}/bin/python3 ${./check_cgroup_cleanup.py}")
    machine.fail("runuser -u nobody -- ${pkgs.python3}/bin/python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"/run/teeport-workers/schema.sock\")'")
    journal = machine.succeed("journalctl --no-pager -u 'teeport-schema-worker@*'")
    for marker in ["properties", "required", '{"x":1}']:
        assert marker not in journal, marker
    machine.succeed("systemctl stop teeport-schema-worker.socket")
    machine.fail("test -e /run/teeport-workers/schema.sock")
  '';
}
