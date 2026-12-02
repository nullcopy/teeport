{ pkgs, rustPlatform, src, transport, workers }:
let
  codecProbe = rustPlatform.buildRustPackage {
    pname = "teeport-opencode-transport-codec";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    postPatch = ''
      cat >> crates/teeport-codec/Cargo.toml <<'EOF'

      [[example]]
      name = "opencode-transport-codec-probe"
      path = "../../tests/opencode/transport/codec_probe.rs"
      EOF
    '';
    cargoBuildFlags = [
      "--workspace"
      "--all-features"
      "--example=opencode-transport-codec-probe"
    ];
    strictDeps = true;
    doCheck = false;
    installPhase = ''
      mkdir -p "$out/bin"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/examples/opencode-transport-codec-probe \
        "$out/bin/opencode-transport-codec-probe"
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-opencode-transport";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 3072;
    users.groups.teeport-opencode-test = { };
    users.users.teeport-opencode-test = {
      isSystemUser = true;
      group = "teeport-opencode-test";
    };
    systemd.tmpfiles.rules = [
      "d /var/lib/teeport-opencode-transport 0700 teeport-opencode-test teeport-opencode-test -"
    ];
    systemd.services.opencode-transport.serviceConfig = {
      Type = "oneshot";
      ExecStart = "${transport.runner}/bin/teeport-opencode-transport --output /var/lib/teeport-opencode-transport/capture";
      User = "teeport-opencode-test";
      Group = "teeport-opencode-test";
      NoNewPrivileges = true;
      PrivateNetwork = true;
      PrivateDevices = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ReadWritePaths = [ "/var/lib/teeport-opencode-transport" ];
      UMask = "0077";
      LimitCORE = 0;
      MemoryMax = "2G";
      TasksMax = 128;
      # Source verification (120s), SDK (180s), oracles (10s), setup margin (10s).
      # This aggregate test budget does not change any request or worker limit.
      TimeoutStartSec = 320;
      TimeoutStopSec = 2;
      KillMode = "control-group";
    };
    systemd.services.opencode-transport-codec.serviceConfig = {
      Type = "oneshot";
      ExecStart = "${codecProbe}/bin/opencode-transport-codec-probe /var/lib/teeport-opencode-transport/capture/requests.json ${workers}/bin/teeport-helper-launcher ${workers}/bin/teeport-schema-worker";
      User = "teeport-opencode-test";
      Group = "teeport-opencode-test";
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      PrivateNetwork = true;
      PrivateDevices = true;
      ProtectSystem = "strict";
      ProtectHome = true;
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
      LimitNOFILE = 64;
      TimeoutStartSec = 90;
      TimeoutStopSec = 2;
      KillMode = "control-group";
    };
  };
  testScript = ''
    import json

    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl start opencode-transport.service")
    journal = machine.succeed("journalctl -u opencode-transport.service --no-pager --output=cat")
    reports = [json.loads(line) for line in journal.splitlines() if line.startswith("{")]
    events = [report for report in reports if "phase" in report]
    assert [(event["phase"], event["event"]) for event in events] == [
        (phase, event)
        for phase in ["source-verification", "sdk", "oracle"]
        for event in ["start", "end"]
    ]
    assert all(
        event["status"] == "success"
        for event in events
        if event["event"] == "end"
    )
    assert '"exit_code": 0' in journal
    assert '"oracle_exit_code": 0' in journal
    assert any(
        report.get("oracle_tests") == 21 and report.get("failed_methods") == []
        for report in reports
    )
    machine.succeed("systemctl start opencode-transport-codec.service")
    journal = machine.succeed("journalctl -u opencode-transport-codec.service --no-pager")
    assert "SDK codec bodies: accepted=42 incompatible=5 isolated=true" in journal
    for unit in ["opencode-transport", "opencode-transport-codec"]:
        machine.succeed('test "$(systemctl show ' + unit + ' -p Result --value)" = success')
  '';
}
