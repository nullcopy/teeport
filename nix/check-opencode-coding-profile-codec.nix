{ pkgs, rustPlatform, src, coding, workers }:
let
  codecProbe = rustPlatform.buildRustPackage {
    pname = "teeport-opencode-coding-codec";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    postPatch = ''
      cat >> crates/teeport-codec/Cargo.toml <<'EOF'

      [[example]]
      name = "opencode-coding-codec-probe"
      path = "../../tests/opencode/coding-profile/codec_probe.rs"
      EOF
    '';
    cargoBuildFlags = [
      "--workspace"
      "--all-features"
      "--example=opencode-coding-codec-probe"
    ];
    strictDeps = true;
    doCheck = false;
    installPhase = ''
      mkdir -p "$out/bin"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/examples/opencode-coding-codec-probe \
        "$out/bin/opencode-coding-codec-probe"
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-opencode-coding-codec";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 3072;
    users.groups.teeport-opencode-test = { };
    users.users.teeport-opencode-test = {
      isSystemUser = true;
      group = "teeport-opencode-test";
    };
    systemd.services.opencode-coding-codec = {
      # Store references force static fixture checks, not an SDK capture.
      environment.TEEPORT_CODING_STATIC_CHECK = "${coding}";
      # Worker defaults: 3s elapsed, 2s CPU, 64 MiB cumulative allocation, 256 MiB AS.
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${codecProbe}/bin/opencode-coding-codec-probe ${src}/tests/opencode/coding-profile/candidate-4/fixtures/requests.json ${src}/tests/opencode/coding-profile/candidate-3/plan.json ${workers}/bin/teeport-helper-launcher ${workers}/bin/teeport-schema-worker";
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
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("test -e ${coding}")
    machine.succeed("systemctl start opencode-coding-codec.service", timeout=95)
    journal = machine.succeed("journalctl -u opencode-coding-codec.service --no-pager")
    assert "coding-codec: prepared=10 synthetic_calls=6 synthetic_texts=4 isolated=true" in journal
    machine.succeed('test "$(systemctl show opencode-coding-codec.service -p Result --value)" = success')
  '';
}
