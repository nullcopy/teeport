{ pkgs, rustPlatform, src }:
let
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-acquisition-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    strictDeps = true;
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      cargo test --locked --offline --release --workspace --all-features \
        --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --no-run --message-format=json > test-artifacts.json
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r 'select(.reason == "compiler-artifact"
        and .target.name == "teeport_acquisition" and .profile.test
        and .executable != null) | .executable' test-artifacts.json > executable-paths
      test "$(wc -l < executable-paths)" = 1
      cp "$(cat executable-paths)" "$out/bin/acquisition-tests"
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-acquisition-loopback";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.acquisition-tests.serviceConfig = {
      Type = "oneshot";
      ExecStart = "${tests}/bin/acquisition-tests --test-threads=1";
      DynamicUser = true;
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateDevices = true;
      PrivateNetwork = true;
      RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
      IPAddressDeny = "any";
      IPAddressAllow = "localhost";
      SystemCallFilter = [ "@system-service" ];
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
      LimitNOFILE = 128;
      TimeoutStartSec = 60;
      TimeoutStopSec = 2;
      KillMode = "control-group";
      SendSIGKILL = true;
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl start acquisition-tests.service")
    journal = machine.succeed("journalctl -u acquisition-tests.service --no-pager")
    assert "18 passed; 0 failed; 0 ignored" in journal
    for canary in ["ephemeral-canary-a", "ephemeral-canary-b", "error-body-canary"]:
        assert canary not in journal
    machine.succeed('test "$(systemctl show acquisition-tests -p Result --value)" = success')
  '';
}
