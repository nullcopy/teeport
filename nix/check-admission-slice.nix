{ pkgs, rustPlatform, src, workers }:
let
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-offline-admission-slice-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    doCheck = false;
    strictDeps = true;
    buildPhase = ''
      runHook preBuild
      cargo pkgid --locked --offline --package teeport-policy > package-id
      cargo test --locked --offline --release --package teeport-policy \
        --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --lib --no-run --message-format=json > test-artifacts.json
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r --arg package "$(cat package-id)" \
        'select(.reason == "compiler-artifact" and .package_id == $package
        and .target.name == "teeport_policy" and .profile.test
        and .executable != null) | .executable' test-artifacts.json > executable-paths
      test "$(wc -l < executable-paths)" = 1
      cp "$(cat executable-paths)" "$out/bin/admission-slice-tests"
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-offline-admission-slice";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.admission-slice-tests.serviceConfig = {
      Type = "oneshot";
      ExecStart = "${tests}/bin/admission-slice-tests --ignored lifecycle::slice:: --test-threads=1";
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
      Environment = [
        "TEEPORT_TEST_SCHEMA_LAUNCHER=${workers}/bin/teeport-helper-launcher"
        "TEEPORT_TEST_SCHEMA_WORKER=${workers}/bin/teeport-schema-worker"
      ];
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl start admission-slice-tests.service")
    journal = machine.succeed("journalctl -u admission-slice-tests.service --no-pager")
    assert "5 passed; 0 failed; 0 ignored" in journal
    for name in [
        "actual_dispatch_rechecks_floor_clock_cancellation_and_full_lease",
        "every_tuple_substitution_after_sealing_has_zero_sends",
        "real_crypto_codec_and_encoder_release_only_after_fixture_lease_check",
        "state_changes_after_complete_validation_suppress_entire_buffer",
        "transport_crypto_and_codec_failures_release_nothing_and_never_retry",
    ]:
        assert name + " ... ok" in journal
    for canary in ["request_canary", "response_canary", "historical_result_canary"]:
        assert canary not in journal
    machine.succeed('test "$(systemctl show admission-slice-tests -p Result --value)" = success')
  '';
}
