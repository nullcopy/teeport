# Opt-in qualification: build this driver normally, then run
# "$driver/bin/nixos-test-driver -o $privateOutput" outside the Nix build sandbox.
# A sandboxed build has no real NTP egress and cannot qualify clock health.
# ntpServers are explicit administrator-trusted VM time sources only; they never
# grant network access to the broker. Do not register this as an offline check.
# configuredHelper enables one additional empty-cache test with the same
# confinement. Its config may live elsewhere; both services use helper.assets
# through the test-only TEEPORT_TEST_NVIDIA_ASSETS variable.
{
  pkgs,
  rustPlatform,
  src,
  helper,
  launcher,
  configuredHelper ? null,
  configuredConfig ? if configuredHelper == null then null else configuredHelper.config,
  ntpServers ? [
    "time.cloudflare.com"
    "time.google.com"
  ],
}:
assert ntpServers != [ ];
assert (configuredHelper == null) == (configuredConfig == null);
let
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-nvidia-broker-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    strictDeps = true;
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      cargo pkgid --locked --offline --package teeport-nvidia-broker > broker-package-id
      cargo test --locked --offline --release --workspace --all-features --lib \
        --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --no-run --message-format=json > test-artifacts.json
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r --arg package "$(cat broker-package-id)" '
        select(.reason == "compiler-artifact" and .package_id == $package
          and .target.name == "teeport_nvidia_broker" and .target.kind == ["lib"]
          and .profile.test == true and .executable != null) | .executable
      ' test-artifacts.json > executable-paths
      test "$(wc -l < executable-paths)" = 1
      cp "$(cat executable-paths)" "$out/bin/nvidia-broker-tests"
    '';
  };
  qualification = pkgs.testers.runNixOSTest {
    name = "teeport-nvidia-broker";
    nodes.machine = { config, ... }: {
      virtualisation.memorySize = 1536;
      # QEMU's user.0 NIC supplies genuine outbound NTP/DNS only to the VM host
      # network namespace. The broker's private namespace has neither facility.
      virtualisation.restrictNetwork = false;
      networking.interfaces.eth0.ipv4.addresses = [
        {
          address = "10.0.2.15";
          prefixLength = 24;
        }
      ];
      networking.defaultGateway = "10.0.2.2";
      networking.nameservers = [ "10.0.2.3" ];
      services.timesyncd.enable = false;
      services.chrony = {
        enable = true;
        servers = ntpServers;
        enableRTCTrimming = false;
        # Kernel synchronization is updated by chrony following real NTP
        # measurements. No local reference source or synthetic health setter.
        extraConfig = "rtcsync";
      };
      systemd.services.nvidia-broker-time-ready = {
        requires = [ "chronyd.service" ];
        wants = [ "network-online.target" ];
        after = [
          "chronyd.service"
          "network-online.target"
        ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/timeout 120 ${pkgs.chrony}/bin/chronyc -n waitsync 60 0.5 0 2";
          TimeoutStartSec = 125;
        };
      };
      systemd.services.nvidia-broker-tests = {
        requires = [ "nvidia-broker-time-ready.service" ];
        after = [ "nvidia-broker-time-ready.service" ];
        environment = {
          TEEPORT_TEST_NVIDIA_LAUNCHER = toString launcher;
          TEEPORT_TEST_NVIDIA_WORKER = "${helper}/bin/teeport-nvidia-offline";
          TEEPORT_TEST_NVIDIA_CONFIG = toString helper.config;
          TEEPORT_TEST_NVIDIA_ASSETS = toString helper.assets;
        };
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${tests}/bin/nvidia-broker-tests worker_tests:: --ignored --test-threads=1 --skip worker_tests::configured_empty_ocsp_worker_reaches_native_partial_appraisal";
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
          # Permit only the foundation's read-only raw clock query. Empty
          # capabilities deny adjtimex setters; the other setters are filtered.
          SystemCallFilter = [
            "@system-service adjtimex"
            "~@network-io clock_settime clock_settime64 settimeofday clock_adjtime clock_adjtime64"
          ];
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
          LimitAS = "1G";
          LimitCPU = 10;
          MemoryMax = "1G";
          TasksMax = 64;
          CPUQuota = "100%";
          LimitNOFILE = 64;
          TimeoutStartSec = 180;
          TimeoutStopSec = 2;
          KillMode = "control-group";
          SendSIGKILL = true;
        };
      };
      systemd.services.nvidia-broker-configured-tests = pkgs.lib.mkIf (configuredHelper != null) {
        requires = [ "nvidia-broker-time-ready.service" ];
        after = [ "nvidia-broker-time-ready.service" ];
        environment = {
          TEEPORT_TEST_NVIDIA_LAUNCHER = toString launcher;
          TEEPORT_TEST_NVIDIA_WORKER = "${configuredHelper}/bin/teeport-nvidia-offline";
          TEEPORT_TEST_NVIDIA_CONFIG = toString configuredConfig;
          TEEPORT_TEST_NVIDIA_ASSETS = toString helper.assets;
        };
        serviceConfig =
          builtins.removeAttrs config.systemd.services.nvidia-broker-tests.serviceConfig [ "Environment" ]
          // {
            ExecStart = "${tests}/bin/nvidia-broker-tests worker_tests::configured_empty_ocsp_worker_reaches_native_partial_appraisal --exact --ignored --test-threads=1";
          };
      };
    };
    testScript = ''
      machine.start()
      machine.wait_for_unit("multi-user.target")
      status, _ = machine.execute("systemctl start nvidia-broker-time-ready.service")
      print(machine.succeed("journalctl -u chronyd -u nvidia-broker-time-ready --no-pager"))
      assert status == 0, "real_NTP_health_unavailable"
      status, _ = machine.execute("systemctl start nvidia-broker-tests.service")
      journal = machine.succeed("journalctl -u nvidia-broker-tests.service --no-pager")
      print(journal)
      assert status == 0, "native_broker_diagnostics_failed"
      for case in [
          "historical_real_worker_establishes_only_partial_diagnostics",
          "real_worker_wrong_nonce_devices_and_missing_nras_key_remain_gaps",
          "real_worker_signature_chain_and_surplus_mutations_deny_required_claims",
          "real_worker_rejects_hostile_nras_headers_without_fetches_or_trust",
      ]:
          assert "worker_tests::" + case + " ... ok" in journal, case
      assert "4 passed; 0 failed; 0 ignored" in journal
      machine.succeed('test "$(systemctl show nvidia-broker-tests -p Result --value)" = success')
      print("historical_nonce_only=true current_revocation=false admission=false")
    ''
    + pkgs.lib.optionalString (configuredHelper != null) ''
      status, _ = machine.execute("systemctl start nvidia-broker-configured-tests.service")
      journal = machine.succeed("journalctl -u nvidia-broker-configured-tests.service --no-pager")
      print(journal)
      assert status == 0, "configured_empty_cache_broker_diagnostics_failed"
      assert "worker_tests::configured_empty_ocsp_worker_reaches_native_partial_appraisal ... ok" in journal
      assert "1 passed; 0 failed; 0 ignored" in journal
      machine.succeed('test "$(systemctl show nvidia-broker-configured-tests -p Result --value)" = success')
      print("configured_empty_cache=diagnostic_only historical_nonce_only=true current_revocation=false admission=false")
    ''
    + pkgs.lib.optionalString (configuredHelper == null) ''
      print("configured_empty_cache=not_requested")
    '';
  };
in
qualification.driver
