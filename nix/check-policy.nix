{ pkgs, rustPlatform, src }:
let
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-policy-filesystem-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    strictDeps = true;
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      cargo pkgid --locked --offline --package teeport-policy > package-id
      cargo test --locked --offline --release --workspace --all-features \
        --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --lib --no-run --message-format=json \
        > test-artifacts.json
      cargo build --locked --offline --release \
        --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --package teeport-policy --bin teeport-policy-floor
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r --arg package "$(cat package-id)" \
        'select(.reason == "compiler-artifact" and .package_id == $package
        and .target.name == "teeport_policy" and .profile.test
        and .executable != null) | .executable' test-artifacts.json > executable-paths
      test "$(wc -l < executable-paths)" = 1
      cp "$(cat executable-paths)" "$out/bin/policy-filesystem-tests"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/teeport-policy-floor \
        "$out/bin/teeport-policy-floor"
    '';
  };
  fixture = pkgs.runCommand "teeport-policy-store-fixture" { } ''
    mkdir -p "$out/share"
    echo teeport-policy-vm-store-fixture-v1 > "$out/share/public"
  '';
in
pkgs.testers.runNixOSTest {
  name = "teeport-policy-filesystem";
  nodes.machine = { ... }: {
    # Only the disposable overlay is writable; its shared lower store stays read-only.
    boot.nixStoreMountOpts = [ "x-initrd.mount" "rw" "nodev" "nosuid" ];
    virtualisation = {
      memorySize = 1536;
      # Adversarial entries are created only in a disposable guest overlay.
      writableStore = true;
      writableStoreUseTmpfs = true;
    };
    systemd.tmpfiles.rules = [
      "d /var/lib/teeport-policy-vm-tests 0755 root root -"
      "d /var/lib/teeport-policy-vm-tests/public-read 0755 root root -"
    ];
    systemd.services.policy-filesystem-tests = {
      preStart = ''
        echo teeport-policy-vm-tests-v1 > /run/teeport-policy-vm-tests
        chmod 0444 /run/teeport-policy-vm-tests
      '';
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${tests}/bin/policy-filesystem-tests --ignored --skip=lifecycle::slice:: --test-threads=1";
        User = "root";
        NoNewPrivileges = true;
        CapabilityBoundingSet = [ "CAP_CHOWN" "CAP_DAC_OVERRIDE" "CAP_FOWNER" ];
        AmbientCapabilities = "";
        ProtectSystem = "strict";
        ReadWritePaths = [ "/run" "/var/lib/teeport-policy-vm-tests" "/nix/store" ];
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
        UMask = "0077";
        LimitCORE = 0;
        MemoryMax = "512M";
        TasksMax = 32;
        LimitNOFILE = 64;
        TimeoutStartSec = 60;
        TimeoutStopSec = 2;
        KillMode = "control-group";
        Environment = [
          "TEEPORT_POLICY_VM_TESTS=1"
          "TEEPORT_POLICY_VM_STORE_FILE=${fixture}/share/public"
          "TEEPORT_POLICY_VM_UPDATER=${tests}/bin/teeport-policy-floor"
          "TEEPORT_POLICY_VM_PUBLIC_FLOOR=/var/lib/teeport-policy-vm-tests/public-read/floor.json"
          "TEEPORT_POLICY_CPU_COLLATERAL=${src}/crates/teeport-attestation/fixtures/tdx_quote_collateral.json"
        ];
      };
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed('test "$(stat -f -c %t /nix/store)" = 794c7630')
    machine.succeed("test $(stat -c %a /nix/store) = 1775")
    machine.succeed("systemctl start policy-filesystem-tests.service")
    journal = machine.succeed("journalctl -u policy-filesystem-tests.service --no-pager")
    # Nine privileged filesystem tests and two historical production-root CPU
    # negatives. Historical UTC is caller-owned, not healthy-time admission.
    assert "11 passed; 0 failed; 0 ignored" in journal
    for name in [
        "authentic_stored_qvl_quote_rejects_unrelated_key_nonce_and_layout",
        "authentic_stored_qvl_measurements_reject_unapproved_reference_profile",
    ]:
        assert name + " ... ok" in journal
    machine.succeed('test "$(systemctl show policy-filesystem-tests -p Result --value)" = success')
    machine.succeed("runuser -u nobody -- cat /var/lib/teeport-policy-vm-tests/public-read/floor.json")
    machine.succeed("test $(stat -c %a /var/lib/teeport-policy-vm-tests/public-read/floor.json) = 444")
    machine.fail("runuser -u nobody -- sh -c 'echo denied > /var/lib/teeport-policy-vm-tests/public-read/floor.json'")
  '';
}
