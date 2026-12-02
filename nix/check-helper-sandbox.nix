{ pkgs, rustPlatform, schemaWorkers ? null, codecTests ? null, apiTests ? null
, providerTests ? null
, opencodeSchemas ? null, opencodeFixtures ? null }:
let
  # Minimal closure for transport and process-confinement probes.
  source = pkgs.runCommand "teeport-helper-source" { } ''
    mkdir -p "$out"
    cp -r ${../crates/teeport-helper}/. "$out/"
    chmod -R u+w "$out"
    cp ${lock} "$out/Cargo.lock"
    cat > "$out/Cargo.toml" <<'EOF'
    [package]
    name = "teeport-helper"
    version = "0.1.0"
    edition = "2021"
    rust-version = "1.88"
    license = "AGPL-3.0-or-later"
    [dependencies]
    libc = "=0.2.191"
    [[bin]]
    name = "teeport-helper-launcher"
    path = "src/bin/launcher.rs"
    EOF
  '';
  lock = pkgs.writeText "teeport-helper-Cargo.lock" ''
    version = 4
    [[package]]
    name = "teeport-helper"
    version = "0.1.0"
    dependencies = ["libc"]
    [[package]]
    name = "libc"
    version = "0.2.191"
    source = "registry+https://github.com/rust-lang/crates.io-index"
    checksum = "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a"
  '';
  helper = rustPlatform.buildRustPackage {
    pname = "teeport-helper-sandbox-probes";
    version = "0.1.0";
    src = source;
    cargoLock.lockFile = lock;
    cargoBuildFlags = [ "--bins" "--example=sandbox_probe" ];
    doCheck = false;
    installPhase = ''
      mkdir -p "$out/bin"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/teeport-helper-launcher "$out/bin/"
      cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/examples/sandbox_probe "$out/bin/"
    '';
  };
  artifact = pkgs.writeText "helper-synthetic-artifact" "immutable-synthetic-cache-hit\n";
in
pkgs.testers.runNixOSTest {
  name = "teeport-helper-sandbox";
  nodes.machine = { config, ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.helper-sandbox-probe.serviceConfig = {
      Type = "oneshot";
      ExecStart = "${helper}/bin/sandbox_probe ${helper}/bin/teeport-helper-launcher ${helper}/bin/sandbox_probe ${artifact}";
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
      Environment = [ "HTTP_PROXY=synthetic-must-not-inherit" "RUST_LOG=synthetic-must-not-inherit" ];
    };
    systemd.services.schema-supervision-probe = pkgs.lib.mkIf (schemaWorkers != null) {
      serviceConfig = config.systemd.services.helper-sandbox-probe.serviceConfig // {
        ExecStart = "${schemaWorkers}/bin/isolated-schema-probe ${schemaWorkers}/bin/teeport-helper-launcher ${schemaWorkers}/bin/teeport-schema-worker";
      };
    };
    systemd.services.codec-supervision-probe = pkgs.lib.mkIf (codecTests != null && schemaWorkers != null) {
      serviceConfig = config.systemd.services.helper-sandbox-probe.serviceConfig // {
        ExecStart = "${codecTests}/bin/codec-isolated-tests --ignored --test-threads=1";
        Environment = [
          "TEEPORT_TEST_SCHEMA_LAUNCHER=${schemaWorkers}/bin/teeport-helper-launcher"
          "TEEPORT_TEST_SCHEMA_WORKER=${schemaWorkers}/bin/teeport-schema-worker"
        ];
      };
    };
    systemd.services.opencode-schema-probe = pkgs.lib.mkIf (opencodeSchemas != null && opencodeFixtures != null) {
      serviceConfig = config.systemd.services.helper-sandbox-probe.serviceConfig // {
        ExecStart = "${opencodeSchemas.probes}/bin/opencode-schema-probe ${opencodeFixtures} ${opencodeSchemas.probes}/bin/teeport-helper-launcher ${opencodeSchemas.probes}/bin/teeport-schema-worker";
      };
    };
    systemd.services.api-supervision-probe = pkgs.lib.mkIf (apiTests != null && schemaWorkers != null) {
      serviceConfig = config.systemd.services.helper-sandbox-probe.serviceConfig // {
        ExecStart = "${apiTests}/bin/api-isolated-tests --ignored --test-threads=1";
        Environment = [
          "TEEPORT_TEST_SCHEMA_LAUNCHER=${schemaWorkers}/bin/teeport-helper-launcher"
          "TEEPORT_TEST_SCHEMA_WORKER=${schemaWorkers}/bin/teeport-schema-worker"
        ];
      };
    };
    systemd.services.provider-supervision-probe = pkgs.lib.mkIf (providerTests != null && schemaWorkers != null) {
      serviceConfig = config.systemd.services.helper-sandbox-probe.serviceConfig // {
        ExecStart = "${providerTests}/bin/provider-isolated-tests --ignored --test-threads=1";
        Environment = [
          "TEEPORT_TEST_SCHEMA_LAUNCHER=${schemaWorkers}/bin/teeport-helper-launcher"
          "TEEPORT_TEST_SCHEMA_WORKER=${schemaWorkers}/bin/teeport-schema-worker"
        ];
      };
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl start helper-sandbox-probe.service")
    journal = machine.succeed("journalctl -u helper-sandbox-probe.service --no-pager")
    assert "helper pre-input sandbox and offline cache probes passed" in journal
    assert "SYNTHETIC_PRIVATE_WORKER_SENTINEL" not in journal
    machine.succeed("test ! -e /etc/teeport-helper-must-not-exist")
    machine.succeed("test \"$(systemctl show helper-sandbox-probe -p Result --value)\" = success")
  '' + pkgs.lib.optionalString (schemaWorkers != null) ''
    machine.succeed("systemctl start schema-supervision-probe.service")
    journal = machine.succeed("journalctl -u schema-supervision-probe.service --no-pager")
    assert "supervised cold schema compilation and validation passed" in journal
  '' + pkgs.lib.optionalString (codecTests != null && schemaWorkers != null) ''
    machine.succeed("systemctl start codec-supervision-probe.service")
    journal = machine.succeed("journalctl -u codec-supervision-probe.service --no-pager")
    assert "2 passed; 0 failed; 0 ignored" in journal
  '' + pkgs.lib.optionalString (apiTests != null && schemaWorkers != null) ''
    machine.succeed("systemctl start api-supervision-probe.service")
    journal = machine.succeed("journalctl -u api-supervision-probe.service --no-pager")
    assert "2 passed; 0 failed; 0 ignored" in journal
    for canary in ["request_canary", "content_canary", "reasoning_canary", "argument_canary"]:
        assert canary not in journal
  '' + pkgs.lib.optionalString (providerTests != null && schemaWorkers != null) ''
    machine.succeed("systemctl start provider-supervision-probe.service")
    journal = machine.succeed("journalctl -u provider-supervision-probe.service --no-pager")
    assert "2 passed; 0 failed; 0 ignored" in journal
    for canary in ["system_content_canary", "tool_result_canary", "history_reasoning_canary",
                   "schema_description_canary", "generated_argument_canary", "pair_canary"]:
        assert canary not in journal
  '' + pkgs.lib.optionalString (opencodeSchemas != null && opencodeFixtures != null) ''
    machine.succeed("systemctl start opencode-schema-probe.service")
    journal = machine.succeed("journalctl -u opencode-schema-probe.service --no-pager")
    assert "accepted=13 incompatible=2 assertions=80 isolated=true" in journal
  '';
}
