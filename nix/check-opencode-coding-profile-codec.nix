{ pkgs, rustPlatform, src, coding, workers, freshCapture ? false, candidate ? 6 }:
let
  scratchProbe = pkgs.writeText "coding-oracle-scratch.py" ''
    import errno
    import tempfile

    try:
        with tempfile.TemporaryDirectory(dir="/tmp"):
            writable = True
    except OSError as error:
        assert error.errno == errno.EROFS
        writable = False
    assert not writable
    print("oracle-default-tmp: readonly")
  '';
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
  name = if freshCapture then "teeport-opencode-coding-sdk-codec" else "teeport-opencode-coding-codec";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 3072;
    users.groups.teeport-opencode-test = { };
    users.users.teeport-opencode-test = {
      isSystemUser = true;
      group = "teeport-opencode-test";
    };
    systemd.tmpfiles.rules = pkgs.lib.optionals freshCapture [
      "d /var/lib/teeport-opencode-coding 0700 teeport-opencode-test teeport-opencode-test -"
    ];
    systemd.services.opencode-coding = pkgs.lib.mkIf freshCapture {
      serviceConfig = {
        Type = "oneshot";
        ExecStartPre = "${pkgs.python3}/bin/python3 ${scratchProbe}";
        ExecStart = "${coding.runner}/bin/teeport-opencode-coding-profile --candidate-${toString candidate} --output /var/lib/teeport-opencode-coding/capture";
        ExecStartPost = pkgs.lib.mkIf (candidate != 6) "${pkgs.coreutils}/bin/timeout 10 ${coding.bun}/bin/bun ${src}/tests/opencode/coding-profile/candidate-5/verify-capture.ts /var/lib/teeport-opencode-coding/capture";
        User = "teeport-opencode-test";
        Group = "teeport-opencode-test";
        NoNewPrivileges = true;
        PrivateNetwork = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ "/var/lib/teeport-opencode-coding" ];
        UMask = "0077";
        LimitCORE = 0;
        MemoryMax = "2G";
        TasksMax = 128;
        TimeoutStartSec = 320;
        TimeoutStopSec = 2;
        KillMode = "control-group";
      };
      environment.OPENCODE_TEST_SOURCE = "${coding.runtime}";
    };
    systemd.services.opencode-coding-codec = {
      # Store references force static fixture checks, not an SDK capture.
      environment.TEEPORT_CODING_STATIC_CHECK = "${coding}";
      # Worker defaults: 3s elapsed, 2s CPU, 64 MiB cumulative allocation, 256 MiB AS.
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${codecProbe}/bin/opencode-coding-codec-probe ${
          if freshCapture then "/var/lib/teeport-opencode-coding/capture/requests.json"
          else "${src}/tests/opencode/coding-profile/candidate-4/fixtures/requests.json"
        } ${src}/tests/opencode/coding-profile/candidate-3/plan.json ${workers}/bin/teeport-helper-launcher ${workers}/bin/teeport-schema-worker";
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
  testScript = pkgs.lib.optionalString freshCapture ''
    import hashlib
    import json
    import os
  '' + ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("test -e ${coding}")
  '' + pkgs.lib.optionalString freshCapture ''
    capture_status, _ = machine.execute("systemctl start opencode-coding.service", timeout=325)
    journal = machine.succeed("journalctl -u opencode-coding.service --no-pager --output=cat")
    reports = [json.loads(line) for line in journal.splitlines() if line.startswith("{")]
    stages = [report for report in reports if report.get("event") == "end"]
    summary = json.loads(machine.succeed("cat /var/lib/teeport-opencode-coding/capture/summary.json"))
    boot_id = machine.succeed("cat /proc/sys/kernel/random/boot_id").strip()
    print(json.dumps({
        "status": summary["status"], "setup": summary["setup"],
        "phase": summary["phase"], "requests": summary["requests"],
    }))
    machine.succeed("test ! -e /tmp/shared/capture/capture")
    machine.copy_from_machine("/var/lib/teeport-opencode-coding/capture", "capture")
    copied_summary = os.path.join(os.environ["out"], "capture", "capture", "summary.json")
    with open(copied_summary) as handle:
        assert json.load(handle) == summary
    request_path = "/var/lib/teeport-opencode-coding/capture/requests.json"
    request_digest = machine.succeed("sha256sum " + request_path).split()[0]
    with open(os.path.join(os.environ["out"], "capture", "capture", "requests.json"), "rb") as handle:
        assert hashlib.sha256(handle.read()).hexdigest() == request_digest
    with open(os.path.join(os.environ["out"], "stages.json"), "w") as handle:
        json.dump(stages, handle, indent=2)
    with open(os.path.join(os.environ["out"], "boot.json"), "w") as handle:
        json.dump({"boot_id": boot_id}, handle)
    assert capture_status == 0
    assert [stage["stage"] for stage in stages] == ["source-verification", "sdk", "oracle"]
    assert all(stage["exit_code"] == 0 and not stage["timed_out"] for stage in stages)
    assert any(report.get("status") == "oracle_pass" for report in reports)
    assert summary["status"] == "completed" and summary["requests"] == 10
    assert summary["setup"]["checkpoint"] == "ready" and summary["setup"]["failure"] is None
  '' + pkgs.lib.optionalString (freshCapture && candidate == 6) ''
    audit = json.loads(machine.succeed("cat /var/lib/teeport-opencode-coding/capture/native-audit.json"))
    assert audit["status"] == "pass" and audit["native_original_bodies"] == 10
    assert audit["completed_tool_rounds"] == 6 and audit["sdk_sessions"] == 0 and audit["http_sends"] == 0
  '' + pkgs.lib.optionalString freshCapture ''
    assert machine.succeed("systemctl show opencode-coding.service -p MainPID --value").strip() == "0"
  '' + ''
    machine.succeed("systemctl start opencode-coding-codec.service", timeout=95)
    journal = machine.succeed("journalctl -u opencode-coding-codec.service --no-pager")
    assert "coding-codec: prepared=10 synthetic_calls=6 synthetic_texts=4 isolated=true" in journal
    machine.succeed('test "$(systemctl show opencode-coding-codec.service -p Result --value)" = success')
  '' + pkgs.lib.optionalString freshCapture ''
    with open(os.path.join(os.environ["out"], "codec.json"), "w") as handle:
        json.dump({"prepared": 10, "synthetic_calls": 6, "synthetic_texts": 4, "isolated": True}, handle)
  '';
}
