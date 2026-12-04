{
  pkgs,
  rustPlatform,
  src,
  native,
  baselineHelper,
  module,
  package,
  serviceFixture,
}:
let
  metadata = builtins.fromJSON (
    builtins.unsafeDiscardStringContext (builtins.readFile "${baselineHelper.assets}/metadata.json")
  );
  baselineConfig = builtins.fromJSON (
    builtins.unsafeDiscardStringContext (builtins.readFile baselineHelper.config)
  );
  appraisalPolicy = pkgs.writeText "teeport-archived-gpu-qualification-subpolicy.json" (
    builtins.toJSON {
      schema = "teeport.gpu-qualification-subpolicy.v1";
      sdk_revision = metadata.source_revision;
      evidence_sha256 = metadata.artifacts."historical.json".sha256;
      approval = "Archived native signature and partial-claim denial qualification only.";
    }
  );
  enrolled = import ./nvat/local-appraiser.nix {
    inherit pkgs native;
    launcher = gpuLauncher;
    policySha256 = builtins.hashFile "sha256" appraisalPolicy;
    expectedDevices = [ metadata.fixture_device_serial ];
    rims = map (
      rim:
      rim
      // {
        artifact = rim.artifact // {
          path =
            assert pkgs.lib.hasPrefix "${baselineHelper.assets}/" rim.artifact.path;
            builtins.appendContext rim.artifact.path (builtins.getContext (toString baselineHelper.assets));
        };
      }
    ) baselineConfig.rims;
    ocspCache = null;
  };
  gpuLauncher = "${
    import ./worker-ipc.nix {
      inherit pkgs;
      worker = "${enrolled.helper}/bin/teeport-nvidia-offline";
      configuration = enrolled.config;
      socket = "/run/teeport-workers/nvidia.sock";
    }
  }/bin/worker-ipc";
  manifest = import ./gpu-worker-manifest.nix {
    inherit pkgs appraisalPolicy;
    inherit (enrolled) enrollment;
    launcher = gpuLauncher;
    worker = "${enrolled.helper}/bin/teeport-nvidia-offline";
    configuration = enrolled.config;
  };
  gpuPackage =
    pkgs.runCommand "teeport-archived-gpu-package.json"
      {
        nativeBuildInputs = [ pkgs.python3 ];
      }
      ''
        python3 - "$out" <<'PY'
        import hashlib, json, sys
        from pathlib import Path
        pin = lambda p: {"path":p, "sha256":hashlib.sha256(Path(p).read_bytes()).hexdigest()}
        Path(sys.argv[1]).write_text(json.dumps({
            "enrollment":pin("${enrolled.enrollment}"),
            "launcher":pin("${gpuLauncher}"),
            "worker":pin("${enrolled.helper}/bin/teeport-nvidia-offline"),
            "configuration":pin("${enrolled.config}"),
            "worker_socket":"/run/teeport-workers/nvidia.sock"
        }))
        PY
      '';
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-enrolled-gpu-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    strictDeps = true;
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      cargo test --locked --offline --release --package teeport-attestation \
        --features measured-boot --test gpu_enrolled --no-run \
        --message-format=json > artifacts.json
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r 'select(.reason == "compiler-artifact" and .target.name == "gpu_enrolled"
        and .profile.test == true and .executable != null) | .executable' artifacts.json > paths
      test "$(wc -l < paths)" = 1
      cp "$(cat paths)" "$out/bin/gpu-enrolled-tests"
    '';
  };
  clockSetup = pkgs.runCommandCC "teeport-gpu-qualification-clock" { } ''
    mkdir -p "$out/bin"
    $CC -std=c11 -Wall -Wextra -Werror ${../tests/nixos/healthy_clock.c} -o "$out/bin/healthy-clock"
  '';
  clockEpoch =
    pkgs.runCommand "teeport-archived-gpu-certificate-clock"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.openssl
        ];
      }
      ''
        python3 - "$out" <<'PY'
        import base64, json, subprocess, sys
        from datetime import datetime, timezone
        from pathlib import Path
        reports = json.loads(Path("${baselineHelper.assets}/historical.json").read_text())
        lower, upper = 0, 2**63-1
        for report in reports:
            cert = base64.b64decode(report["certificate"], validate=True)
            dates = subprocess.check_output(
                ["openssl","x509","-noout","-dates"], input=cert, stderr=subprocess.DEVNULL
            ).decode().splitlines()
            parse = lambda value: int(datetime.strptime(value.split("=",1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp())
            lower, upper = max(lower, parse(dates[0])), min(upper, parse(dates[1]))
        assert upper - lower > 600
        Path(sys.argv[1]).write_text(str((lower+upper)//2))
        PY
      '';
  environment = {
    TEEPORT_TEST_GPU_PACKAGE = toString gpuPackage;
    TEEPORT_TEST_GPU_MANIFEST = toString manifest;
    TEEPORT_TEST_GPU_EVIDENCE = "${baselineHelper.assets}/historical.json";
    TEEPORT_TEST_GPU_NONCE = metadata.fixture_nonce;
  };
  testService = executable: {
    requires = [ "teeport-nvidia-worker.socket" ];
    after = [ "teeport-nvidia-worker.socket" ];
    inherit environment;
    serviceConfig = {
      User = "client";
      Group = "teeport-workers";
      Type = "oneshot";
      ExecStart = executable;
      TimeoutStartSec = "45s";
      LimitCORE = 0;
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-enrolled-gpu-production-bridge";
  nodes.machine = { lib, ... }: {
    imports = [ module ];
    virtualisation = {
      memorySize = 4096;
      cores = 2;
    };
    documentation.enable = false;
    users.users.client = {
      isSystemUser = true;
      group = "teeport-workers";
    };
    services.teeport = {
      enable = true;
      inherit package;
      settings.policyFile = appraisalPolicy;
      workers.nvidiaPackage = enrolled.helper;
    };
    # Only isolated workers run; this fixture grants no policy or route authority.
    systemd.services.teeport.wantedBy = lib.mkForce [ ];
    systemd.services.gpu-real-native-test = testService (
      "${tests}/bin/gpu-enrolled-tests actual_enrolled_socket_missing_state_never_constructs_verified_gpu --exact --ignored --nocapture"
    );
    systemd.services.gpu-production-selector-test = testService (
      "${serviceFixture.testExecutable} production::tests::actual_enrolled_production_appraiser_missing_claims_cannot_dispatch --exact --ignored --nocapture"
    );
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("teeport-nvidia-worker.socket")
    machine.succeed("${clockSetup}/bin/healthy-clock $(cat ${clockEpoch})")
    assert machine.succeed("systemctl show teeport-nvidia-worker@.service -p RuntimeMaxUSec --value").strip() == "10s"
    failures = []
    for name in ["gpu-real-native-test", "gpu-production-selector-test"]:
        status, output = machine.execute(f"systemctl start {name}.service")
        journal_text = machine.succeed(f"journalctl -u {name}.service --no-pager")
        print(journal_text)
        result = machine.succeed(f"systemctl show {name}.service -p Result --value").strip()
        if status != 0 or "1 passed; 0 failed" not in journal_text or result != "success":
            failures.append(name)
            print(output)
        machine.wait_until_succeeds("test -z \"$(systemctl list-units --state=active,activating --no-legend 'teeport-nvidia-worker@*.service')\"")
    machine.succeed("test -S /run/teeport-workers/nvidia.sock")
    machine.fail("systemctl is-active teeport.service")
    machine.fail("ss -lntH '( sport = :8787 )' | grep .")
    assert not failures, failures
  '';
}
