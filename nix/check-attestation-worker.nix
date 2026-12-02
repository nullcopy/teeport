{ pkgs, rustPlatform, src, launcher }:
let
  worker = rustPlatform.buildRustPackage {
    pname = "teeport-attestation-worker";
    version = "0.1.0";
    inherit src;
    cargoLock = import ./cargo-lock.nix;
    cargoBuildFlags = [
      "--package=teeport-attestation"
      "--features=measured-boot"
      "--bin=teeport-attestation-worker"
    ];
    strictDeps = true;
    doCheck = false;
  };
  tests = import ./isolated-tests.nix {
    inherit pkgs rustPlatform src;
    package = "teeport-attestation";
    executable = "attestation-isolated-tests";
  };
  assets = pkgs.runCommand "teeport-attestation-worker-assets" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    mkdir -p "$out"
    export OUTPUT="$out"
    python3 - <<'PY'
    import copy, hashlib, json, os
    from pathlib import Path
    out = Path(os.environ["OUTPUT"])
    worker = Path("${worker}/bin/teeport-attestation-worker")
    collateral = Path("${src}/crates/teeport-attestation/fixtures/tdx_quote_outdated_collateral.json")
    def sha(data):
        return hashlib.sha256(data).hexdigest()
    def encode(value):
        return json.dumps(value, separators=(",", ":")).encode()
    def install(name, payload):
        path = out / (name + ".json")
        path.write_bytes(payload)
        launch = {"version": 1, "config": {"path": str(path), "sha256": sha(payload)}}
        (out / (name + "-launch.json")).write_bytes(encode(launch))
    config = {
        "version": 1, "profile": "teeport-offline-tdx-v1",
        "worker_sha256": sha(worker.read_bytes()),
        "collateral": {"path": str(collateral), "sha256": sha(collateral.read_bytes())},
        "images": [],
    }
    install("good", encode(config))
    for name, mutate in [
        ("version", lambda v: v.update(version=2)),
        ("profile", lambda v: v.update(profile="unsupported")),
        ("worker", lambda v: v.update(worker_sha256="00" * 32)),
        ("collateral", lambda v: v["collateral"].update(sha256="00" * 32)),
        ("path", lambda v: v["collateral"].update(path="/etc/passwd")),
        ("unknown", lambda v: v.update(admission=True)),
        ("image", lambda v: v["images"].append({"os_image_sha256":"00"*32,"files":[]})),
    ]:
        value = copy.deepcopy(config)
        mutate(value)
        install(name, encode(value))
    install("duplicate", encode(config)[:-1] + b',"version":1}')
    PY
  '';
  protocol = pkgs.writeShellScript "teeport-attestation-worker-protocol" ''
    exec ${pkgs.python3}/bin/python3 \
      ${src}/crates/teeport-attestation/tests/check_worker.py \
      --worker ${worker}/bin/teeport-attestation-worker \
      --config ${assets}/good-launch.json \
      ${pkgs.lib.concatMapStringsSep " " (name:
        "--negative-config ${assets}/${name}-launch.json"
      ) [ "version" "profile" "worker" "collateral" "path" "unknown" "image" "duplicate" ]}
  '';
in
pkgs.testers.runNixOSTest {
  name = "teeport-attestation-worker";
  nodes.machine = { config, ... }: {
    virtualisation.memorySize = 1536;
    systemd.services.attestation-worker-protocol.serviceConfig = {
      Type = "oneshot";
      ExecStart = protocol;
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
      TemporaryFileSystem = "/tmp:rw,size=256M,mode=1777";
      UMask = "0077";
      LimitCORE = 0;
      MemoryMax = "1G";
      TasksMax = 64;
      CPUQuota = "100%";
      LimitNOFILE = 64;
      TimeoutStartSec = 180;
      TimeoutStopSec = 2;
      KillMode = "control-group";
      SendSIGKILL = true;
    };
    systemd.services.attestation-worker-runner.serviceConfig =
      config.systemd.services.attestation-worker-protocol.serviceConfig // {
        ExecStart = "${tests}/bin/attestation-isolated-tests --ignored --test-threads=1";
        Environment = [
          "TEEPORT_TEST_ATTESTATION_LAUNCHER=${launcher}"
          "TEEPORT_TEST_ATTESTATION_WORKER=${worker}/bin/teeport-attestation-worker"
          "TEEPORT_TEST_ATTESTATION_CONFIG=${assets}/good-launch.json"
        ];
      };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl start attestation-worker-protocol.service")
    journal = machine.succeed("journalctl -u attestation-worker-protocol.service --no-pager")
    assert "worker protocol: 2 positive, 42 negative cases passed" in journal
    machine.succeed("systemctl start attestation-worker-runner.service")
    journal = machine.succeed("journalctl -u attestation-worker-runner.service --no-pager")
    assert "1 passed; 0 failed; 0 ignored" in journal
  '';
}
