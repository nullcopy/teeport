# Transport/resource qualification only; production appraisal has its own VM.
{
  pkgs,
  rustPlatform,
  src,
  helper,
  launcher,
  schemaWorker,
  supervisor ? import ../worker-ipc.nix { inherit pkgs; },
}:
let
  probe = pkgs.runCommandCC "teeport-gpu-socket-cleanup-probe" { } ''
    mkdir -p "$out/bin"
    $CC -std=c11 -O2 -Wall -Wextra -Werror \
      ${../../tests/nixos/gpu_socket_probe.c} -o "$out/bin/probe"
  '';
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-nvidia-socket-transport-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ../cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    strictDeps = true;
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      cargo test --locked --offline --release -p teeport-nvidia-broker --lib \
        --no-run --message-format=json > artifacts.json
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r 'select(.reason == "compiler-artifact" and .target.name == "teeport_nvidia_broker"
        and .profile.test == true and .executable != null) | .executable' artifacts.json > paths
      test "$(wc -l < paths)" = 1
      cp "$(cat paths)" "$out/bin/socket-tests"
    '';
  };
  socket = name: {
    wantedBy = [ "sockets.target" ];
    socketConfig = {
      ListenStream = "/run/teeport-workers/${name}.sock";
      Accept = true;
      SocketUser = "root";
      SocketGroup = "teeport-workers";
      SocketMode = "0660";
      MaxConnections = 1;
      Backlog = 1;
      RemoveOnStop = true;
    };
  };
  isolated = (import ../confinement.nix) // {
    Type = "exec";
    StandardInput = "socket";
    StandardOutput = "inherit";
    StandardError = "null";
    PrivateNetwork = true;
    ProtectProc = "invisible";
    ProcSubset = "pid";
    RestrictAddressFamilies = [ "AF_UNIX" ];
    IPAddressDeny = "any";
    SystemCallFilter = [
      "@system-service adjtimex"
      "~@network-io clock_settime clock_settime64 settimeofday clock_adjtime clock_adjtime64"
    ];
    MemoryMax = "1G";
    TasksMax = 64;
    LimitNOFILE = 64;
    RuntimeMaxSec = "10s";
    TimeoutStopSec = "2s";
  };
  testService = name: environment: {
    requires = [
      "nvidia.socket"
      "nvidia-probe.socket"
    ];
    after = [
      "nvidia.socket"
      "nvidia-probe.socket"
    ];
    inherit environment;
    serviceConfig = {
      User = "client";
      Group = "teeport-workers";
      Type = "oneshot";
      ExecStart = "${tests}/bin/socket-tests socket::tests::${name} --exact --ignored --nocapture";
      TimeoutStartSec = "40s";
      TimeoutStopSec = "2s";
      KillMode = "control-group";
      PrivateNetwork = true;
      PrivateDevices = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      ReadWritePaths = [ "/run/teeport-gpu-socket-probe" ];
      MemoryMax = "1G";
      TasksMax = 64;
      LimitCORE = 0;
    };
  };
  probeEnvironment = {
    TEEPORT_TEST_NVIDIA_PROBE_SOCKET = "/run/teeport-workers/nvidia-probe.sock";
    TEEPORT_TEST_NVIDIA_PROBE_PIDS = "/run/teeport-gpu-socket-probe/pids";
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-native-nvidia-socket";
  nodes.machine = { ... }: {
    virtualisation = {
      memorySize = 3072;
      cores = 2;
    };
    documentation.enable = false;
    users.groups.teeport-workers = { };
    users.users.client = {
      isSystemUser = true;
      group = "teeport-workers";
    };
    systemd.tmpfiles.rules = [
      "d /run/teeport-workers 0750 root teeport-workers -"
      "d /run/teeport-gpu-socket-probe 0775 root teeport-workers -"
    ];
    systemd.sockets.nvidia = socket "nvidia";
    systemd.sockets.nvidia-probe = socket "nvidia-probe";
    systemd.services."nvidia@".serviceConfig = isolated // {
      ExecStart = "${supervisor}/bin/worker-ipc ${launcher} ${helper}/bin/teeport-nvidia-offline ${helper.config}";
    };
    systemd.services."nvidia-probe@".serviceConfig = isolated // {
      ExecStart = "${supervisor}/bin/worker-ipc ${launcher} ${probe}/bin/probe";
      SupplementaryGroups = [ "teeport-workers" ];
      ReadWritePaths = [ "/run/teeport-gpu-socket-probe" ];
      MemoryMax = "256M";
      # Only this adversarial probe outlives the broker's 10s processing budget,
      # exercising its cancellation byte rather than an earlier unit timeout.
      RuntimeMaxSec = "12s";
    };
    systemd.services.socket-appraisal-test =
      testService "isolated_socket_reaches_real_native_appraisal_without_clock_or_admission_claim"
        {
          TEEPORT_TEST_NVIDIA_WORKER = "${helper}/bin/teeport-nvidia-offline";
          TEEPORT_TEST_NVIDIA_CONFIG = toString helper.config;
          TEEPORT_TEST_NVIDIA_ASSETS = toString helper.assets;
          TEEPORT_TEST_NVIDIA_SOCKET = "/run/teeport-workers/nvidia.sock";
        };
    systemd.services.socket-cleanup-test = testService "isolated_supervisor_retains_cleanup_barrier_until_descendants_are_reaped" probeEnvironment;
    systemd.services.socket-shared-slot-test =
      testService "isolated_gpu_socket_and_schema_runner_share_one_actual_helper_slot"
        (
          probeEnvironment
          // {
            TEEPORT_TEST_NVIDIA_LAUNCHER = toString launcher;
            TEEPORT_TEST_NVIDIA_SCHEMA_WORKER = toString schemaWorker;
            TEEPORT_TEST_NVIDIA_PROBE_WORKER = "${probe}/bin/probe";
          }
        );
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("udevadm settle --timeout=30")
    machine.wait_for_unit("nvidia.socket")
    machine.wait_for_unit("nvidia-probe.socket")
    failures = []
    for name, runs in [("socket-appraisal-test", 5), ("socket-cleanup-test", 1),
                       ("socket-shared-slot-test", 1)]:
        for _ in range(runs):
            status, output = machine.execute(f"systemctl start {name}.service")
            journal_text = machine.succeed(f"journalctl -u {name}.service --no-pager")
            print(journal_text)
            result = machine.succeed(f"systemctl show {name}.service -p Result --value").strip()
            if status != 0 or "1 passed; 0 failed" not in journal_text or result != "success":
                failures.append(name)
                print(output)
            machine.wait_until_succeeds("test -z \"$(systemctl list-units --state=active,activating --no-legend 'nvidia@*.service' 'nvidia-probe@*.service')\"")
    machine.succeed("test -S /run/teeport-workers/nvidia.sock")
    assert not failures, failures
    print("native_transport=true cleanup_barrier=true shared_helper_slot=true admission=false")
  '';
}
