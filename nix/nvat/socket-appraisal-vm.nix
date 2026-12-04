# Real isolated native-worker transport, not healthy-clock or route admission.
{ pkgs, rustPlatform, src, native, launcher }:
let
  helper = import ./offline-helper.nix { inherit pkgs native; };
  tests = rustPlatform.buildRustPackage {
    pname = "teeport-nvidia-socket-transport-tests";
    version = "0.1.0";
    inherit src;
    cargoLock = import ../cargo-lock.nix;
    nativeBuildInputs = [ pkgs.jq ];
    doCheck = false;
    buildPhase = ''
      cargo test --locked --offline --release -p teeport-nvidia-broker --lib \
        --no-run --message-format=json > artifacts.json
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      jq -r 'select(.reason == "compiler-artifact" and .target.name == "teeport_nvidia_broker"
        and .profile.test == true and .executable != null) | .executable' artifacts.json > paths
      test "$(wc -l < paths)" = 1
      cp "$(cat paths)" "$out/bin/socket-tests"
    '';
  };
in pkgs.testers.runNixOSTest {
  name = "teeport-native-nvidia-socket";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1536;
    users.groups.teeport-workers = { };
    users.users.client = { isSystemUser = true; group = "teeport-workers"; };
    systemd.tmpfiles.rules = [ "d /run/teeport-workers 0750 root teeport-workers -" ];
    systemd.sockets.nvidia = {
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/teeport-workers/nvidia.sock";
        Accept = true;
        SocketUser = "root";
        SocketGroup = "teeport-workers";
        SocketMode = "0660";
        MaxConnections = 1;
        Backlog = 1;
        RemoveOnStop = true;
      };
    };
    systemd.services."nvidia@".serviceConfig = {
      ExecStart = "${launcher} ${helper}/bin/teeport-nvidia-offline ${helper.config}";
      StandardInput = "socket";
      StandardOutput = "socket";
      StandardError = "null";
      DynamicUser = true;
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      PrivateNetwork = true;
      PrivateDevices = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ProtectProc = "invisible";
      ProcSubset = "pid";
      RestrictAddressFamilies = [ "AF_UNIX" ];
      IPAddressDeny = "any";
      RestrictNamespaces = true;
      RestrictSUIDSGID = true;
      RestrictRealtime = true;
      MemoryDenyWriteExecute = true;
      ProtectControlGroups = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      TemporaryFileSystem = "/tmp:rw,size=16M,mode=1777";
      LimitCORE = 0;
      LimitNOFILE = 64;
      MemoryMax = "1G";
      TasksMax = 64;
      Type = "exec";
      RuntimeMaxSec = 10;
      TimeoutStopSec = 2;
      KillMode = "control-group";
      SendSIGKILL = true;
    };
    systemd.services.socket-appraisal-test = {
      requires = [ "nvidia.socket" ];
      after = [ "nvidia.socket" ];
      environment = {
        TEEPORT_TEST_NVIDIA_WORKER = "${helper}/bin/teeport-nvidia-offline";
        TEEPORT_TEST_NVIDIA_CONFIG = helper.config;
        TEEPORT_TEST_NVIDIA_ASSETS = "${helper.assets}";
        TEEPORT_TEST_NVIDIA_SOCKET = "/run/teeport-workers/nvidia.sock";
      };
      serviceConfig = {
        User = "client";
        Group = "teeport-workers";
        Type = "oneshot";
        ExecStart = "${tests}/bin/socket-tests socket::tests::isolated_socket_reaches_real_native_appraisal_without_clock_or_admission_claim --exact --ignored --nocapture";
        TimeoutStartSec = 20;
      };
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("nvidia.socket")
    machine.succeed("systemctl start socket-appraisal-test.service")
    machine.succeed("test \"$(systemctl show socket-appraisal-test -p Result --value)\" = success")
    machine.succeed("test -S /run/teeport-workers/nvidia.sock")
    print(machine.succeed("journalctl -u socket-appraisal-test.service --no-pager"))
  '';
}
