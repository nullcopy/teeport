{ pkgs, src, transport, workers, fixtureExecutable }:
let
  fixtureClock = pkgs.writeCBin "teeport-test-guest-clock" ''
    #include <stdio.h>
    #include <string.h>
    #include <sys/timex.h>
    int main(int argc, char **argv) {
      if (argc != 2 || (strcmp(argv[1], "trusted") && strcmp(argv[1], "untrusted"))) return 2;
      int trusted = !strcmp(argv[1], "trusted");
      struct timex value = {0};
      value.modes = ADJ_STATUS | ADJ_MAXERROR | ADJ_ESTERROR;
      value.status = trusted ? 0 : STA_UNSYNC;
      value.maxerror = 1000;
      value.esterror = 1000;
      if (adjtimex(&value) < 0) return 1;
      struct timex observed = {0};
      int state = adjtimex(&observed);
      if (trusted && (state != TIME_OK || (observed.status & (STA_UNSYNC | STA_CLOCKERR)))) return 1;
      if (!trusted && !(observed.status & STA_UNSYNC)) return 1;
      if (observed.maxerror < 0 || observed.maxerror > 1000000) return 1;
      puts(trusted ? "test-guest-clock: root-initialized" : "test-guest-clock: untrusted");
      return 0;
    }
  '';
  runner = pkgs.writeShellApplication {
    name = "teeport-opencode-daemon";
    runtimeInputs = [ pkgs.python3 pkgs.util-linux pkgs.iproute2 pkgs.coreutils pkgs.gitMinimal ];
    text = ''
      exec python3 ${src}/tests/opencode/daemon/run.py \
        --source ${transport.runtime} --bun ${transport.bun}/bin/bun \
        --fixture ${fixtureExecutable} \
        --launcher ${workers}/bin/teeport-helper-launcher \
        --worker ${workers}/bin/teeport-schema-worker \
        --bash ${pkgs.bash}/bin/bash \
        --tools-path ${pkgs.lib.makeBinPath [ pkgs.bash pkgs.coreutils pkgs.util-linux pkgs.iproute2 pkgs.gitMinimal ]} "$@"
    '';
  };
in pkgs.testers.runNixOSTest {
  name = "teeport-opencode-daemon";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 3072;
    services.timesyncd.enable = false;
    users.groups.teeport-opencode-test = { };
    users.users.teeport-opencode-test = { isSystemUser = true; group = "teeport-opencode-test"; };
    systemd.tmpfiles.rules = [
      "d /var/lib/teeport-opencode-daemon 0700 teeport-opencode-test teeport-opencode-test -"
    ];
    systemd.services.opencode-daemon.serviceConfig = {
      Type = "oneshot";
      ExecStart = "${runner}/bin/teeport-opencode-daemon --output /var/lib/teeport-opencode-daemon/capture";
      User = "teeport-opencode-test";
      Group = "teeport-opencode-test";
      NoNewPrivileges = true;
      PrivateNetwork = true;
      PrivateDevices = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ReadWritePaths = [ "/var/lib/teeport-opencode-daemon" ];
      UMask = "0077";
      LimitCORE = 0;
      MemoryMax = "2G";
      TasksMax = 128;
      # 120s source + four 180s scenarios + four 10s oracles + 40s setup.
      TimeoutStartSec = 920;
      TimeoutStopSec = 2;
      KillMode = "control-group";
    };
  };
  testScript = ''
    import json
    machine.start()
    machine.wait_for_unit("multi-user.target")
    # This isolated synthetic-admission VM owns its kernel-time trust input.
    # No external NTP or production clock-disable path is used.
    machine.succeed("${fixtureClock}/bin/teeport-test-guest-clock untrusted")
    machine.succeed("${fixtureClock}/bin/teeport-test-guest-clock trusted")
    status, _ = machine.execute("systemctl start opencode-daemon.service", timeout=925)
    machine.copy_from_machine("/var/lib/teeport-opencode-daemon/capture", "capture")
    reports = json.loads(machine.succeed("cat /var/lib/teeport-opencode-daemon/capture/results.json"))
    print(json.dumps(reports))
    main_pid = machine.succeed("systemctl show opencode-daemon.service -p MainPID --value").strip()
    service_result = machine.succeed("systemctl show opencode-daemon.service -p Result --value").strip()
    machine.succeed("${fixtureClock}/bin/teeport-test-guest-clock untrusted")
    print(json.dumps({"service_main_pid": int(main_pid), "service_result": service_result,
                      "guest_clock_reset": True}))
    assert status == 0
    assert reports["source_verification"]["exit_code"] == 0
    assert [r["scenario"] for r in reports["scenarios"]] == [
        "happy", "plaintext", "malformed-cipher", "invalid-protected"
    ]
    assert all(r["execution"]["exit_code"] == 0 and not r["execution"]["timed_out"]
               and r["oracle"]["exit_code"] == 0 and r["report"]["status"] == "pass"
               for r in reports["scenarios"])
    assert main_pid == "0"
  '';
}
