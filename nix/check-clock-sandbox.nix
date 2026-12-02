{ pkgs, rustProbe }:
let
  probe = pkgs.runCommandCC "teeport-clock-sandbox-probe" { } ''
    mkdir -p "$out/bin"
    cc -std=c11 -Wall -Wextra -Werror \
      ${../tests/clock-sandbox/probe.c} -o "$out/bin/teeport-clock-sandbox-probe"
  '';
  confinement = {
    Type = "oneshot";
    DynamicUser = true;
    CapabilityBoundingSet = "";
    AmbientCapabilities = "";
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    RestrictSUIDSGID = true;
    RestrictRealtime = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictNamespaces = true;
    SystemCallFilter = [
      "@system-service adjtimex"
      "~clock_settime clock_settime64 settimeofday clock_adjtime clock_adjtime64"
    ];
    SystemCallErrorNumber = "EPERM";
    LimitCORE = 0;
  };
in
pkgs.testers.runNixOSTest {
  name = "teeport-clock-sandbox";
  nodes.machine = { ... }: {
    virtualisation.memorySize = 1024;
    systemd.services.clock-sandbox-probe = {
      description = "Read-only clock syscall confinement check";
      serviceConfig = confinement // {
        ExecStart = "${probe}/bin/teeport-clock-sandbox-probe";
      };
    };
    systemd.services.clock-rust-probe.serviceConfig = confinement // {
      ExecStart = "${rustProbe}/bin/clock-probe";
    };
    systemd.services.clock-rust-denied.serviceConfig = confinement // {
      ExecStart = "${rustProbe}/bin/clock-probe --expect-denied";
      SystemCallFilter = confinement.SystemCallFilter ++ [ "~adjtimex" ];
    };
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("systemctl start clock-sandbox-probe.service")
    output = machine.succeed("journalctl -u clock-sandbox-probe.service --no-pager")
    for expected in [
        "raw query available",
        "raw adjustment denied",
        "clock_adjtime denied",
        "clock_settime denied",
        "RTC devices hidden",
    ]:
        assert expected in output, expected
    machine.succeed("systemctl start clock-rust-probe.service")
    output = machine.succeed("journalctl -u clock-rust-probe.service --no-pager")
    assert "Rust raw query and elapsed clocks available" in output
    assert "clock health assessed" in output or "untrusted clock rejected" in output
    machine.succeed("systemctl start clock-rust-denied.service")
    output = machine.succeed("journalctl -u clock-rust-denied.service --no-pager")
    assert "Rust raw query denied without fallback" in output
  '';
}
