{
  DynamicUser = true;
  UMask = "0077";
  NoNewPrivileges = true;
  CapabilityBoundingSet = "";
  AmbientCapabilities = "";
  ProtectSystem = "strict";
  ProtectHome = true;
  PrivateTmp = true;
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
  RestrictAddressFamilies = [
    "AF_UNIX"
    "AF_INET"
    "AF_INET6"
  ];
  SystemCallFilter = [
    "@system-service adjtimex"
    "~clock_settime clock_settime64 settimeofday clock_adjtime clock_adjtime64"
  ];
  SystemCallErrorNumber = "EPERM";
  LimitCORE = 0;
  CoredumpFilter = "0x0";
  TemporaryFileSystem = [
    "/tmp:rw,size=16M,mode=1777"
    "/var/tmp:rw,size=16M,mode=1777"
  ];
  WorkingDirectory = "/";
  TimeoutStopSec = "10s";
  KillMode = "control-group";
  SendSIGKILL = true;
  StandardOutput = "journal";
  StandardError = "journal";
  LogRateLimitIntervalSec = "30s";
  LogRateLimitBurst = 100;
}
