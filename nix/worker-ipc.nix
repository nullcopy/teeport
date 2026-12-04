{
  pkgs,
  worker ? null,
  configuration ? null,
  socket ? null,
}:
pkgs.stdenv.mkDerivation {
  pname =
    if worker == null then "teeport-worker-socket-supervisor" else "teeport-worker-socket-client";
  version = "2";
  dontUnpack = true;
  strictDeps = true;
  nativeBuildInputs = [ pkgs.python3 ];
  doCheck = worker == null;
  buildPhase = ''
    $CC -std=c11 -O2 -Wall -Wextra -Werror \
      ${
        pkgs.lib.optionalString (worker != null) ''
          -DIPC_CLIENT \
          ${pkgs.lib.escapeShellArg "-DEXPECTED_WORKER=\"${worker}\""} \
          ${pkgs.lib.escapeShellArg "-DEXPECTED_CONFIG=\"${if configuration == null then "" else toString configuration}\""} \
          ${pkgs.lib.escapeShellArg "-DWORKER_SOCKET=\"${socket}\""} \
        ''
      } \
      ${./worker-ipc.c} -o worker-ipc
  '';
  installPhase = ''
    install -Dm555 worker-ipc "$out/bin/worker-ipc"
  '';
  checkPhase = ''
    $CC -std=c11 -O2 -Wall -Wextra -Werror \
      ${../tests/nixos/ipc_probe.c} -o ipc-probe
    $CC -std=c11 -O2 -Wall -Wextra -Werror -DIPC_CLIENT \
      '-DEXPECTED_WORKER="/test/fixed-worker"' '-DEXPECTED_CONFIG=""' \
      "-DWORKER_SOCKET=\"$TMPDIR/ipc-test.sock\"" \
      ${./worker-ipc.c} -o ipc-client-test
    python3 ${../tests/nixos/check_ipc.py} \
      "$PWD/worker-ipc" "$PWD/ipc-client-test" "$PWD/ipc-probe" "$TMPDIR/ipc-test.sock"
  '';
  meta = {
    platforms = [ "x86_64-linux" ];
    license = pkgs.lib.licenses.agpl3Plus;
  };
}
