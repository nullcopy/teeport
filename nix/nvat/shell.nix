{ pkgs, baseShell }:
pkgs.mkShell {
  inputsFrom = [ baseShell ];
  packages = with pkgs; [ cmake gnumake perl strace autoconf automake libtool pkg-config git ];
  buildInputs = [ pkgs.zlib ];
}
