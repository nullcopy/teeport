{ pkgs, rustPlatform, src }:
import ./isolated-tests.nix {
  inherit pkgs rustPlatform src;
  package = "teeport-codec";
  executable = "codec-isolated-tests";
}
