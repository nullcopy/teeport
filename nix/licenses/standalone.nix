{ }:
let
  root = builtins.getFlake (toString ../..);
  pkgs = import root.inputs.nixpkgs { system = "x86_64-linux"; };
in
import ./default.nix { inherit pkgs; }
