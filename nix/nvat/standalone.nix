{ containment ? false, launcher ? null }:
let
  root = builtins.getFlake (toString ../..);
  pkgs = import root.inputs.nixpkgs {
    system = "x86_64-linux";
    overlays = [ root.inputs.rust-overlay.overlays.default ];
  };
  toolchain = pkgs.rust-bin.fromRustupToolchainFile ../../rust-toolchain.toml;
  rustPlatform = pkgs.makeRustPlatform { cargo = toolchain; rustc = toolchain; };
  native = import ./default.nix { inherit pkgs rustPlatform toolchain; };
  nativeCheck = import ./check.nix { inherit pkgs native; };
in
if containment then
  assert launcher != null;
  import ./check-containment.nix {
    inherit pkgs nativeCheck;
    launcher = builtins.storePath launcher;
  }
else
  nativeCheck
