{ vm ? true, launcher ? null, native ? null }:
let
  root = builtins.getFlake (toString ../..);
  pkgs = import root.inputs.nixpkgs {
    system = "x86_64-linux";
    overlays = [ root.inputs.rust-overlay.overlays.default ];
  };
  toolchain = pkgs.rust-bin.fromRustupToolchainFile ../../rust-toolchain.toml;
  rustPlatform = pkgs.makeRustPlatform { cargo = toolchain; rustc = toolchain; };
  nativePackage = if native == null then
    import ./default.nix { inherit pkgs rustPlatform toolchain; }
  else builtins.storePath native;
  helper = import ./offline-helper.nix { inherit pkgs; native = nativePackage; };
in
if vm then
  assert launcher != null;
  import ./offline-helper-vm.nix {
    inherit pkgs helper;
    launcher = builtins.storePath launcher;
  }
else helper
