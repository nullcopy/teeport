{ native
, pkgs ? import (builtins.getFlake (toString ../../..)).inputs.nixpkgs {
    system = "x86_64-linux";
  }
}:
let
  base = import ../../../nix/nvat/offline-helper.nix {
    inherit pkgs;
    native = if builtins.hasContext (toString native) then native else builtins.storePath native;
  };
in base.overrideAttrs (old: {
  pname = "teeport-public-nvidia-ocsp-collateral";
  preConfigure = old.preConfigure + ''
    cmakeFlagsArray+=(
      "-DBUILD_OCSP_INTEGRATION_FIXTURES=ON"
      "-DOCSP_FIXTURE_SOURCE=${./collateral.cpp}"
    )
  '';
  postInstall = old.postInstall + ''
    cp "$out/bin/teeport-ocsp-helper-fixtures" "$out/bin/collateral"
    mkdir -p "$out/share/collateral"
    ln -s ${pkgs.python3}/bin/python3 "$out/bin/python3"
    ln -s ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt "$out/share/collateral/ca-bundle.crt"
    ln -s ${base.assets}/historical.json "$out/share/collateral/public-fixture.json"
  '';
})
