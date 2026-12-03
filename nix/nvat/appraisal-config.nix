# Public, administrator-selected collateral only. No fetches or trust-on-first-use.
{ pkgs, policySha256, rims, ocspCache ? null, purpose ? "production" }:
let
  hash = value: builtins.isString value &&
    builtins.match "[0-9a-f]{64}" value != null &&
    value != builtins.concatStringsSep "" (builtins.genList (_: "0") 64);
  descriptor = value: builtins.isAttrs value &&
    builtins.attrNames value == [ "path" "sha256" ] &&
    pkgs.lib.hasPrefix "/nix/store/" (toString value.path) && hash value.sha256;
  retain = value: value // {
    path = if builtins.hasContext (toString value.path) then value.path
      else builtins.storePath (toString value.path);
  };
in
assert hash policySha256;
assert builtins.elem purpose [ "production" "qualification" ];
assert builtins.isList rims && builtins.length rims <= 16;
assert builtins.all (rim:
  builtins.attrNames rim == [ "artifact" "id" ] &&
  builtins.isString rim.id && builtins.stringLength rim.id <= 256 &&
  builtins.match "NV_GPU_(CC_DRIVER|DRIVER|VBIOS)_[A-Za-z0-9_.]+" rim.id != null &&
  descriptor rim.artifact) rims;
assert builtins.length (pkgs.lib.unique (map (rim: rim.id) rims)) == builtins.length rims;
assert ocspCache == null || descriptor ocspCache;
pkgs.writeText "teeport-nvidia-appraisal-config.json" (builtins.toJSON ({
  schema = "teeport.nvidia.config.v1";
  inherit purpose;
  rims = map (rim: rim // { artifact = retain rim.artifact; }) rims;
  sdk_revision = "14ac893d93b2a9e233bbade7971d51750ffeadd8";
  policy_sha256 = policySha256;
  nras_keys = [ ];
} // pkgs.lib.optionalAttrs (ocspCache != null) {
  ocsp_cache = retain ocspCache;
}))
