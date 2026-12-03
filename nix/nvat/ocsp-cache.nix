# Preserve original signed DER and register every artifact in the Nix closure.
{ pkgs, manifest }:
let
  hash = value: builtins.isString value &&
    builtins.match "[0-9a-f]{64}" value != null &&
    value != builtins.concatStringsSep "" (builtins.genList (_: "0") 64);
  retain = artifact:
    assert builtins.attrNames artifact == [ "path" "sha256" ];
    assert hash artifact.sha256 && pkgs.lib.hasPrefix "/nix/store/" (toString artifact.path);
    artifact // {
      path = if builtins.hasContext (toString artifact.path) then artifact.path
        else builtins.storePath (toString artifact.path);
    };
  pair = record:
    assert builtins.attrNames record == [
      "acquired_lower" "acquired_upper" "issuer_sha256" "nonce_sha256"
      "request" "response" "subject_sha256"
    ];
    assert builtins.all hash [ record.issuer_sha256 record.nonce_sha256 record.subject_sha256 ];
    assert builtins.isInt record.acquired_lower && builtins.isInt record.acquired_upper &&
      record.acquired_lower >= 0 && record.acquired_lower <= record.acquired_upper &&
      record.acquired_upper - record.acquired_lower <= 60;
    record // { request = retain record.request; response = retain record.response; };
  crl = record:
    assert builtins.attrNames record == [ "crl" "issuer_sha256" ];
    assert hash record.issuer_sha256;
    record // { crl = retain record.crl; };
  value = {
    schema = "teeport.nvidia.ocsp-cache.v2";
    pairs = map pair manifest.pairs;
    responder_crls = map crl manifest.responder_crls;
  };
  bytes = builtins.toJSON value;
in
assert builtins.attrNames manifest == [ "pairs" "responder_crls" "schema" ];
assert manifest.schema == "teeport.nvidia.ocsp-cache.v2";
assert builtins.isList manifest.pairs && builtins.length manifest.pairs <= 16;
assert builtins.isList manifest.responder_crls && builtins.length manifest.responder_crls <= 16;
{
  path = pkgs.writeText "teeport-nvidia-ocsp-cache.json" bytes;
  sha256 = builtins.hashString "sha256" bytes;
}
