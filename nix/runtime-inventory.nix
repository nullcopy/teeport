{
  pkgs,
  schemaLauncher,
  schemaWorker,
  images,
  artifacts,
  attestationHelper ? null,
}:
let
  inputs = pkgs.writeText "teeport-public-runtime-inputs.json" (
    builtins.toJSON {
      schema_launcher = toString schemaLauncher;
      schema_worker = toString schemaWorker;
      inherit images artifacts;
      attestation_helper =
        if attestationHelper == null then null else builtins.mapAttrs (_: toString) attestationHelper;
    }
  );
in
pkgs.runCommand "teeport-runtime.json"
  {
    nativeBuildInputs = [ pkgs.python3 ];
  }
  ''
    python3 ${./runtime-inventory.py} ${inputs} "$out"
  ''
