{
  pkgs,
  schemaLauncher,
  schemaWorker,
  images,
  artifacts,
  admissionLauncher ? null,
  admissionWorker ? null,
  admissionConfig ? null,
  intelCollateral ? null,
  gpuHelpers ? [ ],
}:
let
  inputs = pkgs.writeText "teeport-public-runtime-inputs.json" (
    builtins.toJSON {
      schema_launcher = toString schemaLauncher;
      schema_worker = toString schemaWorker;
      inherit images artifacts;
      admission_launcher = if admissionLauncher == null then null else toString admissionLauncher;
      admission_worker = if admissionWorker == null then null else toString admissionWorker;
      admission_config = if admissionConfig == null then null else toString admissionConfig;
      intel_collateral = if intelCollateral == null then null else toString intelCollateral;
      gpu_helpers = map (helper: builtins.mapAttrs (_: value: toString value) helper) gpuHelpers;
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
