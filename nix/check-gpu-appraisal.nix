# Native regression/package check only; no claimed current GPU admission.
{ pkgs, native }:
let
  vbios = import ./nvat/vbios-rim-qualification.nix { inherit pkgs native; };
  helper = import ./nvat/offline-helper.nix {
    inherit pkgs native;
    vbiosXml = vbios.xml;
  };
  responder = import ./nvat/ocsp-cache-qualification.nix {
    inherit pkgs native;
    vm = false;
  };
in pkgs.runCommand "teeport-gpu-appraisal-native-regressions" {
  passthru = { inherit helper; };
} ''
  mkdir -p "$out"
  cp ${helper}/share/teeport-nvidia/qualification-tests.log "$out/appraisal-tests.log"
  cp ${responder}/share/teeport-nvidia/ocsp-cache-tests.log "$out/responder-tests.log"
  ln -s ${helper}/bin/teeport-nvidia-offline "$out/helper"
''
