{
  lib,
  pkgs,
  settings,
}:
let
  # The closed schema contains only TOML-compatible JSON scalars and scalar lists.
  scalar = builtins.toJSON;
  fields =
    values:
    lib.concatStringsSep "\n" (lib.mapAttrsToList (name: value: "${name} = ${scalar value}") values);
  top = builtins.removeAttrs settings [
    "routes"
    "limits"
  ];
in
pkgs.writeText "teeport-config.toml" ''
  ${fields top}
  ${lib.optionalString (settings.routes == [ ]) "routes = []"}

  ${lib.concatMapStringsSep "\n" (route: ''
    [[routes]]
    ${fields route}
  '') settings.routes}
  [limits]
  ${fields settings.limits}
''
