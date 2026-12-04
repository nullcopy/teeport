{
  lib,
  pkgs,
  settings,
}:
let
  # Recursive values occur only in the closed public artifact inventory.
  scalar =
    value:
    if builtins.isAttrs value then
      "{ ${
        lib.concatStringsSep ", " (
          lib.mapAttrsToList (key: item: "${builtins.toJSON key} = ${scalar item}") value
        )
      } }"
    else if builtins.isList value then
      "[${lib.concatMapStringsSep ", " scalar value}]"
    else
      builtins.toJSON value;
  fields =
    values:
    lib.concatStringsSep "\n" (lib.mapAttrsToList (name: value: "${name} = ${scalar value}") values);
  top = builtins.removeAttrs settings [
    "routes"
    "limits"
    "runtime"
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
  ${lib.optionalString (settings ? runtime) ''
    [runtime]
    ${fields settings.runtime}
  ''}
''
