# Public settings to merge into modules/opencode.nix's opencodeConfig binding.
{
  lib,
  routeAlias,
  decodedLimits,
}:
let
  model = "teeport/${routeAlias}";
  stock = builtins.fromJSON (builtins.readFile ../../../tests/opencode/stock/opencode.json);
in
assert builtins.match "[A-Za-z0-9_.-]{1,128}" routeAlias != null;
assert
  builtins.attrNames decodedLimits == [
    "context"
    "input"
    "output"
  ];
assert decodedLimits.context > 0 && decodedLimits.input > 0 && decodedLimits.output > 0;
assert
  decodedLimits.input <= decodedLimits.context && decodedLimits.output <= decodedLimits.context;
stock
// {
  inherit model;
  agents = lib.mapAttrs (_: agent: agent // { inherit model; }) stock.agents;
  providers.teeport = stock.providers.teeport // {
    models = {
      ${routeAlias} = stock.providers.teeport.models.coder // {
        name = "Enrolled encrypted coding route";
        modelID = routeAlias;
        limit = decodedLimits;
      };
    };
  };
}
