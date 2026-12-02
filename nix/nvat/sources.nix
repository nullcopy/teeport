{ pkgs }:
let
  manifest = builtins.fromJSON (builtins.readFile ./sources.json);
in
builtins.listToAttrs (map (entry: {
  name = entry.name;
  value = pkgs.fetchurl {
    inherit (entry) url hash;
    name = entry.filename;
  };
}) manifest.sources)
