{
  pkgs,
  inventory ? null,
}:
let
  manifest = builtins.fromJSON (builtins.readFile ./manifest.json);
  archiveSources = builtins.filter (s: s.kind != "git-files") manifest.sources;
  archives = builtins.listToAttrs (
    map (source: {
      name = source.id;
      value = pkgs.fetchurl {
        inherit (source) url;
        sha256 = source.sha256;
        name =
          if source.kind == "crate-archive" then
            "crate-${source.name}-${source.version}.tar.gz"
          else
            source.filename;
      };
    }) archiveSources
  );
  gitFiles = pkgs.lib.concatMap (
    source:
    if source.kind != "git-files" then
      [ ]
    else
      map (file: {
        name = "${source.id}:${file.path}";
        value = pkgs.fetchurl {
          inherit (file) url;
          sha256 = file.sha256;
          name = "upstream-notice-${builtins.substring 0 16 file.sha256}";
        };
      }) source.files
  ) manifest.sources;
  archiveMap = pkgs.writeText "notice-archive-inputs.json" (builtins.toJSON archives);
  fileMap = pkgs.writeText "notice-git-file-inputs.json" (
    builtins.toJSON (builtins.listToAttrs gitFiles)
  );
  tests = pkgs.lib.cleanSourceWith {
    src = ../../tests/licenses;
    filter = path: type: baseNameOf path != "__pycache__" && !(pkgs.lib.hasSuffix ".pyc" path);
  };
in
pkgs.runCommand "teeport-pinned-upstream-notices"
  {
    nativeBuildInputs = [ pkgs.python3 ];
    passthru = {
      packageCount = builtins.length manifest.packages;
      sourceCount = builtins.length manifest.sources;
      legalClearance = false;
    };
  }
  ''
    export PYTHONDONTWRITEBYTECODE=1
    work="$TMPDIR/notice-work"
    mkdir -p "$work/nix/licenses" "$work/tests"
    cp ${./collect.py} "$work/nix/licenses/collect.py"
    cp ${./manifest.json} "$work/nix/licenses/manifest.json"
    cp -r ${./notices} "$work/nix/licenses/notices"
    cp -r ${tests} "$work/tests/licenses"
    cd "$work"
    python3 -m unittest discover -s tests/licenses -p 'test_*.py'
    ${pkgs.lib.optionalString (inventory != null) ''
      python3 ${./test_inventory.py} ${./collect.py} ${./manifest.json} \
        ${inventory}/dependency-inventory.json
    ''}
    python3 nix/licenses/collect.py \
      --archive-map ${archiveMap} \
      --file-map ${fileMap} \
      ${
        pkgs.lib.optionalString (inventory != null) "--inventory ${inventory}/dependency-inventory.json"
      } \
      --output "$TMPDIR/pinned-notices"
    mv "$TMPDIR/pinned-notices" "$out"
  ''
