{ native, launcher, pkgs ? import (builtins.getFlake (toString ../..)).inputs.nixpkgs {
    system = "x86_64-linux";
  }, vm ? true }:
let
  pin = value: if builtins.hasContext (toString value) then value else builtins.storePath value;
  nativePackage = pin native;
  launcherFile = pin launcher;
  # Untrusted historical fixture clock: 2026-12-02 08:00:00 UTC.
  fixtureEpoch = 1796198400;
  archives = import ./sources.nix { inherit pkgs; };
  baseline = import ./offline-helper.nix { inherit pkgs; native = nativePackage; };
  generator = baseline.overrideAttrs (old: {
    preConfigure = old.preConfigure + ''
      cmakeFlagsArray+=(
        "-DBUILD_OCSP_INTEGRATION_FIXTURES=ON"
        "-DOCSP_FIXTURE_SOURCE=${../../tests/nvat/ocsp-helper-fixtures.cpp}"
      )
    '';
  });
  assets = pkgs.runCommand "teeport-ocsp-helper-integration-assets" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    mkdir -p "$out" keys
    tar -xf ${archives.openssl} --strip-components=3 -C keys \
      openssl-3.6.4/test/ocsp-tests/root-key.pem openssl-3.6.4/test/ocsp-tests/root-cert.pem
    ${generator}/bin/teeport-ocsp-helper-fixtures "$out" \
      ${baseline.assets}/historical.json "$PWD/keys" ${toString fixtureEpoch}
    export OUTPUT="$out"
    python3 - <<'PY'
    import hashlib, json, os, pathlib
    out = pathlib.Path(os.environ["OUTPUT"])
    base = json.loads(pathlib.Path("${baseline.config}").read_text())
    large = pathlib.Path(base["rims"][0]["artifact"]["path"]).read_bytes()
    large += b" " * (8 * 1024 * 1024 - len(large))
    (out / "budget-object").write_bytes(large)
    large_descriptor = {"path": str(out / "budget-object"), "sha256": hashlib.sha256(large).hexdigest()}
    manifest = json.loads((out / "foreign.json").read_text())
    manifest["pairs"][0]["request"] = large_descriptor
    (out / "aggregate.json").write_text(json.dumps(manifest, separators=(",", ":")))
    for name in ("empty", "foreign", "miss", "stale", "future", "der", "malformed", "wrong-hash", "null", "aggregate"):
        config = dict(base)
        if name == "aggregate":
            config["rims"] = [{"id": base["rims"][0]["id"], "artifact": large_descriptor}]
        path = out / (name + ".json" if name != "wrong-hash" else "empty.json")
        config["ocsp_cache"] = None if name == "null" else {
            "path": str(path),
            "sha256": "a" * 64 if name == "wrong-hash" else hashlib.sha256(path.read_bytes()).hexdigest()
        }
        (out / (name + "-config.json")).write_text(json.dumps(config, separators=(",", ":")))
    PY
  '';
  names = [ "empty" "foreign" "miss" "stale" "future" "der" "malformed" "wrong-hash" "null" "aggregate" ];
  helpers = builtins.listToAttrs (map (name: { inherit name; value =
    import ./offline-helper.nix { inherit pkgs; native = nativePackage;
      config = "${assets}/${name}-config.json"; };
  }) names);
  specification = pkgs.writeText "ocsp-helper-integration.json" (builtins.toJSON {
    launcher = launcherFile;
    assets = baseline.assets;
    helper = "${baseline}/bin/teeport-nvidia-offline";
    fixture_epoch = fixtureEpoch;
    configured = builtins.mapAttrs (name: helper: {
      helper = "${helper}/bin/teeport-nvidia-offline";
      config = "${assets}/${name}-config.json";
    }) helpers;
  });
  driver = pkgs.writeShellScript "ocsp-helper-integration-check" ''
    case "$1" in
      fresh|cached)
        ${pkgs.python3}/bin/python3 ${../../tests/nvat/check-offline-helper.py} \
          --launcher ${launcherFile} --helper ${baseline}/bin/teeport-nvidia-offline \
          --assets ${baseline.assets}
        ;;
      expired) ;;
      *) exit 1 ;;
    esac
    exec ${pkgs.python3}/bin/python3 ${../../tests/nvat/check-ocsp-helper.py} ${specification} "$1"
  '';
in if vm then import ./ocsp-helper-vm.nix { inherit pkgs driver fixtureEpoch; } else {
  inherit baseline assets helpers specification driver;
}
