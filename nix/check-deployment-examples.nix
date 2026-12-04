{
  pkgs,
  module,
  transport,
}:
let
  provider = import ../examples/dotfiles/modules/opencode.nix {
    inherit (pkgs) lib;
    routeAlias = "coder";
    decodedLimits = {
      context = 16384;
      input = 12288;
      output = 4096;
    };
  };
  publicConfig = pkgs.writeText "teeport-opencode-example.json" (builtins.toJSON provider);
  wrapper = import "${pkgs.path}/nixos/lib/eval-config.nix" {
    system = pkgs.stdenv.hostPlatform.system;
    specialArgs.teeport.nixosModules.default = module;
    modules = [
      ../examples/infra/modules/teeport.nix
      {
        nixpkgs.pkgs = pkgs;
        system.stateVersion = "25.11";
        infra.teeport.enable = false;
      }
    ];
  };
in
assert builtins.isFunction (import ../examples/infra/enrolled-route.nix);
assert !wrapper.config.services.teeport.enable;
assert !(wrapper.config.systemd.services ? teeport);
pkgs.runCommand "teeport-deployment-examples"
  {
    nativeBuildInputs = [
      pkgs.python3
      transport.bun
    ];
    passthru = { inherit publicConfig; };
  }
  ''
    OPENCODE_TEST_SOURCE=${transport.runtime} \
      timeout 30 ${transport.bun}/bin/bun ${./check-deployment-example.ts} \
        ${publicConfig} ${../tests/opencode/stock/opencode.json}
    python3 - ${publicConfig} ${../tests/opencode/stock/opencode.json} <<'PY'
    import json, sys
    config = json.load(open(sys.argv[1]))
    canonical = json.load(open(sys.argv[2]))
    assert config["plugins"] == canonical["plugins"] and len(config["plugins"]) == 9
    assert config["model"] == "teeport/coder"
    assert all(agent["model"] == "teeport/coder" for agent in config["agents"].values())
    provider = config["providers"]["teeport"]
    assert provider["package"] == "@opencode/ai/providers/openai-compatible"
    assert provider["settings"]["baseURL"] == "http://127.0.0.1:8787/v1"
    assert provider["body"] == {"parallel_tool_calls": False}
    assert provider["compatibility"]["maxTokensField"] == "max_tokens"
    assert not provider["models"]["coder"].get("disabled", False)
    assert config["policies"] == [
        {"action":"provider.use","resource":"*","effect":"deny"},
        {"action":"provider.use","resource":"teeport","effect":"allow"},
    ]
    text = json.dumps(config).lower()
    for forbidden in ["apikey", "authorization", "model_reexecution", "skipverification"]:
        assert forbidden not in text
    assert "env" not in provider
    print("Public stock provider/routing example and disabled host opt-in evaluated")
    PY
    touch "$out"
  ''
