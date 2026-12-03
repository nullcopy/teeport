# Public settings to merge into modules/opencode.nix's opencodeConfig binding.
{
  lib,
  routeAlias,
  decodedLimits,
}:
let
  model = "teeport/${routeAlias}";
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
{
  "$schema" = "https://opencode.ai/config.json";
  inherit model;
  warming = false;
  policies = [
    {
      action = "provider.use";
      resource = "*";
      effect = "deny";
    }
    {
      action = "provider.use";
      resource = "teeport";
      effect = "allow";
    }
  ];
  agents =
    lib.genAttrs
      [
        "build"
        "plan"
        "general"
        "explore"
        "compaction"
        "title"
        "summary"
      ]
      (_: {
        inherit model;
      });
  compaction = {
    auto = true;
    background = false;
    keep.tokens = 2048;
    buffer = "25%";
  };
  providers.teeport = {
    name = "Teeport — Venice E2EE";
    package = "@opencode/ai/providers/openai-compatible";
    settings = {
      baseURL = "http://127.0.0.1:8787/v1";
      encoding = "none";
      headerTimeout = 240000;
      chunkTimeout = 30000;
      timeout = 270000;
      compaction.type = "summary";
    };
    compatibility = {
      maxTokensField = "max_tokens";
      reasoningField = "reasoning_content";
      requireReasoning = false;
      streamUsage = true;
      requireFinishReason = true;
      supportsPromptCacheKey = false;
    };
    body.parallel_tool_calls = false;
    models.${routeAlias} = {
      name = "Enrolled encrypted coding route";
      modelID = routeAlias;
      capabilities = {
        tools = true;
        reasoning.supported = false;
        freeform = [ ];
        input = [ "text" ];
        output = [ "text" ];
      };
      limit = decodedLimits;
    };
  };
}
