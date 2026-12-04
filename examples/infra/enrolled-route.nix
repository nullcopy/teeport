{
  reviewedPolicyFile,
  runtimeFile,
  reviewedRouteId,
  reviewedTokenLimits,
  tokenEstimator,
  attestationConfig,
  nvidiaPackage ? null,
}:
{ lib, ... }:
let
  policy = builtins.fromJSON (
    builtins.unsafeDiscardStringContext (builtins.readFile reviewedPolicyFile)
  );
  selected = builtins.filter (route: route.id == reviewedRouteId) policy.routes;
  sort = lib.sort builtins.lessThan;
  route = builtins.head selected;
in
assert policy.purpose == "production";
assert policy.profile == "legacy-operator-trusted-route-v1";
assert builtins.length selected == 1;
assert
  sort route.required_properties == sort [
    "cpu"
    "key_nonce"
    "workload"
    "gpu_state"
  ];
assert lib.all (property: builtins.elem property route.permitted_unknown_properties) [
  "cpu_gpu_relationship"
  "confidential_serving_path"
];
assert policy.gpu.required && policy.gpu.minimum_relationship_scope == "operator_trusted";
assert
  builtins.attrNames route.token_limits == [
    "context_tokens"
    "input_tokens"
    "output_tokens"
    "token_estimator"
  ];
assert tokenEstimator == "utf8-bytes-v1" && tokenEstimator == route.token_limits.token_estimator;
assert reviewedTokenLimits.context <= route.token_limits.context_tokens;
assert reviewedTokenLimits.input <= route.token_limits.input_tokens;
assert reviewedTokenLimits.output <= route.token_limits.output_tokens;
{
  imports = [ ./modules/teeport.nix ];
  infra.teeport = {
    enable = true;
    policyFile = reviewedPolicyFile;
    inherit runtimeFile;
    inherit attestationConfig nvidiaPackage;
    routes = [
      {
        alias = "coder";
        protocol = "venice-legacy";
        policy_route = reviewedRouteId;
        context_tokens = reviewedTokenLimits.context;
        input_tokens = reviewedTokenLimits.input;
        output_tokens = reviewedTokenLimits.output;
        token_estimator = tokenEstimator;
      }
    ];
  };
}
