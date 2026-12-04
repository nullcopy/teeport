{
  pkgs,
  module,
  package,
  policyFile,
  runtimeFile ? null,
  workerSettings ? { },
  enabledRoutes ? [ ],
  configurationOnly ? false,
}:
let
  policy = builtins.fromJSON (builtins.unsafeDiscardStringContext (builtins.readFile policyFile));
  nextPolicy = pkgs.writeText "teeport-vm-next-policy.json" (
    builtins.toJSON (policy // { epoch = policy.epoch + 1; })
  );
  substitutedPolicy = pkgs.writeText "teeport-vm-substituted-policy.json" (
    builtins.toJSON (policy // { epoch = policy.epoch + 1; }) + "\n"
  );
  floorConfig =
    policyFile:
    import ../../nix/public-config.nix {
      inherit (pkgs) lib;
      inherit pkgs;
      settings = {
        schema_version = 1;
        listen = [
          "127.0.0.1:8787"
          "[::1]:8787"
        ];
        policy_file = toString policyFile;
        policy_sha256 = builtins.hashFile "sha256" policyFile;
        policy_epoch_floor_file = "/var/lib/teeport-policy/floor.json";
        clock_health = "linux-adjtimex";
        routes = [ ];
        limits = import ../../nix/limits.nix;
        memory_budget_bytes = 2147483648;
        memory_headroom_bytes = 536870912;
      };
    };
  nextConfig = floorConfig nextPolicy;
  substitutedConfig = floorConfig substitutedPolicy;
  selectedRuntime = builtins.fromJSON (
    builtins.unsafeDiscardStringContext (builtins.readFile runtimeFile)
  );
  renderSelected =
    {
      runtime ? selectedRuntime,
      routes ? enabledRoutes,
      selectedPolicy ? policyFile,
      limits ? import ../../nix/limits.nix,
    }:
    import ../../nix/public-config.nix {
      inherit (pkgs) lib;
      inherit pkgs;
      settings = {
        schema_version = 1;
        listen = [ "127.0.0.1:8787" ];
        policy_file = toString selectedPolicy;
        policy_sha256 = builtins.hashFile "sha256" selectedPolicy;
        policy_epoch_floor_file = "/var/lib/teeport-policy/floor.json";
        clock_health = "linux-adjtimex";
        inherit routes limits;
        memory_budget_bytes = 3221225472;
        memory_headroom_bytes = 536870912;
        inherit runtime;
      };
    };
  selectedConfig = runtime: renderSelected { inherit runtime; };
  reviewedLimits = (builtins.head policy.routes).token_limits;
  wideLocalLimits = (import ../../nix/limits.nix) // {
    context_tokens = 65536;
    output_tokens = 16384;
  };
  ceilingRoutes = map (route: route // reviewedLimits) enabledRoutes;
  exactCeilingConfig = renderSelected {
    routes = ceilingRoutes;
    limits = wideLocalLimits;
  };
  widenedConfigs =
    map
      (
        field:
        renderSelected {
          limits = wideLocalLimits;
          routes = map (
            route:
            route
            // {
              ${field} = reviewedLimits.${field} + 1;
            }
          ) ceilingRoutes;
        }
      )
      [
        "context_tokens"
        "input_tokens"
        "output_tokens"
      ];
  mutatePolicy =
    name: transform:
    pkgs.writeText "teeport-config-only-${name}-policy.json" (builtins.toJSON (transform policy));
  invalidPolicies = [
    (mutatePolicy "missing-token-limits" (
      value:
      value
      // {
        routes = map (route: builtins.removeAttrs route [ "token_limits" ]) value.routes;
      }
    ))
    (mutatePolicy "unknown-token-limit" (
      value:
      value
      // {
        routes = map (
          route:
          route
          // {
            token_limits = route.token_limits // {
              inferred_model_approval = true;
            };
          }
        ) value.routes;
      }
    ))
    (mutatePolicy "gpu-waiver" (
      value:
      value
      // {
        gpu = value.gpu // {
          required = false;
        };
      }
    ))
    (mutatePolicy "missing-cpu" (
      value:
      value
      // {
        routes = map (
          route:
          route
          // {
            required_properties = builtins.filter (property: property != "cpu") route.required_properties;
          }
        ) value.routes;
      }
    ))
    (mutatePolicy "strict-token-field" (
      value:
      value
      // {
        profile = "legacy-confidential-v1";
        gpu = value.gpu // {
          minimum_relationship_scope = "boot_bound";
        };
        routes = map (
          route:
          builtins.removeAttrs (
            route
            // {
              required_properties = route.required_properties ++ route.permitted_unknown_properties;
              permitted_unknown_properties = [ ];
            }
          ) [ "serving_devices" ]
        ) value.routes;
      }
    ))
  ];
  substitutedCollateral = pkgs.writeText "teeport-config-only-substituted-collateral.json" (
    builtins.readFile selectedRuntime.intel_collateral.path + "\n"
  );
  invalidSelectedConfigs = map selectedConfig [
    (builtins.removeAttrs selectedRuntime [ "admission_config" ])
    (selectedRuntime // { admission_launcher = selectedRuntime.schema_launcher; })
    (
      selectedRuntime
      // {
        admission_worker = selectedRuntime.admission_worker // {
          sha256 = pkgs.lib.concatStrings (builtins.genList (_: "ab") 32);
        };
      }
    )
    (
      selectedRuntime
      // {
        intel_collateral = {
          path = toString substitutedCollateral;
          sha256 = builtins.hashFile "sha256" substitutedCollateral;
        };
      }
    )
    (selectedRuntime // { attestation_helper = { }; })
  ];
  probes = pkgs.runCommandCC "teeport-deployment-clock-probes" { } ''
    mkdir -p "$out/bin"
    $CC -std=c11 -Wall -Wextra -Werror ${./healthy_clock.c} -o "$out/bin/healthy-clock"
    $CC -std=c11 -Wall -Wextra -Werror ${../clock-sandbox/probe.c} -o "$out/bin/clock-probe"
  '';
in
pkgs.testers.runNixOSTest {
  name =
    if configurationOnly then
      "teeport-deployment-enabled-route-config"
    else
      "teeport-deployment-service";
  nodes.machine = { lib, ... }: {
    imports = [ module ];
    virtualisation = {
      memorySize = 4096;
      cores = 2;
    };
    documentation.enable = false;
    services.teeport = {
      enable = true;
      inherit package;
      workers = workerSettings;
      settings = {
        inherit policyFile runtimeFile;
        listen = [
          "127.0.0.1:8787"
          "[::1]:8787"
        ];
      };
    };
    # Clock setup occurs before starting the unchanged production unit.
    systemd.services.teeport.wantedBy = lib.mkForce [ ];
    systemd.services.clock-confinement-probe.serviceConfig = (import ../../nix/confinement.nix) // {
      Type = "oneshot";
      ExecStart = "${probes}/bin/clock-probe";
    };
  };
  testScript = ''
    machine.start(allow_reboot=${if configurationOnly then "False" else "True"})
    machine.wait_for_unit("multi-user.target")
    machine.succeed("udevadm settle")
    machine.succeed("${pkgs.python3}/bin/python3 ${./setup_clock.py} ${policyFile} ${probes}/bin/healthy-clock")
    ${pkgs.lib.optionalString (enabledRoutes != [ ]) ''
      machine.succeed("runuser -u nobody -- ${package}/bin/teeport check-config --config ${selectedConfig selectedRuntime}")
      machine.succeed("runuser -u nobody -- ${package}/bin/teeport check-config --config ${exactCeilingConfig}")
      ${pkgs.lib.concatMapStringsSep "\n" (file: ''
        machine.fail("runuser -u nobody -- ${package}/bin/teeport check-config --config ${file}")
      '') widenedConfigs}
      ${pkgs.lib.concatMapStringsSep "\n" (selectedPolicy: ''
        machine.fail("runuser -u nobody -- ${package}/bin/teeport check-config --config ${
          renderSelected { inherit selectedPolicy; }
        }")
      '') invalidPolicies}
      ${pkgs.lib.concatMapStringsSep "\n" (file: ''
        machine.fail("runuser -u nobody -- ${package}/bin/teeport check-config --config ${file}")
      '') invalidSelectedConfigs}
      machine.fail("ss -lntH '( sport = :8787 )' | grep .")
    ''}
  ''
  + pkgs.lib.optionalString (!configurationOnly) ''
    machine.succeed("systemctl start teeport.service")
    machine.wait_for_unit("teeport.service")
    machine.wait_for_open_port(8787)
    machine.succeed("systemctl start clock-confinement-probe.service")
    clock = machine.succeed("journalctl -u clock-confinement-probe --no-pager")
    for expected in ["raw query available", "raw adjustment denied",
                     "clock_adjtime denied", "clock_settime denied", "RTC devices hidden"]:
        assert expected in clock, expected
    print(machine.succeed("${pkgs.python3}/bin/python3 ${./service_client.py}"))
    machine.fail("runuser -u nobody -- ${package}/bin/teeport advance-policy-floor --config ${nextConfig}")
    machine.succeed("systemctl stop teeport.service")
    machine.succeed("${package}/bin/teeport advance-policy-floor --config ${nextConfig}")
    machine.fail("${package}/bin/teeport advance-policy-floor --config ${substitutedConfig}")
    machine.fail("systemctl restart teeport-policy-floor.service")
    machine.fail("systemctl start teeport.service")
    machine.fail("ss -lntH '( sport = :8787 )' | grep .")
    floor_before_reboot = machine.succeed("cat /var/lib/teeport-policy/floor.json")
    machine.reboot()
    machine.wait_for_unit("multi-user.target")
    assert machine.succeed("cat /var/lib/teeport-policy/floor.json") == floor_before_reboot
    machine.fail("systemctl start teeport.service")
    machine.fail("ss -lntH '( sport = :8787 )' | grep .")
  '';
}
