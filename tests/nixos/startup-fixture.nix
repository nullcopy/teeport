{
  pkgs,
  package,
  schemaLauncher,
  limitedRoute ? false,
}:
let
  # No quote or usable approved inference route is present.
  # These exact-byte public records exercise startup and deployment mechanics.
  note = "${pkgs.writeTextDir "share/teeport-startup/approval.txt" ''
    Synthetic startup mechanics only. No hardware, workload or live route approval.
  ''}/share/teeport-startup/approval.txt";
  sha = builtins.hashFile "sha256";
  noteDigest = sha note;
  worker = admissionWorker;
  workerDigest = sha worker;
  daemon = "${package}/bin/teeport";
  daemonDigest = sha daemon;
  admissionWorker = "${package}/bin/teeport-admission-worker";
  imageFiles = {
    "bios" = note;
    "kernel" = note;
    "initrd" = note;
    "metadata.json" = jsonFile "image-metadata" {
      bios = "bios";
      kernel = "kernel";
      initrd = "initrd";
      cmdline = "console=ttyS0";
      version = "synthetic-startup-only";
      is_dev = false;
    };
  };
  imageManifest = pkgs.writeText "teeport-startup-sha256sum.txt" (
    pkgs.lib.concatStringsSep "\n" (
      pkgs.lib.mapAttrsToList (name: path: "${sha path}  ${name}") imageFiles
    )
    + "\n"
  );
  image = {
    os_image_sha256 = sha imageManifest;
    files = pkgs.lib.mapAttrsToList (name: path: {
      inherit name;
      artifact = {
        inherit path;
        sha256 = sha path;
      };
    }) (imageFiles // { "sha256sum.txt" = imageManifest; });
  };
  admissionConfig = builtins.path {
    path = import ../../nix/admission-config.nix {
      inherit pkgs;
      worker = admissionWorker;
      images = [ image ];
    };
    name = "teeport-admission-launch.json";
  };
  admissionLauncher = "${
    import ../../nix/worker-ipc.nix {
      inherit pkgs;
      worker = admissionWorker;
      configuration = admissionConfig;
      socket = "/run/teeport-workers/admission.sock";
    }
  }/bin/worker-ipc";
  collateral = "${pkgs.writeTextDir "share/teeport-startup/intel-collateral.json" (builtins.readFile ../../crates/teeport-attestation/fixtures/tdx_quote_collateral.json)}/share/teeport-startup/intel-collateral.json";
  workerManifest = import ../../nix/worker-manifest.nix {
    inherit pkgs collateral;
    launcher = admissionLauncher;
    worker = admissionWorker;
    configuration = admissionConfig;
    launcherConfig = admissionConfig;
  };
  jsonFile =
    name: value:
    "${pkgs.writeTextDir "share/teeport-startup/${name}.json" (builtins.toJSON value)}/share/teeport-startup/${name}.json";
  measurement = jsonFile "measurement" (
    {
      schema = if limitedRoute then "teeport.measurement.cpu-replay.v1" else "teeport.measurement.v1";
      id = "synthetic-measurement";
      tee = "tdx";
      quote_format = "tdx-v4";
      mrtd = pkgs.lib.concatStrings (builtins.genList (_: "11") 48);
      rtmrs = builtins.genList (_: pkgs.lib.concatStrings (builtins.genList (_: "22") 48)) 4;
      td_attributes = "0000000000000000";
      os_event_replay = workerDigest;
      vm_config_sha256 = noteDigest;
      mr_system = noteDigest;
      mr_aggregated = noteDigest;
      key_provider_info_sha256 = noteDigest;
      expected_gpu_count = 1;
      system_ready_event = "system-ready";
    }
    // pkgs.lib.optionalAttrs (!limitedRoute) {
      gpu_identity_binding = "replayed-pre-system-ready-device-evidence";
      allowed_kms_roots = [ noteDigest ];
    }
  );
  custody = jsonFile "custody" {
    schema = "teeport.key-custody.v1";
    id = "synthetic-custody";
    key_provider_sha256 = noteDigest;
    key_release_policy_sha256 = noteDigest;
    maximum_key_lifetime_seconds = 180;
    tls_key_custody_sha256 = noteDigest;
  };
  serving = jsonFile "serving" {
    schema = "teeport.serving-path.v1";
    id = "synthetic-serving";
    routing_review_sha256 = noteDigest;
    protected_cpu_gpu_channel_sha256 = noteDigest;
    plaintext_hops = [
      {
        id = "synthetic-gateway";
        workload_id = "synthetic-workload";
        execution = "same_cvm";
        worker_network_id = null;
        identity_enforcement_sha256 = noteDigest;
        protected_forwarding_sha256 = noteDigest;
      }
    ];
  };
  artifact = kind: path: {
    inherit kind path;
    sha256 = sha path;
  };
  artifacts = [
    (artifact "approval" note)
    (artifact "trust-bundle" note)
    (artifact "claim-mapping" workerManifest)
    (artifact "verifier" worker)
    (artifact "verifier" daemon)
    (artifact "measurement-profile" measurement)
    (artifact "key-custody-profile" custody)
    (artifact "serving-path-profile" serving)
  ];
  policyFile = pkgs.writeText "teeport-synthetic-startup-policy.json" (
    builtins.toJSON {
      schema = "teeport.policy.v1";
      profile = if limitedRoute then "legacy-operator-trusted-route-v1" else "legacy-confidential-v1";
      epoch = 1;
      purpose = "production";
      not_before = "2026-12-01T00:00:00Z";
      expires_at = "2027-01-01T00:00:00Z";
      provenance = {
        approval_sha256 = noteDigest;
        reviewers = [ "synthetic-startup-only" ];
      };
      limits = {
        challenge_seconds = 60;
        admission_seconds = 60;
        execution_seconds = 180;
        collateral_cache_seconds = 3600;
        clock_uncertainty_seconds = 30;
        evidence_bytes = 8388608;
        collateral_object_bytes = 8388608;
        evidence_cache_entries = 64;
        collateral_cache_entries = 256;
        fetch_seconds = 20;
        total_verification_seconds = 30;
        fetches = 16;
        safe_fetch_attempts = 2;
      };
      intel = {
        tee = "tdx";
        tcb_statuses = [ "UpToDate" ];
        debug = false;
      };
      gpu = {
        required = true;
        cc_modes = [ "on" ];
        secure_boot = true;
        debug = false;
        devtools = false;
        minimum_relationship_scope = if limitedRoute then "operator_trusted" else "boot_bound";
      };
      network_profiles = [
        {
          id = "synthetic-origin";
          role = "venice";
          origin = "https://startup.invalid";
          paths = [
            {
              path = "/v1/chat/completions";
              substitutions = [ ];
            }
          ];
          trust_bundle_sha256 = noteDigest;
        }
      ];
      verifier_profiles =
        map
          (
            kind:
            {
              id = kind;
              inherit kind;
              artifact_sha256 = if kind == "measured-boot-helper" then workerDigest else daemonDigest;
              format_version = "v1";
              trust_bundle_sha256 = noteDigest;
              claim_mapping_sha256 = sha workerManifest;
              network_ids = [ ];
            }
            // pkgs.lib.optionalAttrs (kind != "intel-local") {
              executable = if kind == "measured-boot-helper" then worker else daemon;
              ipc_version = "v1";
            }
          )
          [
            "intel-local"
            "measured-boot-helper"
            "nvidia-helper"
          ];
      workloads = [
        {
          id = "synthetic-workload";
          approval_sha256 = noteDigest;
          source_revision = "1111111111111111111111111111111111111111";
          os_image_sha256 = image.os_image_sha256;
          compose_sha256 = noteDigest;
          container_image_sha256s = [ noteDigest ];
          measurement_profile_sha256 = sha measurement;
          key_custody_profile_sha256 = sha custody;
          serving_path_profile_sha256 = sha serving;
        }
      ];
      routes = [
        (
          {
            id = "synthetic-startup";
            model = "synthetic-startup";
            protocol = "venice-legacy";
            binding = "legacy-address-nonce-v1";
            network_id = "synthetic-origin";
            workload_ids = [ "synthetic-workload" ];
            intel_verifier_id = "intel-local";
            measured_boot_verifier_id = "measured-boot-helper";
            gpu_verifier_id = "nvidia-helper";
            credential_scope = "request-key";
            required_properties = [
              "cpu"
              "key_nonce"
              "workload"
              "gpu_state"
            ]
            ++ pkgs.lib.optionals (!limitedRoute) [
              "cpu_gpu_relationship"
              "confidential_serving_path"
            ];
            permitted_unknown_properties = pkgs.lib.optionals limitedRoute [
              "cpu_gpu_relationship"
              "confidential_serving_path"
            ];
          }
          // pkgs.lib.optionalAttrs limitedRoute {
            serving_devices.gpu_count = 1;
            token_limits = {
              context_tokens = 32768;
              input_tokens = 24576;
              output_tokens = 8192;
              token_estimator = "utf8-bytes-v1";
            };
          }
        )
      ];
    }
  );
  runtimeFile = import ../../nix/runtime-inventory.nix {
    inherit
      pkgs
      schemaLauncher
      artifacts
      admissionLauncher
      admissionWorker
      admissionConfig
      ;
    intelCollateral = collateral;
    schemaWorker = "${package}/bin/teeport-schema-worker";
    images = [ ];
  };
in
{
  inherit policyFile runtimeFile;
  workerSettings.attestationConfig = admissionConfig;
  enabledRoutes = [
    {
      alias = "config-only";
      protocol = "venice-legacy";
      policy_route = "synthetic-startup";
      context_tokens = 16384;
      input_tokens = 12288;
      output_tokens = 4096;
      token_estimator = "utf8-bytes-v1";
    }
  ];
}
