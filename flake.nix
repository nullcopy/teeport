{
  description = "Teeport development and offline component checks";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1ec21f6ee4970c41e0824c539c52a50e91fab898";
    rust-overlay = {
      url = "github:oxalica/rust-overlay/5543c39be2dcdd4e126736a764789e7ed7af4f74";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
      toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      rustPlatform = pkgs.makeRustPlatform {
        cargo = toolchain;
        rustc = toolchain;
      };
      teeport = import ./nix/package.nix {
        inherit (pkgs) lib;
        inherit rustPlatform;
        src = pkgs.lib.cleanSource self;
        notices = import ./nix/licenses {
          inherit pkgs;
          inventory = dependencyInventory;
        };
      };
      serviceFixture = import ./nix/service-fixture.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
      };
      startupFixture = import ./tests/nixos/startup-fixture.nix {
        inherit pkgs;
        package = teeport;
        schemaLauncher = "${
          import ./nix/worker-ipc.nix {
            inherit pkgs;
            worker = "${teeport}/bin/teeport-schema-worker";
            socket = "/run/teeport-workers/schema.sock";
          }
        }/bin/worker-ipc";
      };
      limitedStartupFixture = import ./tests/nixos/startup-fixture.nix {
        inherit pkgs;
        package = teeport;
        limitedRoute = true;
        schemaLauncher = "${
          import ./nix/worker-ipc.nix {
            inherit pkgs;
            worker = "${teeport}/bin/teeport-schema-worker";
            socket = "/run/teeport-workers/schema.sock";
          }
        }/bin/worker-ipc";
      };
      clockProbe = rustPlatform.buildRustPackage {
        pname = "teeport-clock-probe";
        version = "0.1.0";
        src = pkgs.lib.cleanSource self;
        cargoLock = import ./nix/cargo-lock.nix;
        cargoBuildFlags = [
          "--package=teeport-foundation"
          "--example=clock_probe"
        ];
        doCheck = false;
        strictDeps = true;
        installPhase = ''
          mkdir -p "$out/bin"
          cp target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/examples/clock_probe \
            "$out/bin/clock-probe"
        '';
      };
      schemaResources = import ./nix/check-schema-resources.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
      };
      nvatNative = import ./nix/nvat { inherit pkgs rustPlatform toolchain; };
      nvatCheck = import ./nix/nvat/check.nix {
        inherit pkgs;
        native = nvatNative;
      };
      nvidiaOffline = import ./nix/nvat/offline-helper.nix {
        inherit pkgs;
        native = nvatNative;
      };
      brokerEmptyCache = pkgs.writeText "teeport-broker-empty-ocsp-cache.json" (
        builtins.toJSON {
          schema = "teeport.nvidia.ocsp-cache.v1";
          pairs = [ ];
        }
      );
      brokerConfiguredAssets =
        pkgs.runCommand "teeport-broker-configured-assets"
          {
            nativeBuildInputs = [ pkgs.python3 ];
          }
          ''
            mkdir -p "$out"
            python3 - <<'PY'
            import hashlib, json, os
            from pathlib import Path
            cache = Path("${brokerEmptyCache}")
            config = json.loads(Path("${nvidiaOffline.config}").read_text())
            config["ocsp_cache"] = {
                "path": str(cache), "sha256": hashlib.sha256(cache.read_bytes()).hexdigest()
            }
            (Path(os.environ["out"]) / "config.json").write_text(json.dumps(config, separators=(",", ":")))
            PY
          '';
      nvidiaConfiguredEmpty = import ./nix/nvat/offline-helper.nix {
        inherit pkgs;
        native = nvatNative;
        config = "${brokerConfiguredAssets}/config.json";
      };
      codecTests = import ./nix/codec-tests.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
      };
      apiTests = import ./nix/isolated-tests.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
        package = "teeport-api";
        executable = "api-isolated-tests";
      };
      providerTests = import ./nix/isolated-tests.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
        package = "teeport-provider";
        executable = "provider-isolated-tests";
      };
      opencodeSchemas = import ./nix/check-opencode-schemas.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
      };
      dependencyInventory = import ./nix/check-dependency-inventory.nix {
        inherit pkgs rustPlatform;
        src = pkgs.lib.cleanSource self;
      };
      opencodeTransport = import ./nix/check-opencode-transport.nix {
        inherit pkgs;
        src = pkgs.lib.cleanSource self;
      };
      opencodeCoding = import ./nix/check-opencode-coding-profile.nix {
        inherit pkgs;
        src = pkgs.lib.cleanSource self;
        transport = opencodeTransport;
      };
    in
    {
      lib.mkRuntimeInventory = import ./nix/runtime-inventory.nix;
      lib.mkAdmissionConfig = import ./nix/admission-config.nix;
      lib.mkGpuWorkerManifest = import ./nix/gpu-worker-manifest.nix;
      lib.mkWorkerManifest = import ./nix/worker-manifest.nix;
      nixosModules.default = import ./nix/module.nix { teeportPackage = teeport; };
      packages.${system} = {
        inherit teeport;
        socket-fixture-tests = serviceFixture;
        default = teeport;
        nvidia-broker-qualification = import ./nix/check-nvidia-broker.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          helper = nvidiaOffline;
          configuredHelper = nvidiaConfiguredEmpty;
          launcher = "${schemaResources.workers}/bin/teeport-helper-launcher";
        };
      };
      devShells.${system} = {
        default = pkgs.mkShell {
          packages = [
            toolchain
            pkgs.python3
            pkgs.pkg-config
          ];
        };
        qualification = pkgs.mkShell {
          packages = [
            toolchain
            pkgs.python3
            pkgs.pkg-config
            pkgs.cargo-audit
            pkgs.nixfmt
            pkgs.qemu
            pkgs.jq
            pkgs.curl
          ];
        };
      };
      checks.${system} = {
        gpu-appraisal = import ./nix/check-gpu-appraisal.nix {
          inherit pkgs;
          native = nvatNative;
        };
        deployment-package = import ./nix/check-package.nix {
          inherit pkgs;
          package = teeport;
          src = pkgs.lib.cleanSource self;
        };
        deployment-service = import ./tests/nixos/service.nix {
          inherit pkgs;
          inherit (startupFixture) policyFile runtimeFile workerSettings;
          module = self.nixosModules.default;
          package = teeport;
        };
        deployment-enabled-route = import ./tests/nixos/service.nix {
          inherit pkgs;
          inherit (limitedStartupFixture)
            policyFile
            runtimeFile
            workerSettings
            enabledRoutes
            ;
          configurationOnly = true;
          module = self.nixosModules.default;
          package = teeport;
        };
        worker-ipc = import ./nix/worker-ipc.nix { inherit pkgs; };
        worker-manifest = import ./nix/check-worker-manifest.nix { inherit pkgs; };
        gpu-worker-manifest = import ./nix/check-gpu-worker-manifest.nix { inherit pkgs; };
        deployment-gpu-enrolled = import ./nix/check-gpu-enrolled.nix {
          inherit pkgs rustPlatform serviceFixture;
          src = pkgs.lib.cleanSource self;
          native = nvatNative;
          baselineHelper = nvidiaOffline;
          module = self.nixosModules.default;
          package = teeport;
        };
        nvidia-socket-transport = import ./nix/nvat/socket-appraisal-vm.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          helper = nvidiaOffline;
          launcher = "${schemaResources.workers}/bin/teeport-helper-launcher";
          schemaWorker = "${schemaResources.workers}/bin/teeport-schema-worker";
        };
        deployment-examples = import ./nix/check-deployment-examples.nix {
          inherit pkgs;
          module = self.nixosModules.default;
          transport = opencodeTransport;
        };
        deployment-workers = import ./tests/nixos/workers.nix {
          inherit pkgs;
          module = self.nixosModules.default;
          workers = schemaResources.workers;
        };
        deployment-module = import ./nix/check-deployment-module.nix {
          inherit pkgs;
          module = self.nixosModules.default;
          src = pkgs.lib.cleanSource self;
        };
        vbios-rim = import ./nix/nvat/vbios-rim-qualification.nix {
          inherit pkgs;
          native = nvatNative;
        };
        nvidia-ocsp-history = import ./tests/nvat/nvidia-ocsp/replay.nix {
          inherit pkgs;
          native = nvatNative;
        };
        opencode-transport = opencodeTransport;
        opencode-daemon = import ./nix/check-opencode-daemon.nix {
          inherit pkgs;
          src = pkgs.lib.cleanSource self;
          transport = opencodeTransport;
          workers = schemaResources.workers;
          fixtureExecutable = serviceFixture.testExecutable;
        };
        opencode-coding-profile = opencodeCoding;
        opencode-coding-sdk-vm = import ./nix/check-opencode-coding-profile-codec.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          coding = opencodeCoding;
          workers = schemaResources.workers;
          freshCapture = true;
        };
        opencode-coding-codec = import ./nix/check-opencode-coding-profile-codec.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          coding = opencodeCoding;
          workers = schemaResources.workers;
        };
        opencode-transport-vm = import ./nix/check-opencode-transport-vm.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          transport = opencodeTransport;
          workers = schemaResources.workers;
        };
        ocsp-cache = import ./nix/nvat/ocsp-cache-qualification.nix {
          inherit pkgs;
          native = nvatNative;
        };
        ocsp-helper = import ./nix/nvat/ocsp-helper-integration.nix {
          inherit pkgs;
          native = nvatNative;
          launcher = "${schemaResources.workers}/bin/teeport-helper-launcher";
        };
        license-notices = import ./nix/licenses {
          inherit pkgs;
          inventory = dependencyInventory;
        };
        license-inventory =
          pkgs.runCommand "teeport-license-inventory"
            {
              nativeBuildInputs = [ pkgs.python3 ];
            }
            ''
              python3 - <<'PY'
              import importlib.util, json, os
              from pathlib import Path
              spec = importlib.util.spec_from_file_location("notices", "${./nix/licenses/collect.py}")
              notices = importlib.util.module_from_spec(spec)
              spec.loader.exec_module(notices)
              manifest = json.loads(Path("${./nix/licenses/manifest.json}").read_text())
              inventory = json.loads(Path("${dependencyInventory}/dependency-inventory.json").read_text())
              notices.validate_inventory(manifest, inventory)
              Path(os.environ["out"]).write_text("Exact source and feature inventory matched; legal_clearance=false.\n")
              PY
            '';
        attestation-worker = import ./nix/check-attestation-worker.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          launcher = "${schemaResources.workers}/bin/teeport-helper-launcher";
        };
        nvidia-offline = nvidiaOffline;
        nvidia-offline-containment = import ./nix/nvat/offline-helper-vm.nix {
          inherit pkgs;
          helper = nvidiaOffline;
          launcher = "${schemaResources.workers}/bin/teeport-helper-launcher";
        };
        dependency-inventory = dependencyInventory;
        policy-filesystem = import ./nix/check-policy.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
        };
        admission-slice = import ./nix/check-admission-slice.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
          workers = schemaResources.workers;
        };
        acquisition = import ./nix/check-acquisition.nix {
          inherit pkgs rustPlatform;
          src = pkgs.lib.cleanSource self;
        };
        opencode-schemas = opencodeSchemas;
        attestation = rustPlatform.buildRustPackage {
          pname = "teeport-offline-attestation";
          version = "0.1.0";
          src = pkgs.lib.cleanSource self;
          cargoLock = import ./nix/cargo-lock.nix;
          cargoBuildFlags = [
            "--package=teeport-attestation"
            "--features=measured-boot"
          ];
          cargoTestFlags = [
            "--package=teeport-attestation"
            "--features=measured-boot"
          ];
          # The upstream verifier constructs an unused HTTP client even on the
          # offline measurement path. This bundle permits initialization only;
          # quote authentication uses the QVL production root.
          SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
          doCheck = true;
          strictDeps = true;
          installPhase = ''
            mkdir -p "$out"
            cp crates/teeport-attestation/README.md "$out/qualification-scope"
          '';
        };
        nvat-native = nvatCheck;
        nvat-containment = import ./nix/nvat/check-containment.nix {
          inherit pkgs;
          nativeCheck = nvatCheck;
          launcher = "${schemaResources.workers}/bin/teeport-helper-launcher";
        };
        nvat-inventory =
          pkgs.runCommand "teeport-nvat-inventory"
            {
              nativeBuildInputs = [ pkgs.python3 ];
              src = pkgs.lib.cleanSource self;
            }
            ''
              cd "$src"
              python3 -m unittest discover -s tests/nvat -p 'test_*.py'
              python3 tests/nvat/nvidia-crl/check_ledger.py
              touch "$out"
            '';
        helper-sandbox = import ./nix/check-helper-sandbox.nix {
          inherit
            pkgs
            rustPlatform
            codecTests
            apiTests
            providerTests
            opencodeSchemas
            ;
          opencodeFixtures = "${self}/tests/opencode";
          schemaWorkers = schemaResources.workers;
        };
        schema-resources = schemaResources;
        clock-sandbox = import ./nix/check-clock-sandbox.nix {
          inherit pkgs;
          rustProbe = clockProbe;
        };

        workflow-fixtures =
          pkgs.runCommand "teeport-workflow-fixtures"
            {
              nativeBuildInputs = [
                toolchain
                pkgs.stdenv.cc
                pkgs.python3
              ];
              src = pkgs.lib.cleanSource self;
            }
            ''
              cp -r "$src" source
              chmod -R u+w source
              cd source
              python3 -m unittest discover -s tests/workflows -p 'test_*.py'
              python3 tests/workflows/check_suite.py --verify-rust
              touch "$out"
            '';

        components = rustPlatform.buildRustPackage {
          pname = "teeport-components";
          version = "0.1.0";
          src = pkgs.lib.cleanSource self;
          cargoLock = import ./nix/cargo-lock.nix;
          cargoBuildFlags = [
            "--workspace"
            "--all-features"
          ];
          cargoTestFlags = [
            "--workspace"
            "--all-features"
          ];
          SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
          doCheck = true;
          strictDeps = true;
          meta.license = pkgs.lib.licenses.agpl3Plus;
        };

        documentation =
          pkgs.runCommand "teeport-documentation"
            {
              nativeBuildInputs = [ pkgs.python3 ];
              src = pkgs.lib.cleanSource self;
            }
            ''
              cp -r "$src" source
              chmod -R u+w source
              cd source
              python3 scripts/check_docs.py
              python3 scripts/check_dependencies.py
              python3 -m unittest discover -s scripts -p 'test_*.py'
              python3 -m unittest discover -s tests/workflows -p 'test_*.py'
              touch "$out"
            '';
      };
    };
}
